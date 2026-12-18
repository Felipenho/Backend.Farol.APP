"""Gestao do metastore pela Web UI (F3) - papel ADMIN.

CRUD de fontes/agendas, parametros de retencao/sistema, padroes de PII (com
teste da regex no MESMO engine que vai avalia-la - o `re` do Python no coletor,
desde o ADR-0018) e execucao sob demanda via
ctrl.SolicitacaoExecucao (a UI PEDE; quem executa e o scheduler, como usr_farol,
no proximo tick). Sem DELETE em nada - desativar e o caminho. Toda escrita
audita antes/depois em web.AuditoriaAcao.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

import pyodbc
import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import acesso_gestao as acl
from . import auditoria
from .acesso_http import (
    exigir_em_algum_escopo,
    predicado_fonte,
    resolver_ambiente_filtrado,
    travar_politica_escrita,
)
from .contexto_ambiente import FiltroAmbienteLeitura
from .contratos_agendas import (
    CorpoCriarAgenda,
    CorpoCriarJanela,
    CorpoEditarAgenda,
    CorpoEditarJanela,
    CorpoTesteCron,
    rowversion_janela,
    token_agenda,
    token_janela,
    versao_agenda,
)
from .contratos_fontes import (
    CorpoEditarFonte,
    CorpoFonte,
    RespostaFonteConfiguracao,
    RespostaTesteConexao,
    rowversion_fonte,
    token_fonte,
)
from .cron import fuso_valido
from .cron import preview as preview_cron
from .db import cursor, leitura_snapshot, linhas_como_dict, primeira_linha_disponivel, transacao
from .escopo_coleta import gravar_politica, solicitar_descoberta
from .esquemas import RESPOSTA_SERVICO_INDISPONIVEL, RESPOSTAS_ESCRITA
from .regex_seguro import (
    NOMES_POR_LOTE,
    SEGUNDOS_PREVIEW,
    AvaliadorRegex,
    ErroRegex,
)
from .seguranca import Usuario, exigir_admin
from .uri_cofre import validar_uri_cofre_azure

log = structlog.get_logger()

# minimo para tocar em /gestao = OPERADOR (opera coleta). Endpoints SENSIVEIS
# (credenciais/segredos, parametros de sistema/retencao, padroes de PII) exigem
# ADMIN por cima - so administrar e privilegio de admin (decisao 2026-07-26).
router = APIRouter(prefix="/gestao", tags=["Gestao"],
                   dependencies=[Depends(acl.usuario_gestao)],
                   responses=RESPOSTAS_ESCRITA)

DOMINIOS_COLETA = ["CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL"]
ROTINAS_DERIVADAS = ["DETECCAO_PII"]
# rotinas INTERNAS (FonteId nulo): expurgo de retencao + DR do ledger (Onda 2)
ROTINAS_INTERNAS = ["EXPURGO", "EXPORT_LEDGER", "DIGEST_LEDGER"]
CODIGOS_AGENDAVEIS = DOMINIOS_COLETA + ROTINAS_INTERNAS
# A19: a deteccao sob demanda le SO o catalogo (nunca o alvo) e por isso e
# EXCLUSIVA da fila - agendar nao faz sentido (toda CLASSIFICACAO ja detecta)
CODIGOS_SOB_DEMANDA = CODIGOS_AGENDAVEIS + ROTINAS_DERIVADAS
# TESTE_CONEXAO NAO entra aqui: e exclusivo do PRE-cadastro (endpoint proprio
# /fontes/testar-conexao, por servidor+credencial) - decisao do time 2026-07-21


def _correlacao(request: Request) -> str | None:
    return getattr(request.state, "correlacao_id", None)


# ================================= CREDENCIAIS =================================
# Credenciais por fonte (sql/17). O segredo (senha SQL / client secret) entra
# cifrado (Fernet) e NUNCA sai: nenhuma rota devolve o blob e o DENY por coluna
# do sql/32 barra qualquer SELECT dele por esta identidade.
# A21: DOIS eixos ortogonais em vez de um enum que os misturava. "KEYVAULT_CS"
# nao dizia COMO se autentica (e senha, so que guardada fora) e amarrava o
# produto a uma nuvem; agora TipoAutenticacao x OrigemSegredo x Provedor.
TIPOS_AUTENTICACAO = ["SENHA", "IDENTIDADE_FEDERADA"]
ORIGENS_SEGREDO = ["METASTORE", "COFRE_EXTERNO", "NENHUM"]
TIPOS_FONTE_SUPORTADOS = frozenset({"SQLSERVER"})
_COLS_CREDENCIAL = (
    "CredencialId, NomeCredencial, TipoFonte, TipoAutenticacao, OrigemSegredo, Provedor, "
    "UsuarioSql, IdentidadeCliente, IdentidadeTenant, UriCofre, NomeSegredo, "
    "Descricao, EstaAtiva, AtualizadoPor, AtualizadoEm, "
    "versao_credencial = CONCAT('c1:', CONVERT(VARCHAR(16), CONVERT(VARBINARY(8), VersaoCredencial), 2))"
)
_GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


def _texto_normalizado(valor):
    """Normaliza metadado textual antes de o Pydantic aplicar min/max length."""
    return valor.strip() if isinstance(valor, str) else valor


def _texto_opcional_normalizado(valor):
    if not isinstance(valor, str):
        return valor
    normalizado = valor.strip()
    return normalizado or None


def _tem_texto(valor) -> bool:
    """Valida preenchimento sem alterar identificadores externos."""
    return isinstance(valor, str) and bool(valor.strip())


class CorpoCredencial(BaseModel):
    nome_credencial: str = Field(min_length=1, max_length=128)
    tipo_fonte: str = Field(default="SQLSERVER", min_length=1, max_length=20)
    tipo_autenticacao: str = Field(min_length=1, max_length=24)  # SENHA | IDENTIDADE_FEDERADA
    origem_segredo: str = Field(default="METASTORE", min_length=1, max_length=16)
    provedor: str | None = Field(default=None, max_length=20)
    usuario_sql: str | None = Field(default=None, max_length=128)
    identidade_cliente: str | None = Field(default=None, max_length=64)
    identidade_tenant: str | None = Field(default=None, max_length=64)
    uri_cofre: str | None = Field(default=None, max_length=256)
    nome_segredo: str | None = Field(default=None, max_length=128)
    # senha / segredo da identidade; na edicao, em branco = mantem o atual
    segredo: str | None = Field(default=None, max_length=512)
    descricao: str | None = Field(default=None, max_length=400)
    esta_ativa: bool = True

    @field_validator("nome_credencial", "tipo_fonte", "tipo_autenticacao", "origem_segredo",
                     mode="before")
    @classmethod
    def normalizar_obrigatorios(cls, valor):
        return _texto_normalizado(valor)

    @field_validator("provedor", "descricao", mode="before")
    @classmethod
    def normalizar_metadados_opcionais(cls, valor):
        # Identificadores externos e `segredo` ficam deliberadamente fora: os
        # provedores podem considerar espacos parte do valor.
        return _texto_opcional_normalizado(valor)


class CorpoEditarCredencial(CorpoCredencial):
    versao_esperada: str = Field(
        min_length=19, max_length=19, pattern=r"^c1:[0-9A-Fa-f]{16}$",
        description="Token opaco da ultima leitura da credencial; nao inclui o segredo.",
    )


def _conflito_credencial() -> None:
    raise HTTPException(409, {
        "codigo": "CREDENCIAL_VERSAO_DIVERGENTE",
        "mensagem": "A credencial foi alterada desde a leitura; recarregue antes de salvar",
    })


def _validar_tipo_fonte(tipo_fonte: str) -> str:
    tipo = tipo_fonte.strip().upper()
    if tipo not in TIPOS_FONTE_SUPORTADOS:
        suportados = ", ".join(sorted(TIPOS_FONTE_SUPORTADOS))
        raise HTTPException(422, f"tipo_fonte nao suportado: {tipo_fonte} (use {suportados})")
    return tipo


def _validar_credencial(corpo: CorpoCredencial, exigir_segredo: bool) -> tuple[str, str]:
    """Valida a COMBINACAO dos dois eixos e devolve (tipo, origem) normalizados.
    As mensagens citam a forma inteira - "autenticacao por SENHA com segredo no
    metastore" diz mais ao operador do que um enum decorado."""
    _validar_tipo_fonte(corpo.tipo_fonte)
    tipo = corpo.tipo_autenticacao.upper()
    origem = (corpo.origem_segredo or "METASTORE").upper()
    if tipo not in TIPOS_AUTENTICACAO:
        raise HTTPException(422, f"tipo_autenticacao invalido: {corpo.tipo_autenticacao} "
                                 f"(use {' ou '.join(TIPOS_AUTENTICACAO)})")
    if origem not in ORIGENS_SEGREDO:
        raise HTTPException(422, f"origem_segredo invalida: {corpo.origem_segredo} "
                                 f"(use {', '.join(ORIGENS_SEGREDO)})")

    if origem == "COFRE_EXTERNO":
        if tipo != "SENHA":
            raise HTTPException(422, "cofre externo guarda a string de conexao completa: "
                                     "use tipo_autenticacao=SENHA")
        if not _tem_texto(corpo.uri_cofre) or not _tem_texto(corpo.nome_segredo):
            raise HTTPException(422, "cofre externo exige uri_cofre e nome_segredo")
        # Impede persistir um destino arbitrario para a identidade do coletor.
        # O suporte atual e somente Azure Key Vault. Ver ADR-0054.
        try:
            validar_uri_cofre_azure(corpo.uri_cofre)
        except ValueError as exc:
            raise HTTPException(422, f"uri_cofre invalida: {exc}") from exc
        if corpo.segredo:
            raise HTTPException(422, "com cofre externo o segredo NAO e guardado aqui - "
                                     "ele mora no cofre do cliente")
        if not corpo.provedor:
            raise HTTPException(422, "cofre externo exige provedor (quem hospeda o cofre)")
        if corpo.provedor.upper() != "AZURE":
            raise HTTPException(422, "cofre externo desse provedor ainda nao e suportado "
                                     "(implementado: AZURE)")
    elif tipo == "SENHA":                       # METASTORE
        if not _tem_texto(corpo.usuario_sql):
            raise HTTPException(422, "autenticacao por SENHA exige usuario_sql")
        if exigir_segredo and not corpo.segredo:
            raise HTTPException(422, "autenticacao por SENHA exige a senha (segredo)")
    elif origem == "METASTORE":                 # IDENTIDADE_FEDERADA
        if not _tem_texto(corpo.identidade_cliente) or not _tem_texto(corpo.identidade_tenant):
            raise HTTPException(422, "identidade federada exige identidade_cliente e identidade_tenant")
        if not _GUID.match(corpo.identidade_cliente) or not _GUID.match(corpo.identidade_tenant):
            raise HTTPException(422, "identidade_cliente e identidade_tenant devem ser GUIDs")
        if exigir_segredo and not corpo.segredo:
            raise HTTPException(422, "identidade federada exige o segredo da identidade")
        if not corpo.provedor:
            raise HTTPException(422, "identidade federada exige provedor")
    else:                                       # IDENTIDADE_FEDERADA + NENHUM
        # forma valida no MODELO; o coletor ainda nao a executa (S1) - recusar no
        # cadastro evita credencial que so falha na primeira coleta
        raise HTTPException(422, "identidade da propria maquina (sem segredo) ainda nao e "
                                 "suportada pelo coletor - use origem_segredo=METASTORE")
    return tipo, origem


def _campos_por_forma(corpo: CorpoCredencial, tipo: str, origem: str) -> tuple:
    """(usuario_sql, identidade_cliente, identidade_tenant, uri_cofre, nome_segredo)
    com os campos ALHEIOS a forma anulados - o CHECK do banco exige exatamente isso."""
    if origem == "COFRE_EXTERNO":
        return (None, None, None, validar_uri_cofre_azure(corpo.uri_cofre), corpo.nome_segredo)
    if tipo == "SENHA":
        return (corpo.usuario_sql, None, None, None, None)
    return (None, corpo.identidade_cliente, corpo.identidade_tenant, None, None)


def _validar_provedor(cur, provedor: str | None) -> str | None:
    """Provedor e cadastravel (ctrl.Provedor) - o produto nao decide em que nuvem
    (ou fora dela) o cliente roda. Gate igual ao de ctrl.Ambiente."""
    if not provedor:
        return None
    codigo = provedor.upper()
    cur.execute("SELECT 1 FROM ctrl.Provedor WHERE Codigo = ? AND Ativo = 1", codigo)
    if cur.fetchone() is None:
        raise HTTPException(422, f"Provedor inexistente ou inativo: {codigo} "
                                 f"(cadastre em Provedores primeiro)")
    return codigo


def _credencial_por_id(cur, credencial_id: int) -> dict:
    cur.execute(f"SELECT {_COLS_CREDENCIAL} FROM ctrl.Credencial WHERE CredencialId = ?",
                credencial_id)
    linhas = linhas_como_dict(cur)
    if not linhas:
        raise HTTPException(404, "Credencial nao encontrada")
    return linhas[0]


def _validar_credencial_da_fonte(cur, credencial_id: int, tipo_fonte: str) -> dict:
    credencial = _credencial_por_id(cur, credencial_id)
    if not credencial["EstaAtiva"]:
        raise HTTPException(422, "Credencial inativa - reative antes de usa-la")
    if str(credencial["TipoFonte"]).upper() != tipo_fonte:
        raise HTTPException(
            422,
            f"Credencial e da fonte {credencial['TipoFonte']}, mas o cadastro usa {tipo_fonte}",
        )
    return credencial


@router.get("/credenciais")
def listar_credenciais(usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    with cursor() as cur:
        where, params = acl.predicado_credencial(usuario)
        cur.execute(f"SELECT {_COLS_CREDENCIAL} FROM ctrl.Credencial c WHERE {where} ORDER BY NomeCredencial", *params)
        return {"itens": [acl.projetar_credencial(usuario, item) for item in linhas_como_dict(cur)]}


@router.get("/credenciais/{credencial_id}")
def obter_credencial(credencial_id: int, usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    with cursor() as cur:
        where, params = acl.predicado_credencial(usuario)
        if cur.execute(f"SELECT 1 FROM ctrl.Credencial c WHERE c.CredencialId=? AND ({where})",
                       credencial_id, *params).fetchone() is None:
            raise HTTPException(404, "Credencial nao encontrada")
        return acl.projetar_credencial(usuario, _credencial_por_id(cur, credencial_id))


@router.post("/credenciais", status_code=201,
             summary="Cadastrar credencial (o segredo entra cifrado e nao volta)")
def criar_credencial(corpo: CorpoCredencial, request: Request,
                     usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:   # segredo = ADMIN
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "credencial.gerir")
    from .crypto import cifrar_segredo

    tipo, origem = _validar_credencial(corpo, exigir_segredo=True)
    blob = cifrar_segredo(corpo.segredo) if origem == "METASTORE" else None
    usuario_sql, ident_cli, ident_ten, uri_cofre, nome_seg = _campos_por_forma(corpo, tipo, origem)
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "credencial.gerir", cur)
        provedor = _validar_provedor(cur, corpo.provedor)
        try:
            cur.execute(
                "INSERT INTO ctrl.Credencial (NomeCredencial, TipoFonte, TipoAutenticacao, "
                "OrigemSegredo, Provedor, UsuarioSql, IdentidadeCliente, IdentidadeTenant, "
                "UriCofre, NomeSegredo, SegredoCifrado, Descricao, EstaAtiva, AtualizadoPor) "
                "OUTPUT INSERTED.CredencialId VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                corpo.nome_credencial.strip(), corpo.tipo_fonte.upper(), tipo,
                origem, provedor, usuario_sql, ident_cli, ident_ten, uri_cofre, nome_seg,
                blob, corpo.descricao, 1 if corpo.esta_ativa else 0, usuario.email,
            )
            credencial_id = int(cur.fetchone()[0])
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe credencial com esse nome") from exc
        depois = _credencial_por_id(cur, credencial_id)   # sem segredo, por construcao
        auditoria.registrar(usuario, "CRIAR_CREDENCIAL", "ctrl.Credencial",
                            str(credencial_id), antes=None, depois=depois,
                            correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.put("/credenciais/{credencial_id}")
def editar_credencial(credencial_id: int, corpo: CorpoEditarCredencial, request: Request,
                      usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:   # segredo = ADMIN
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "credencial.gerir")
    from .crypto import cifrar_segredo

    tipo, origem = _validar_credencial(corpo, exigir_segredo=False)
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "credencial.gerir", cur)
        antes = _credencial_por_id(cur, credencial_id)
        if antes["versao_credencial"].upper() != corpo.versao_esperada.upper():
            _conflito_credencial()
        provedor = _validar_provedor(cur, corpo.provedor)
        # mudar a FORMA (tipo ou origem) troca o que o segredo significa: exigir
        # o novo evita credencial que carrega blob de outra forma
        mudou_forma = (tipo != antes["TipoAutenticacao"] or origem != antes["OrigemSegredo"])
        if mudou_forma and origem == "METASTORE" and not corpo.segredo:
            raise HTTPException(422, "Trocar a forma de autenticacao exige informar o segredo")
        usuario_sql, ident_cli, ident_ten, uri_cofre, nome_seg = _campos_por_forma(corpo, tipo, origem)
        base_sql = (
            "UPDATE ctrl.Credencial SET NomeCredencial=?, TipoFonte=?, TipoAutenticacao=?, "
            "OrigemSegredo=?, Provedor=?, UsuarioSql=?, IdentidadeCliente=?, IdentidadeTenant=?, "
            "UriCofre=?, NomeSegredo=?, Descricao=?, EstaAtiva=?, AtualizadoPor=?, "
            "AtualizadoEm=SYSUTCDATETIME()"
        )
        params: list = [corpo.nome_credencial.strip(), corpo.tipo_fonte.upper(), tipo,
                        origem, provedor, usuario_sql, ident_cli, ident_ten, uri_cofre,
                        nome_seg, corpo.descricao, 1 if corpo.esta_ativa else 0, usuario.email]
        if origem != "METASTORE":
            base_sql += ", SegredoCifrado=NULL"        # segredo saiu daqui: blob local sai junto
        elif corpo.segredo:
            base_sql += ", SegredoCifrado=?"
            params.append(cifrar_segredo(corpo.segredo))
        params.extend([credencial_id, bytes.fromhex(corpo.versao_esperada[3:])])
        try:
            alterada = cur.execute(
                base_sql + " OUTPUT INSERTED.CredencialId "
                "WHERE CredencialId=? AND VersaoCredencial=?", *params,
            ).fetchone()
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Nome de credencial ja usado") from exc
        if alterada is None:
            _conflito_credencial()
        depois = _credencial_por_id(cur, credencial_id)
        auditoria.registrar(usuario, "EDITAR_CREDENCIAL", "ctrl.Credencial",
                            str(credencial_id), antes=antes, depois=depois,
                            correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.get("/provedores", summary="Provedores cadastrados (dropdown de credencial)")
def listar_provedores(usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    """A21: de quem e a infraestrutura. Cadastravel como ctrl.Ambiente - o
    produto nao decide em que nuvem (ou fora dela) o cliente roda."""
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "credencial.gerir")
    with cursor() as cur:
        cur.execute("SELECT Codigo, Nome, Ativo, AtualizadoEm FROM ctrl.Provedor "
                    "ORDER BY Ativo DESC, Codigo")
        return {"itens": linhas_como_dict(cur)}


class CorpoProvedor(BaseModel):
    codigo: str = Field(min_length=2, max_length=20)
    nome: str = Field(min_length=1, max_length=80)
    ativo: bool = True


@router.post("/provedores", status_code=201)
def criar_provedor(corpo: CorpoProvedor, request: Request,
                   usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "credencial.gerir")
    codigo = corpo.codigo.upper()
    if not re.match(r"^[A-Z0-9][A-Z0-9_\-]*$", codigo):
        raise HTTPException(422, "codigo deve ser alfanumerico maiusculo (ex.: AWS, ORACLE_CLOUD)")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "credencial.gerir", cur)
        try:
            cur.execute("INSERT INTO ctrl.Provedor (Codigo, Nome, Ativo) VALUES (?,?,?)",
                        codigo, corpo.nome.strip(), 1 if corpo.ativo else 0)
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, f"Provedor {codigo} ja existe") from exc
        auditoria.registrar(usuario, "CRIAR_PROVEDOR", "ctrl.Provedor", codigo,
                            antes=None, depois={"codigo": codigo, "nome": corpo.nome},
                            correlacao_id=_correlacao(request), cur=cur)
    return {"Codigo": codigo, "Nome": corpo.nome.strip(), "Ativo": corpo.ativo}


# =================================== AMBIENTES =================================
# Ambientes cadastraveis (sql/00), nomenclatura LIVRE. "Produtivo" (EhProducao) e
# o unico bit de semantica que o sistema interpreta - destaque de producao dirigido
# por dado, nao mais por '=== PRD'. Chave natural = Sigla (FK de ctrl.Fonte). Sem
# DELETE: desativar (Ativo) e o caminho, como nas demais entidades.
_SIGLA_AMBIENTE = re.compile(r"^[A-Z0-9][A-Z0-9_\-]*$")


class CorpoAmbiente(BaseModel):
    sigla: str = Field(min_length=1, max_length=20)
    nome: str = Field(min_length=1, max_length=60)
    eh_producao: bool = False
    ordem: int = Field(default=100, ge=0, le=9999)
    ativo: bool = True

    @field_validator("sigla", "nome", mode="before")
    @classmethod
    def normalizar_textos(cls, valor):
        return _texto_normalizado(valor)


def _ambiente_por_sigla(cur, sigla: str) -> dict:
    cur.execute("SELECT Sigla, Nome, EhProducao, Ordem, Ativo, AtualizadoPor, AtualizadoEm "
                "FROM ctrl.Ambiente WHERE Sigla = ?", sigla)
    linhas = linhas_como_dict(cur)
    if not linhas:
        raise HTTPException(404, "Ambiente nao encontrado")
    return linhas[0]


def _validar_ambiente(cur, sigla: str) -> None:
    """Gate do cadastro de fonte: a sigla precisa existir em ctrl.Ambiente. A FK
    tambem barra no banco, mas aqui o 422 e claro (em vez de um 409 generico)."""
    # Web#12/AP32: a UI filtra inativos, mas a API aceitava - fonte nascia num
    # ambiente desativado. Ativo=1 e requisito, nao cosmetica da tela.
    cur.execute("SELECT 1 FROM ctrl.Ambiente WHERE Sigla = ? AND Ativo = 1", sigla)
    if cur.fetchone() is None:
        raise HTTPException(422, f"Ambiente inexistente ou inativo: {sigla} (cadastre/reative em Ambientes primeiro)")


@router.post("/ambientes", status_code=201)
def criar_ambiente(corpo: CorpoAmbiente, request: Request,
                   usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.ambientes")
    sigla = corpo.sigla.strip().upper()
    if not _SIGLA_AMBIENTE.match(sigla):
        raise HTTPException(422, "Sigla deve ser MAIUSCULA/numeros (ex.: DEV, STAGING, PRD-BR)")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "admin.ambientes", cur)
        try:
            cur.execute(
                "INSERT INTO ctrl.Ambiente (Sigla, Nome, EhProducao, Ordem, Ativo, "
                "AtualizadoPor, AtualizadoEm) VALUES (?,?,?,?,?,?,SYSUTCDATETIME())",
                sigla, corpo.nome.strip(), 1 if corpo.eh_producao else 0,
                corpo.ordem, 1 if corpo.ativo else 0, usuario.email,
            )
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, f"Ja existe ambiente com a sigla {sigla}") from exc
        depois = _ambiente_por_sigla(cur, sigla)
        auditoria.registrar(usuario, "CRIAR_AMBIENTE", "ctrl.Ambiente", sigla,
                            antes=None, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.put("/ambientes/{sigla}")
def editar_ambiente(sigla: str, corpo: CorpoAmbiente, request: Request,
                    usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    # a Sigla e a PK (e a FK da Fonte) - nao se renomeia; corpo.sigla e ignorado
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.ambientes")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "admin.ambientes", cur)
        antes = _ambiente_por_sigla(cur, sigla)
        cur.execute(
            "UPDATE ctrl.Ambiente SET Nome=?, EhProducao=?, Ordem=?, Ativo=?, "
            "AtualizadoPor=?, AtualizadoEm=SYSUTCDATETIME() WHERE Sigla=?",
            corpo.nome.strip(), 1 if corpo.eh_producao else 0, corpo.ordem,
            1 if corpo.ativo else 0, usuario.email, sigla,
        )
        depois = _ambiente_por_sigla(cur, sigla)
        auditoria.registrar(usuario, "EDITAR_AMBIENTE", "ctrl.Ambiente", sigla,
                            antes=antes, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


# ==================================== FONTES ===================================
HOSPEDAGENS = ["VM", "ON_PREMISE", "GERENCIADO", "CONTAINER"]


def _hospedagem(corpo: CorpoFonte | CorpoEditarFonte) -> str | None:
    """A21: informativa e opcional - a coleta nao muda com ela (as consultas sao
    do ENGINE; conectividade vive em nome_servidor). Registrar ajuda quem opera
    parque misto a saber o que esta olhando."""
    if not corpo.hospedagem:
        return None
    valor = corpo.hospedagem.upper()
    if valor not in HOSPEDAGENS:
        raise HTTPException(422, f"hospedagem invalida: {corpo.hospedagem} "
                                 f"(use {', '.join(HOSPEDAGENS)})")
    return valor


def _fonte_por_id(cur, fonte_id: int) -> dict:
    cur.execute("""
        SELECT FonteId, TipoFonte, Hospedagem, NomeFonte, NomeServidor, Ambiente,
               Descricao, EstaAtiva, ColecaoId, CredencialId, VersaoFonte, EmpresaId, Localizacao, ModeloServico
        FROM ctrl.Fonte
        WHERE FonteId = ?
    """, fonte_id)
    linhas = linhas_como_dict(cur)
    if not linhas:
        raise HTTPException(404, "Fonte nao encontrada")
    fonte = linhas[0]
    fonte["versao_fonte"] = token_fonte(fonte.pop("VersaoFonte"))
    return fonte


def _conflito_fonte(fonte_id: int, usuario: Usuario, request: Request) -> None:
    log.info(
        "conflito_fonte",
        fonte_id=fonte_id,
        usuario=usuario.email,
        correlacao_id=_correlacao(request),
    )
    raise HTTPException(
        409,
        {
            "codigo": "FONTE_VERSAO_DIVERGENTE",
            "mensagem": "A fonte foi alterada desde a leitura; recarregue antes de salvar",
        },
    )


def _exigir_teste_ok(cur, servidor: str, credencial_id: int | None, *, usuario=None, ambiente=None) -> None:
    """GATE do cadastro (pedido do time, 2026-07-21): fonte SO e gravada com um
    TESTE_CONEXAO OK recente para (servidor, credencial) - executado pelo
    COLETOR via fila. Sem OK dentro da janela, o cadastro e recusado."""
    if usuario is not None and acl.moderno(usuario):
        row = cur.execute(
            "SELECT TOP 1 1 FROM ctrl.SolicitacaoExecucao s "
            "JOIN web.AutorizacaoSolicitacao x ON x.SolicitacaoId=s.SolicitacaoId "
            "WHERE s.Dominio='TESTE_CONEXAO' AND s.Status='CONSUMIDA' "
            "AND s.ServidorAlvo=? AND s.CredencialId=? AND x.PessoaId=? AND x.Ambiente=? "
            "AND web.fn_SolicitacaoAutorizada(s.SolicitacaoId,SYSUTCDATETIME())=1 "
            "AND s.ResultadoResumo LIKE 'OK:%' "
            "AND s.ConsumidaEm>=DATEADD(MINUTE,-10,SYSUTCDATETIME())",
            servidor, credencial_id, usuario.pessoa_id, ambiente.upper(),
        ).fetchone()
        if row is None:
            raise HTTPException(422, "Execute novamente o teste deste destino com sua conta")
        return
    cur.execute("""
        SELECT TOP 1 1 FROM ctrl.SolicitacaoExecucao
        WHERE Dominio = 'TESTE_CONEXAO' AND Status = 'CONSUMIDA'
          AND ServidorAlvo = ?
          AND ((CredencialId IS NULL AND ? IS NULL) OR CredencialId = ?)
          AND ResultadoResumo LIKE 'OK:%'
          AND ConsumidaEm >= DATEADD(MINUTE, -10, SYSUTCDATETIME())
        ORDER BY SolicitacaoId DESC
    """, servidor, credencial_id, credencial_id)
    if cur.fetchone() is None:
        raise HTTPException(
            422,
            "Conexao nao validada: e obrigatorio um teste de conexao COM SUCESSO "
            "para este servidor e credencial antes de salvar (veredito vale 10 min).",
        )


_PADRAO_SERVIDOR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]*,(\d{1,5})$")


def _validar_servidor(nome_servidor: str) -> None:
    """Regra do produto (decisao do time, 2026-07-21): cadastro SEMPRE como FQDN,porta.
    host\\instancia depende de resolucao DNS + SQL Browser (UDP 1434) e falha em
    redes segmentadas; FQDN + porta TCP fixa conecta sempre."""
    m = _PADRAO_SERVIDOR.match(nome_servidor.strip())
    if not m or not (1 <= int(m.group(1)) <= 65535):
        raise HTTPException(
            422,
            "Servidor deve ser FQDN,porta (ex.: servidor.dominio.com,1433). "
            "Instancia nomeada (host\\instancia) depende de DNS/SQL Browser - "
            "use o FQDN e a porta TCP fixa da instancia.",
        )


def _validar_colecao(cur, colecao_id: int | None) -> None:
    if colecao_id is None:
        return
    cur.execute("SELECT 1 FROM ctrl.Colecao WHERE ColecaoId = ?", colecao_id)
    if cur.fetchone() is None:
        raise HTTPException(422, "Colecao inexistente")


def _contexto_inventario(cur, corpo: CorpoFonte | CorpoEditarFonte, antes: dict | None = None) -> tuple:
    # Clientes anteriores omitem os novos campos: isso NAO limpa o cadastro.
    campos = (("empresa_id", "EmpresaId"), ("localizacao", "Localizacao"),
              ("modelo_servico", "ModeloServico"))
    valores = [getattr(corpo, campo) if antes is None or campo in corpo.model_fields_set
               else antes[chave] for campo, chave in campos]
    empresa_id = valores[0]
    if empresa_id is not None:
        cur.execute("SELECT EstaAtiva FROM ctrl.Empresa WITH (UPDLOCK, HOLDLOCK) WHERE EmpresaId=?", empresa_id)
        empresa = cur.fetchone()
        if empresa is None or (not empresa[0] and (antes is None or antes["EmpresaId"] != empresa_id)):
            raise HTTPException(422, "Selecione uma empresa ativa cadastrada")
    return tuple(valores)


@router.post("/fontes", status_code=201, response_model=RespostaFonteConfiguracao,
             summary="Cadastrar fonte (exige teste de conexao recente)")
def criar_fonte(corpo: CorpoFonte, request: Request,
                usuario: Usuario = Depends(acl.usuario_gestao)) -> RespostaFonteConfiguracao:
    tipo_fonte = _validar_tipo_fonte(corpo.tipo_fonte)
    _validar_servidor(corpo.nome_servidor)
    servidor = corpo.nome_servidor.strip()
    with transacao() as cur:
        acl.destino(usuario, cur, corpo.ambiente)
        acl.credencial(usuario, corpo.credencial_id, cur)
        _validar_ambiente(cur, corpo.ambiente.upper())
        _validar_colecao(cur, corpo.colecao_id)
        if corpo.credencial_id is not None:
            _validar_credencial_da_fonte(cur, corpo.credencial_id, tipo_fonte)
        _exigir_teste_ok(cur, servidor, corpo.credencial_id, usuario=usuario, ambiente=corpo.ambiente)
        contexto = _contexto_inventario(cur, corpo)
        try:
            cur.execute(
                "INSERT INTO ctrl.Fonte (TipoFonte, Hospedagem, NomeFonte, NomeServidor, Ambiente, "
                "Descricao, EstaAtiva, ColecaoId, CredencialId, EmpresaId, Localizacao, ModeloServico) OUTPUT INSERTED.FonteId "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                tipo_fonte, _hospedagem(corpo), corpo.nome_fonte, servidor,
                corpo.ambiente.upper(), corpo.descricao, 1 if corpo.esta_ativa else 0,
                corpo.colecao_id, corpo.credencial_id, *contexto,
            )
            fonte_id = int(cur.fetchone()[0])
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe fonte com esse tipo + servidor") from exc
        depois = _fonte_por_id(cur, fonte_id)
        if corpo.escopo_bancos is not None:
            _, politica_criada = gravar_politica(cur, usuario, fonte_id, corpo.escopo_bancos,
                            {"servidor": servidor, "credencial_id": corpo.credencial_id,
                             "ambiente": corpo.ambiente, "fonte_id": None})
            auditoria.registrar(usuario, "CRIAR_ESCOPO_COLETA", "ctrl.FonteEscopoColeta", str(fonte_id),
                                antes=None, depois=politica_criada,
                                correlacao_id=_correlacao(request), cur=cur)
        auditoria.registrar(usuario, "CRIAR_FONTE", "ctrl.Fonte", str(fonte_id),
                            antes=None, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return RespostaFonteConfiguracao(versao_contrato=2, **depois)


@router.put("/fontes/{fonte_id}", response_model=RespostaFonteConfiguracao)
def editar_fonte(fonte_id: int, corpo: CorpoEditarFonte, request: Request,
                 usuario: Usuario = Depends(acl.usuario_gestao)) -> RespostaFonteConfiguracao:
    tipo_fonte = _validar_tipo_fonte(corpo.tipo_fonte)
    _validar_servidor(corpo.nome_servidor)
    servidor = corpo.nome_servidor.strip()
    versao_esperada = rowversion_fonte(corpo.versao_esperada)
    with transacao() as cur:
        # A mudanca de ambiente altera a heranca e invalida delegacoes.
        # Tome o lock de revisao antes da fonte, inclusive no modo dev.
        travar_politica_escrita(usuario, cur, atualiza_politica=True)
        acl.alvo(usuario, cur, "fonte.gerir", fonte_id)
        antes = _fonte_por_id(cur, fonte_id)
        if acl.moderno(usuario):
            if (servidor.lower() != antes["NomeServidor"].strip().lower()
                    or tipo_fonte != antes["TipoFonte"]):
                raise HTTPException(422, "Uma nova origem exige cadastrar uma nova fonte")
            if corpo.ambiente.upper() != antes["Ambiente"]:
                acl.destino(usuario, cur, corpo.ambiente)
            acl.credencial(usuario, corpo.credencial_id, cur)
        if rowversion_fonte(antes["versao_fonte"]) != versao_esperada:
            _conflito_fonte(fonte_id, usuario, request)
        _validar_ambiente(cur, corpo.ambiente.upper())
        _validar_colecao(cur, corpo.colecao_id)
        if corpo.credencial_id is not None:
            _validar_credencial_da_fonte(cur, corpo.credencial_id, tipo_fonte)
        # gate tambem na edicao, mas SO quando muda o que afeta a conexao
        # (servidor ou credencial) - renomear/mover de colecao nao re-testa
        mudou_conexao = (
            servidor.lower() != str(antes["NomeServidor"]).strip().lower()
            or corpo.credencial_id != antes["CredencialId"]
        )
        if mudou_conexao:
            # A prova da nova credencial pertence a fonte ainda no ambiente
            # atual; o destino foi autorizado separadamente acima. Exigir aqui
            # o ambiente futuro impede mover e trocar credencial no mesmo PUT.
            _exigir_teste_ok(cur, servidor, corpo.credencial_id, usuario=usuario, ambiente=antes["Ambiente"])
        contexto = _contexto_inventario(cur, corpo, antes)
        try:
            atualizada = cur.execute(
                # SQL34 possui trigger de invalidacao: OUTPUT exige INTO.
                # O SELECT conserva o resultado pontual do CAS sem depender
                # da contagem de linhas das alteracoes internas do trigger.
                "SET NOCOUNT ON; DECLARE @Atualizadas TABLE(FonteId INT); "
                "UPDATE ctrl.Fonte SET TipoFonte=?, Hospedagem=?, NomeFonte=?, NomeServidor=?, "
                "Ambiente=?, Descricao=?, EstaAtiva=?, ColecaoId=?, CredencialId=?, EmpresaId=?, Localizacao=?, ModeloServico=? "
                "OUTPUT INSERTED.FonteId INTO @Atualizadas WHERE FonteId=? AND VersaoFonte=?; "
                "SELECT FonteId FROM @Atualizadas;",
                tipo_fonte, _hospedagem(corpo), corpo.nome_fonte, servidor,
                corpo.ambiente.upper(), corpo.descricao, 1 if corpo.esta_ativa else 0,
                corpo.colecao_id, corpo.credencial_id, *contexto, fonte_id, versao_esperada,
            ).fetchone()
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe fonte com esse tipo + servidor") from exc
        if atualizada is None:
            _conflito_fonte(fonte_id, usuario, request)
        depois = _fonte_por_id(cur, fonte_id)
        auditoria.registrar(usuario, "EDITAR_FONTE", "ctrl.Fonte", str(fonte_id),
                            antes=antes, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return RespostaFonteConfiguracao(versao_contrato=2, **depois)


class CorpoTesteConexao(BaseModel):
    descobrir_bancos: bool = False
    ambiente: str | None = Field(default=None, min_length=1, max_length=20)
    fonte_id: int | None = Field(default=None, gt=0)
    nome_servidor: str = Field(min_length=1, max_length=256)
    credencial_id: int | None = Field(default=None, gt=0)

    @field_validator("nome_servidor", mode="before")
    @classmethod
    def normalizar_servidor(cls, valor):
        return _texto_normalizado(valor)


def _exigir_scheduler_interativo(cur) -> None:
    """Recusa fila sem uma volta recente e saudavel do consumidor interativo."""
    cur.execute(
        "SELECT COL_LENGTH('ctrl.BatimentoColetor', 'UltimoTickInterativoEm')"
    )
    if cur.fetchval() is None:
        # Rollout tolerante: backend novo em schema ainda antigo nao explode em
        # 500 nem aceita trabalho sem consumidor observavel; apenas falha fechado.
        raise HTTPException(
            503,
            "Faixa interativa do scheduler sem batimento recente",
            headers={"Retry-After": "5"},
        )
    cur.execute("""
        SELECT h.UltimoTickInterativoEm,
               AtrasoSeg = DATEDIFF_BIG(
                   SECOND, h.UltimoTickInterativoEm, SYSUTCDATETIME()),
               p.LimiarSeg
        FROM (
            SELECT UltimoTickInterativoEm = MAX(UltimoTickInterativoEm)
            FROM ctrl.BatimentoColetor
            WHERE Nome LIKE 'scheduler:%'
        ) AS h
        CROSS JOIN (
            SELECT LimiarSeg = COALESCE(
                (SELECT CASE WHEN TRY_CONVERT(INT, Valor) > 0
                             THEN TRY_CONVERT(INT, Valor) END
                 FROM ctrl.ParametroSistema
                 WHERE Nome = 'BatimentoLimiarSeg'),
                300
            )
        ) AS p
    """)
    batimento = cur.fetchone()
    indisponivel = (
        batimento is None
        or batimento.UltimoTickInterativoEm is None
        or batimento.AtrasoSeg is None
        or int(batimento.AtrasoSeg) > int(batimento.LimiarSeg)
    )
    if indisponivel:
        raise HTTPException(
            503,
            "Faixa interativa do scheduler sem batimento recente",
            headers={"Retry-After": "5"},
        )


@router.post("/fontes/testar-conexao", status_code=201,
             response_model=RespostaTesteConexao,
             responses={503: RESPOSTA_SERVICO_INDISPONIVEL},
             summary="Enfileirar teste de conexao (executado pelo coletor)")
def testar_conexao(corpo: CorpoTesteConexao, request: Request,
                   usuario: Usuario = Depends(acl.usuario_gestao)) -> RespostaTesteConexao:
    """PRE-teste do cadastro: enfileira TESTE_CONEXAO por SERVIDOR (a fonte ainda
    nao existe). Quem conecta e o COLETOR, na faixa rapida (~5s); a UI faz poll
    em GET /gestao/solicitacoes/{id} e so libera o salvar com veredito OK."""
    _validar_servidor(corpo.nome_servidor)
    servidor = corpo.nome_servidor.strip()
    with transacao() as cur:
        destino = acl.destino(usuario, cur, corpo.ambiente, corpo.fonte_id)
        acl.credencial(usuario, corpo.credencial_id, cur)
        if destino is not None and corpo.fonte_id is not None:
            atual = _fonte_por_id(cur, corpo.fonte_id)
            if servidor.lower() != atual["NomeServidor"].strip().lower():
                raise HTTPException(422, "O teste deve usar o servidor cadastrado desta fonte")
        if corpo.credencial_id is not None:
            _validar_credencial_da_fonte(cur, corpo.credencial_id, "SQLSERVER")
        _exigir_scheduler_interativo(cur)
        chave = acl.chave_teste(cur, usuario, corpo, destino)
        try:
            if chave is not None:
                cur.execute(
                    "INSERT INTO ctrl.SolicitacaoExecucao (Dominio,SolicitadoPor,ServidorAlvo,"
                    "CredencialId,ChaveTesteAutorizado) OUTPUT INSERTED.SolicitacaoId "
                    "VALUES ('TESTE_CONEXAO',?,?,?,?)",
                    usuario.email, servidor, corpo.credencial_id, chave,
                )
            else:
                cur.execute(
                    "INSERT INTO ctrl.SolicitacaoExecucao (Dominio, SolicitadoPor, ServidorAlvo, "
                    "CredencialId) OUTPUT INSERTED.SolicitacaoId VALUES ('TESTE_CONEXAO', ?, ?, ?)",
                    usuario.email, servidor, corpo.credencial_id,
                )
            solicitacao_id = int(cur.fetchone()[0])
            acl.registrar_evidencia(cur, usuario, solicitacao_id, "fonte.gerir",
                                    ambiente=destino.ambiente if destino else None,
                                    credencial_id=corpo.credencial_id, fonte_id=corpo.fonte_id)
        except pyodbc.IntegrityError as exc:
            if acl.moderno(usuario) and not _integridade_duplicada(exc):
                raise
            if acl.moderno(usuario):
                row = cur.execute(
                    "SELECT s.SolicitacaoId FROM ctrl.SolicitacaoExecucao s "
                    "JOIN web.AutorizacaoSolicitacao x ON x.SolicitacaoId=s.SolicitacaoId "
                    "WHERE s.Status='PENDENTE' AND s.ChaveTesteAutorizado=? AND x.PessoaId=?",
                    chave, usuario.pessoa_id,
                ).fetchone()
                if row is None:
                    raise HTTPException(409, "O teste concorrente mudou; solicite novamente") from None
                if corpo.descobrir_bancos:
                    solicitar_descoberta(cur, int(row[0]))
                return RespostaTesteConexao(solicitacao_id=int(row[0]))
            # pedido identico ja PENDENTE (indice unico) - o poll continua nele
            cur.execute(
                "SELECT TOP 1 SolicitacaoId FROM ctrl.SolicitacaoExecucao "
                "WHERE Dominio='TESTE_CONEXAO' AND Status='PENDENTE' AND ServidorAlvo=? "
                "AND ((CredencialId IS NULL AND ? IS NULL) OR CredencialId=?) "
                "ORDER BY SolicitacaoId DESC",
                servidor, corpo.credencial_id, corpo.credencial_id,
            )
            row = cur.fetchone()
            if row is None:                            # corrida rara: consumida no meio
                raise HTTPException(409, "Pedido concorrente consumido - teste novamente") from None
            solicitacao_id = int(row[0])
        if corpo.descobrir_bancos:
            solicitar_descoberta(cur, solicitacao_id)
        auditoria.registrar(usuario, "TESTAR_CONEXAO", "ctrl.SolicitacaoExecucao",
                            str(solicitacao_id), antes=None,
                            depois={"servidor": servidor, "credencial_id": corpo.credencial_id},
                            correlacao_id=_correlacao(request), cur=cur)
    return RespostaTesteConexao(solicitacao_id=solicitacao_id)


# ==================================== COLECOES =================================
class CorpoColecao(BaseModel):
    nome: str = Field(min_length=1, max_length=128)
    colecao_pai_id: int | None = Field(default=None, gt=0)
    descricao: str | None = Field(default=None, max_length=400)

    @field_validator("nome", mode="before")
    @classmethod
    def normalizar_nome(cls, valor):
        return _texto_normalizado(valor)

    @field_validator("descricao", mode="before")
    @classmethod
    def normalizar_descricao(cls, valor):
        return _texto_opcional_normalizado(valor)


def _colecao_por_id(cur, colecao_id: int) -> dict:
    cur.execute("SELECT ColecaoId, ColecaoPaiId, Nome, Descricao FROM ctrl.Colecao WHERE ColecaoId = ?",
                colecao_id)
    linhas = linhas_como_dict(cur)
    if not linhas:
        raise HTTPException(404, "Colecao nao encontrada")
    return linhas[0]


def _bloquear_arvore_colecoes(cur) -> None:
    """Serializa as escritas estruturais ate o commit da transacao curta.

    Grupos sao organizacao administrativa de baixo volume. Um lock de tabela
    evita janelas entre validar ancestrais e gravar, inclusive na arvore vazia.
    Leitores RCSI continuam vendo o ultimo estado confirmado.
    """
    cur.execute("SELECT COUNT_BIG(*) FROM ctrl.Colecao WITH (TABLOCKX, HOLDLOCK)").fetchval()
    while cur.nextset():
        pass


def _validar_novo_pai(cur, colecao_id: int | None, novo_pai_id: int | None) -> None:
    """Anti-ciclo: o novo pai nao pode ser a propria colecao nem um descendente dela."""
    if novo_pai_id is None:
        return
    if novo_pai_id == colecao_id:
        raise HTTPException(422, "Uma colecao nao pode ser pai de si mesma")
    cur.execute("SELECT ColecaoId, ColecaoPaiId FROM ctrl.Colecao")
    pai_de = {int(l["ColecaoId"]): l["ColecaoPaiId"] for l in linhas_como_dict(cur)}
    if novo_pai_id not in pai_de:
        raise HTTPException(422, "Colecao pai inexistente")
    atual = novo_pai_id
    visitados: set[int] = set()
    while atual is not None:                        # sobe a cadeia do novo pai
        if atual == colecao_id:
            raise HTTPException(422, "Movimento criaria um ciclo na arvore de colecoes")
        if atual in visitados or atual not in pai_de:
            raise HTTPException(409, "Arvore de colecoes invalida; corrija os pais antes de mover")
        visitados.add(int(atual))
        atual = pai_de[int(atual)]


@router.post("/colecoes", status_code=201)
def criar_colecao(corpo: CorpoColecao, request: Request,
                  usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.parametros")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "admin.parametros", cur)
        _bloquear_arvore_colecoes(cur)
        if corpo.colecao_pai_id is not None:
            _colecao_por_id(cur, corpo.colecao_pai_id)   # 404 se pai nao existe
            _validar_novo_pai(cur, None, corpo.colecao_pai_id)
        try:
            cur.execute(
                "INSERT INTO ctrl.Colecao (ColecaoPaiId, Nome, Descricao, AtualizadoPor) "
                "OUTPUT INSERTED.ColecaoId VALUES (?,?,?,?)",
                corpo.colecao_pai_id, corpo.nome, corpo.descricao, usuario.email,
            )
            colecao_id = int(cur.fetchone()[0])
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe colecao com esse nome nesse nivel") from exc
        depois = _colecao_por_id(cur, colecao_id)
        auditoria.registrar(usuario, "CRIAR_COLECAO", "ctrl.Colecao", str(colecao_id),
                            antes=None, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.put("/colecoes/{colecao_id}")
def editar_colecao(colecao_id: int, corpo: CorpoColecao, request: Request,
                   usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.parametros")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "admin.parametros", cur)
        _bloquear_arvore_colecoes(cur)
        antes = _colecao_por_id(cur, colecao_id)
        _validar_novo_pai(cur, colecao_id, corpo.colecao_pai_id)
        try:
            cur.execute(
                "UPDATE ctrl.Colecao SET Nome=?, ColecaoPaiId=?, Descricao=?, "
                "AtualizadoPor=?, AtualizadoEm=SYSUTCDATETIME() WHERE ColecaoId=?",
                corpo.nome, corpo.colecao_pai_id, corpo.descricao, usuario.email, colecao_id,
            )
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe colecao com esse nome nesse nivel") from exc
        depois = _colecao_por_id(cur, colecao_id)
        auditoria.registrar(usuario, "EDITAR_COLECAO", "ctrl.Colecao", str(colecao_id),
                            antes=antes, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.delete("/colecoes/{colecao_id}")
def excluir_colecao(colecao_id: int, request: Request,
                    usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    """EXCECAO pontual a regra 'sem DELETE' (decisao do time): colecao e
    organizacao pura, sem historico de governanca pendurado. So exclui VAZIA -
    com subcolecoes ou fontes dentro, 409 amigavel (e as FKs barrariam de
    qualquer forma)."""
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.parametros")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "admin.parametros", cur)
        _bloquear_arvore_colecoes(cur)
        antes = _colecao_por_id(cur, colecao_id)
        cur.execute("SELECT COUNT(*) FROM ctrl.Colecao WHERE ColecaoPaiId = ?", colecao_id)
        subcolecoes = int(cur.fetchone()[0])
        cur.execute("SELECT COUNT(*) FROM ctrl.Fonte WHERE ColecaoId = ?", colecao_id)
        fontes = int(cur.fetchone()[0])
        if subcolecoes or fontes:
            raise HTTPException(
                409,
                f"Colecao nao esta vazia ({subcolecoes} subcolecao(oes), {fontes} fonte(s)) - "
                "mova ou esvazie antes de excluir.",
            )
        try:
            cur.execute("DELETE FROM ctrl.Colecao WHERE ColecaoId = ?", colecao_id)
        except pyodbc.IntegrityError as exc:
            # TOCTOU (auditoria 2026-08-11): algo entrou na colecao ENTRE os
            # COUNTs e o DELETE - a FK barrou; 409 amigavel, nao 500
            raise HTTPException(
                409, "Colecao deixou de estar vazia durante a exclusao - tente de novo.",
            ) from exc
        auditoria.registrar(usuario, "EXCLUIR_COLECAO", "ctrl.Colecao", str(colecao_id),
                            antes=antes, depois=None, correlacao_id=_correlacao(request), cur=cur)
    return {"excluida": colecao_id}


# =================================== JANELAS ==================================
# Cron NOMEADO e reutilizavel (ctrl.Janela, sql/00). Uma janela e usada por N
# agendas; o fuso e IANA e o disparo e avaliado nesse fuso (cron.py). Sem DELETE:
# Ativo=0 e KILL SWITCH - desativar PAUSA todas as N agendas (a UI confirma).
def _preview_cron(expressao: str, fuso: str) -> list[str]:
    """Preview dos 5 proximos disparos (fuso local + UTC). Cron/fuso invalidos ->
    422 ANTES de salvar (o disparo real usa a MESMA logica, cron.proximos_utc)."""
    if not fuso_valido(fuso):
        raise HTTPException(422, f"Fuso horario invalido (use IANA, ex.: America/Sao_Paulo): {fuso}")
    try:
        return preview_cron(expressao, fuso, 5)
    except (ValueError, KeyError) as exc:
        raise HTTPException(422, f"Expressao cron invalida: {exc}") from exc


def _integridade_duplicada(exc: pyodbc.IntegrityError) -> bool:
    """Traduz somente as duas violacoes de unicidade nativas do SQL Server."""
    return re.search(r"\b(?:2601|2627)\b", str(exc)) is not None


def _janela_por_id(cur, janela_id: int, *, bloquear: bool = False) -> dict:
    dica = " WITH (UPDLOCK, HOLDLOCK)" if bloquear else ""
    cur.execute(
        "SELECT JanelaId, Nome, ExpressaoCron, FusoHorario, Descricao, Ativo, "
        f"AtualizadoPor, AtualizadoEm, VersaoJanela FROM ctrl.Janela{dica} "
        "WHERE JanelaId = ?",
        janela_id,
    )
    linhas = linhas_como_dict(cur)
    if not linhas:
        raise HTTPException(404, "Janela nao encontrada")
    janela = linhas[0]
    janela["versao_janela"] = token_janela(janela.pop("VersaoJanela"))
    return janela


def _conflito_janela(janela_id: int, usuario: Usuario, request: Request) -> None:
    log.info(
        "conflito_janela",
        janela_id=janela_id,
        usuario=usuario.email,
        correlacao_id=_correlacao(request),
    )
    raise HTTPException(
        409,
        {
            "codigo": "JANELA_VERSAO_DIVERGENTE",
            "mensagem": "O horario recorrente mudou desde a leitura; recarregue antes de salvar",
        },
    )


def _conflito_impacto_janela(
    janela_id: int,
    impacto_atual: int,
    usuario: Usuario,
    request: Request,
) -> None:
    log.info(
        "conflito_impacto_janela",
        janela_id=janela_id,
        impacto_atual=impacto_atual,
        usuario=usuario.email,
        correlacao_id=_correlacao(request),
    )
    raise HTTPException(
        409,
        {
            "codigo": "JANELA_IMPACTO_DIVERGENTE",
            "mensagem": "A quantidade de agendamentos vinculados mudou; revise o impacto antes de salvar",
            "impacto_atual": impacto_atual,
        },
    )


def _travar_agendas_da_janela(cur, janela_id: int) -> int:
    """Protege o conjunto e seus phantoms ate o commit; inclui agendas inativas."""
    cur.execute(
        "SELECT AgendaId FROM ctrl.Agenda WITH "
        "(UPDLOCK, HOLDLOCK, INDEX(IX_ctrl_Agenda_JanelaId)) "
        "WHERE JanelaId = ? ORDER BY AgendaId",
        janela_id,
    )
    return len(cur.fetchall())


@router.post("/janelas/testar-cron")
def testar_cron(corpo: CorpoTesteCron, usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    """Preview usado pelo formulario de janela antes de salvar."""
    exigir_em_algum_escopo(usuario, "operacao.agendar")
    return {"proximos": _preview_cron(corpo.expressao_cron, corpo.fuso_horario)}


@router.post("/janelas", status_code=201)
def criar_janela(corpo: CorpoCriarJanela, request: Request,
                 usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    exigir_em_algum_escopo(usuario, "operacao.agendar")
    _preview_cron(corpo.expressao_cron, corpo.fuso_horario)   # cron/fuso invalido nunca entra
    with transacao() as cur:
        travar_politica_escrita(usuario, cur)
        exigir_em_algum_escopo(usuario, "operacao.agendar")
        try:
            cur.execute(
                "INSERT INTO ctrl.Janela (Nome, ExpressaoCron, FusoHorario, Descricao, Ativo, "
                "AtualizadoPor, AtualizadoEm) OUTPUT INSERTED.JanelaId VALUES (?,?,?,?,?,?,SYSUTCDATETIME())",
                corpo.nome.strip(), corpo.expressao_cron.strip(), corpo.fuso_horario,
                corpo.descricao, 1 if corpo.ativo else 0, usuario.email,
            )
            janela_id = int(cur.fetchone()[0])
        except pyodbc.IntegrityError as exc:
            if _integridade_duplicada(exc):
                raise HTTPException(409, f"Ja existe janela com o nome {corpo.nome}") from exc
            raise
        depois = _janela_por_id(cur, janela_id)
        auditoria.registrar(usuario, "CRIAR_JANELA", "ctrl.Janela", str(janela_id),
                            antes=None, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.put("/janelas/{janela_id}")
def editar_janela(janela_id: int, corpo: CorpoEditarJanela, request: Request,
                  usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    # ADR-0031: Janela -> conjunto de Agendas e a ordem valida para este escritor;
    # ele nunca tenta adquirir Fonte depois de Janela.
    _preview_cron(corpo.expressao_cron, corpo.fuso_horario)
    versao_esperada = rowversion_janela(corpo.versao_esperada)
    with transacao() as cur:
        acl.exigir_janela(usuario, cur, janela_id)
        antes = _janela_por_id(cur, janela_id, bloquear=True)
        if rowversion_janela(antes["versao_janela"]) != versao_esperada:
            _conflito_janela(janela_id, usuario, request)

        mudou_operacao = (
            corpo.expressao_cron != antes["ExpressaoCron"]
            or corpo.fuso_horario != antes["FusoHorario"]
            or corpo.ativo != bool(antes["Ativo"])
        )
        if mudou_operacao:
            if corpo.impacto_esperado is None:
                raise HTTPException(
                    422,
                    "impacto_esperado e obrigatorio ao alterar cron, fuso horario ou estado",
                )
            impacto_atual = _travar_agendas_da_janela(cur, janela_id)
            if corpo.impacto_esperado != impacto_atual:
                _conflito_impacto_janela(janela_id, impacto_atual, usuario, request)

        try:
            atualizada = cur.execute(
                "UPDATE ctrl.Janela SET Nome=?, ExpressaoCron=?, FusoHorario=?, Descricao=?, "
                "Ativo=?, AtualizadoPor=?, AtualizadoEm=SYSUTCDATETIME() "
                "OUTPUT INSERTED.JanelaId WHERE JanelaId=? AND VersaoJanela=?",
                corpo.nome.strip(), corpo.expressao_cron.strip(), corpo.fuso_horario,
                corpo.descricao, 1 if corpo.ativo else 0, usuario.email, janela_id,
                versao_esperada,
            ).fetchone()
        except pyodbc.IntegrityError as exc:
            if _integridade_duplicada(exc):
                raise HTTPException(409, "Nome de horario recorrente ja usado") from exc
            raise
        if atualizada is None:
            _conflito_janela(janela_id, usuario, request)
        depois = _janela_por_id(cur, janela_id)
        auditoria.registrar(usuario, "EDITAR_JANELA", "ctrl.Janela", str(janela_id),
                            antes=antes, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


def _validar_corpo_agenda(corpo: CorpoCriarAgenda) -> None:
    dominio = corpo.dominio.upper()
    if dominio not in CODIGOS_AGENDAVEIS:
        raise HTTPException(422, f"Dominio invalido: {corpo.dominio}")
    if dominio in ROTINAS_INTERNAS and corpo.fonte_id is not None:
        raise HTTPException(422, f"{dominio} e rotina interna (fonte_id deve ser nulo)")
    if dominio not in ROTINAS_INTERNAS and corpo.fonte_id is None:
        raise HTTPException(422, "fonte_id e obrigatorio para dominios de coleta")


def _agenda_por_id(cur, agenda_id: int, *, bloquear: bool = False) -> dict:
    dica = " WITH (UPDLOCK, HOLDLOCK)" if bloquear else ""
    cur.execute(
        "SELECT AgendaId, FonteId, Dominio, JanelaId, EstaAtiva, UltimaExecucaoEm, "
        f"Observacao, AtualizadoPor, AtualizadoEm, VersaoConfiguracao FROM ctrl.Agenda{dica} "
        "WHERE AgendaId = ?",
        agenda_id,
    )
    linhas = linhas_como_dict(cur)
    if not linhas:
        raise HTTPException(404, "Agenda nao encontrada")
    agenda = linhas[0]
    agenda["versao_agenda"] = token_agenda(int(agenda.pop("VersaoConfiguracao")))
    return agenda


def _conflito_agenda(agenda_id: int, usuario: Usuario, request: Request) -> None:
    log.info(
        "conflito_agenda",
        agenda_id=agenda_id,
        usuario=usuario.email,
        correlacao_id=_correlacao(request),
    )
    raise HTTPException(
        409,
        {
            "codigo": "AGENDA_VERSAO_DIVERGENTE",
            "mensagem": "O agendamento mudou desde a leitura; recarregue antes de salvar",
        },
    )


def _travar_fonte(cur, fonte_id: int) -> None:
    cur.execute(
        "SELECT FonteId FROM ctrl.Fonte WITH (UPDLOCK, HOLDLOCK) WHERE FonteId = ?",
        fonte_id,
    )
    if cur.fetchone() is None:
        raise HTTPException(404, "Fonte nao encontrada")


def _travar_identidade_agenda(
    cur,
    fonte_id: int | None,
    dominio: str,
) -> None:
    if fonte_id is None:
        cur.execute(
            "SELECT AgendaId FROM ctrl.Agenda WITH "
            "(UPDLOCK, HOLDLOCK, INDEX(UQ_ctrl_Agenda)) "
            "WHERE FonteId IS NULL AND Dominio = ?",
            dominio,
        )
    else:
        cur.execute(
            "SELECT AgendaId FROM ctrl.Agenda WITH "
            "(UPDLOCK, HOLDLOCK, INDEX(UQ_ctrl_Agenda)) "
            "WHERE FonteId = ? AND Dominio = ?",
            fonte_id,
            dominio,
        )
    if cur.fetchone() is not None:
        raise HTTPException(409, "Ja existe agenda para essa fonte + dominio")


@router.post("/agendas", status_code=201)
def criar_agenda(corpo: CorpoCriarAgenda, request: Request,
                 usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    _validar_corpo_agenda(corpo)
    dominio = corpo.dominio.upper()
    with transacao() as cur:
        acl.alvo(usuario, cur, "operacao.agendar", corpo.fonte_id)
        # ADR-0031: todos os escritores adquirem Fonte -> Janela -> Agenda.
        if corpo.fonte_id is not None:
            _travar_fonte(cur, corpo.fonte_id)
        _janela_por_id(cur, corpo.janela_id, bloquear=True)
        _travar_identidade_agenda(cur, corpo.fonte_id, dominio)
        try:
            cur.execute(
                "DECLARE @NovaAgenda TABLE (AgendaId INT NOT NULL); "
                "INSERT INTO ctrl.Agenda (FonteId, Dominio, JanelaId, EstaAtiva, Observacao, AtualizadoPor) "
                "OUTPUT INSERTED.AgendaId INTO @NovaAgenda (AgendaId) "
                "VALUES (?,?,?,?,?,?); "
                "SELECT AgendaId FROM @NovaAgenda;",
                corpo.fonte_id, dominio, corpo.janela_id,
                1 if corpo.esta_ativa else 0, corpo.observacao, usuario.email,
            )
            linha = primeira_linha_disponivel(cur)
            if linha is None:
                raise RuntimeError("INSERT de agenda nao devolveu o identificador criado")
            agenda_id = int(linha[0])
        except pyodbc.IntegrityError as exc:
            if _integridade_duplicada(exc):
                raise HTTPException(409, "Ja existe agenda para essa fonte + dominio") from exc
            raise
        depois = _agenda_por_id(cur, agenda_id)
        acl.autorizar_agenda(cur, usuario, depois)
        auditoria.registrar(usuario, "CRIAR_AGENDA", "ctrl.Agenda", str(agenda_id),
                            antes=None, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    acao_gestao = "admin.parametros" if depois["FonteId"] is None else "operacao.agendar"
    return {**depois, "capacidades": [acao_gestao]} if acl.moderno(usuario) else depois


@router.put("/agendas/{agenda_id}")
def editar_agenda(agenda_id: int, corpo: CorpoEditarAgenda, request: Request,
                  usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    versao_esperada = versao_agenda(corpo.versao_esperada)
    with transacao() as cur:
        travar_politica_escrita(usuario, cur)
        # Descoberta sem lock permite saber qual Fonte vem primeiro. Depois, a
        # fotografia e relida e validada sob Fonte -> Janela destino -> Agenda.
        cur.execute("SELECT FonteId, Dominio FROM ctrl.Agenda WHERE AgendaId = ?", agenda_id)
        descoberta = cur.fetchone()
        if descoberta is None:
            raise HTTPException(404, "Agenda nao encontrada")
        fonte_descoberta, dominio_descoberto = descoberta
        acl.alvo(usuario, cur, "operacao.agendar", fonte_descoberta)
        if fonte_descoberta is not None:
            _travar_fonte(cur, int(fonte_descoberta))
        _janela_por_id(cur, corpo.janela_id, bloquear=True)
        antes = _agenda_por_id(cur, agenda_id, bloquear=True)
        if (
            antes["FonteId"] != fonte_descoberta
            or antes["Dominio"] != dominio_descoberto
            or versao_agenda(antes["versao_agenda"]) != versao_esperada
        ):
            _conflito_agenda(agenda_id, usuario, request)

        cur.execute(
            "DECLARE @Atualizada TABLE (AgendaId INT NOT NULL); "
            "UPDATE ctrl.Agenda SET JanelaId=?, EstaAtiva=?, Observacao=?, "
            "AtualizadoPor=?, AtualizadoEm=SYSUTCDATETIME() "
            "OUTPUT INSERTED.AgendaId INTO @Atualizada (AgendaId) "
            "WHERE AgendaId=? AND VersaoConfiguracao=?; "
            "SELECT AgendaId FROM @Atualizada;",
            corpo.janela_id,
            1 if corpo.esta_ativa else 0,
            corpo.observacao,
            usuario.email,
            agenda_id,
            versao_esperada,
        )
        if primeira_linha_disponivel(cur) is None:
            _conflito_agenda(agenda_id, usuario, request)
        depois = _agenda_por_id(cur, agenda_id)
        acl.autorizar_agenda(cur, usuario, depois)
        auditoria.registrar(usuario, "EDITAR_AGENDA", "ctrl.Agenda", str(agenda_id),
                            antes=antes, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    acao_gestao = "admin.parametros" if depois["FonteId"] is None else "operacao.agendar"
    return {**depois, "capacidades": [acao_gestao]} if acl.moderno(usuario) else depois


# =================================== PARAMETROS ================================
class CorpoRetencao(BaseModel):
    dias_detalhe: int = Field(ge=1, le=3650)
    dias_agregado: int | None = Field(default=None, ge=1, le=3650)
    esta_ativo: bool = True
    observacao: str | None = Field(default=None, max_length=400)


class CorpoParametroSistema(BaseModel):
    valor: str = Field(min_length=1, max_length=200)


@router.get("/parametros/retencao")
def listar_retencao(usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.parametros")
    with cursor() as cur:
        cur.execute("SELECT ParametroRetencaoId, Alvo, DiasDetalhe, DiasAgregado, EstaAtivo, "
                    "Observacao, AtualizadoPor, AtualizadoEm FROM ctrl.ParametroRetencao ORDER BY Alvo")
        return {"itens": linhas_como_dict(cur)}


@router.put("/parametros/retencao/{parametro_id}")
def editar_retencao(parametro_id: int, corpo: CorpoRetencao, request: Request,
                    usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:   # politica de sistema = ADMIN
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.parametros")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "admin.parametros", cur)
        cur.execute("SELECT ParametroRetencaoId, Alvo, DiasDetalhe, DiasAgregado, EstaAtivo, Observacao "
                    "FROM ctrl.ParametroRetencao WHERE ParametroRetencaoId = ?", parametro_id)
        linhas = linhas_como_dict(cur)
        if not linhas:
            raise HTTPException(404, "Parametro de retencao nao encontrado")
        antes = linhas[0]
        cur.execute(
            "UPDATE ctrl.ParametroRetencao SET DiasDetalhe=?, DiasAgregado=?, EstaAtivo=?, "
            "Observacao=?, AtualizadoPor=?, AtualizadoEm=SYSUTCDATETIME() WHERE ParametroRetencaoId=?",
            corpo.dias_detalhe, corpo.dias_agregado, 1 if corpo.esta_ativo else 0,
            corpo.observacao, usuario.email, parametro_id,
        )
        cur.execute("SELECT ParametroRetencaoId, Alvo, DiasDetalhe, DiasAgregado, EstaAtivo, Observacao, "
                    "AtualizadoPor, AtualizadoEm FROM ctrl.ParametroRetencao WHERE ParametroRetencaoId = ?",
                    parametro_id)
        depois = linhas_como_dict(cur)[0]
        auditoria.registrar(usuario, "EDITAR_RETENCAO", "ctrl.ParametroRetencao",
                            str(parametro_id), antes=antes, depois=depois,
                            correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.get("/parametros/sistema")
def listar_parametros_sistema(usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.parametros")
    with cursor() as cur:
        cur.execute("SELECT Nome, Valor, Descricao, AtualizadoPor, AtualizadoEm "
                    "FROM ctrl.ParametroSistema ORDER BY Nome")
        return {"itens": linhas_como_dict(cur)}


# regras por parametro (docs/13): texto livre + TRY_CONVERT silencioso faziam a
# UI exibir um valor e o motor usar outro (fallback). Faixas validadas AQUI.
_REGRAS_PARAMETRO_INT: dict[str, tuple[int, int]] = {
    "SoftDeleteLimiarPct": (0, 100),
    "DescarteLimiarPct": (0, 100),
    "TickCheioLimiarSeg": (30, 86400),
    "DescarteAmostraMax": (1, 1000),
    "SoftDeletePisoMinimo": (1, 1_000_000),
    "BatimentoLimiarSeg": (60, 86_400),
    "ExecucaoTimeoutMin": (10, 10_080),
    # plausibilidade pos-coleta (sql/18; auditoria 2026-08-11: ficaram fora do
    # mapa - "0"/"abc" entravam e o motor caia no default em silencio)
    "PlausibilidadeQuedaPct": (1, 100),
    "PlausibilidadePisoMin": (1, 1_000_000),
    # AP26: estava fora do mapa - ADMIN gravava "abc"/"0" pela UI e o reaper caia
    # no default em silencio ("a UI exibe um valor e o motor usa outro"). O teste
    # da suite da API reconcilia este mapa com os seeds SQL: parametro numerico
    # novo sem regra aqui quebra a suite, nao a operacao.
    "SolicitacaoHeartbeatLimiarSeg": (30, 3600),
}


@router.put("/parametros/sistema/{nome}")
def editar_parametro_sistema(nome: str, corpo: CorpoParametroSistema, request: Request,
                             usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:   # config de sistema = ADMIN
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "admin.parametros")
    regra = _REGRAS_PARAMETRO_INT.get(nome)
    if regra is not None:
        try:
            valor_int = int(str(corpo.valor).strip())
        except ValueError:
            raise HTTPException(422, f"{nome} deve ser um numero inteiro") from None
        if not (regra[0] <= valor_int <= regra[1]):
            raise HTTPException(422, f"{nome} deve estar entre {regra[0]} e {regra[1]}")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "admin.parametros", cur)
        cur.execute("SELECT Nome, Valor, Descricao FROM ctrl.ParametroSistema WHERE Nome = ?", nome)
        linhas = linhas_como_dict(cur)
        if not linhas:
            raise HTTPException(404, "Parametro de sistema nao encontrado (a UI nao cria novos)")
        antes = linhas[0]
        cur.execute(
            "UPDATE ctrl.ParametroSistema SET Valor=?, AtualizadoPor=?, AtualizadoEm=SYSUTCDATETIME() "
            "WHERE Nome=?", corpo.valor, usuario.email, nome,
        )
        cur.execute("SELECT Nome, Valor, Descricao, AtualizadoPor, AtualizadoEm "
                    "FROM ctrl.ParametroSistema WHERE Nome = ?", nome)
        depois = linhas_como_dict(cur)[0]
        auditoria.registrar(usuario, "EDITAR_PARAMETRO", "ctrl.ParametroSistema", nome,
                            antes=antes, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


# ================================ PADROES DE PII ===============================
_RESPOSTA_REGEX_INDISPONIVEL = {
    **RESPOSTA_SERVICO_INDISPONIVEL,
    "description": "Avaliacao de regex temporariamente indisponivel; respeite Retry-After.",
}


class CorpoPadraoPii(BaseModel):
    nome_padrao: str = Field(min_length=1, max_length=100)
    regex: str = Field(min_length=1, max_length=400)
    categoria_lgpd: str | None = Field(default=None, max_length=20)
    confianca: float = Field(default=70.0, ge=0, le=100)
    esta_ativo: bool = True


class CorpoTesteRegex(BaseModel):
    regex: str = Field(min_length=1, max_length=400)


def _erro_regex_http(exc: ErroRegex) -> HTTPException:
    log.warning("avaliacao_regex_interrompida", codigo=exc.codigo)
    if exc.codigo in {"saturacao", "processo"}:
        return HTTPException(503, str(exc), headers={"Retry-After": "1"})
    return HTTPException(422, str(exc))


def _compilar_regex(regex: str) -> AvaliadorRegex:
    """Mesmo re.IGNORECASE do coletor; compilacao tambem isolada (ADR-0035).

    A validacao termina antes da transacao de escrita. Sintaxe invalida e limite
    rejeitam o salvamento, sem executar expressao do usuario no processo da API.
    """
    try:
        avaliador = AvaliadorRegex([regex], segundos=SEGUNDOS_PREVIEW)
    except ErroRegex as exc:
        raise _erro_regex_http(exc) from exc
    if avaliador.invalidos:
        raise HTTPException(422, f"Regex rejeitada: {avaliador.invalidos[0]}")
    return avaliador


def _testar_regex(cur, regex: str, usuario=None) -> dict:
    """Streaming ordenado, com um prazo compartilhado por TODOS os lotes.

    Limite encerra o preview sem devolver uma contagem incompleta como sucesso.
    O prazo SQL continua sendo o do driver; nenhum timeout abandona uma thread.
    """
    avaliador = _compilar_regex(regex)
    where, params = predicado_fonte(usuario, "privacidade.ler", "c.FonteId") if usuario is not None else ("1=1", [])
    cur.execute(
        "SELECT DISTINCT ColunaId, NomeColuna, NomeObjeto, NomeBanco "
        f"FROM pub.vCatalogoDados c WHERE ColunaId IS NOT NULL AND ({where}) ORDER BY NomeColuna", *params,
    )
    colunas_afetadas = 0
    amostra: list[dict] = []
    try:
        while True:
            avaliador.verificar_prazo()
            linhas = cur.fetchmany(NOMES_POR_LOTE)
            if not linhas:
                break
            achados = avaliador.avaliar([linha[1] for linha in linhas])
            for (_, nome_coluna, nome_objeto, nome_banco), casou in zip(linhas, achados, strict=True):
                if casou:
                    colunas_afetadas += 1
                    if len(amostra) < 10:
                        amostra.append({"NomeColuna": nome_coluna, "NomeObjeto": nome_objeto,
                                        "NomeBanco": nome_banco})
        avaliador.verificar_prazo()
    except ErroRegex as exc:
        raise _erro_regex_http(exc) from exc
    return {"valida": True, "colunas_afetadas": colunas_afetadas, "amostra": amostra}


@router.get("/padroes-pii")
def listar_padroes(usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "privacidade.configurar")
    with cursor() as cur:
        cur.execute("SELECT PadraoId, NomePadrao, Regex, CategoriaLgpd, Confianca, EstaAtivo "
                    "FROM clsf.PadraoPii ORDER BY NomePadrao")
        return {"itens": linhas_como_dict(cur)}


@router.post("/padroes-pii/testar", responses={503: _RESPOSTA_REGEX_INDISPONIVEL})
def testar_padrao(corpo: CorpoTesteRegex, usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    """Preview de impacto: com quantas colunas do catalogo atual a regex casaria."""
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "privacidade.configurar")
    with cursor() as cur:
        return _testar_regex(cur, corpo.regex, usuario)


@router.post("/padroes-pii", status_code=201, responses={503: _RESPOSTA_REGEX_INDISPONIVEL})
def criar_padrao(corpo: CorpoPadraoPii, request: Request,
                 usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:   # regra de classificacao = ADMIN
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "privacidade.configurar")
    if corpo.categoria_lgpd and corpo.categoria_lgpd.upper() not in {"PESSOAL", "SENSIVEL", "NAO_PESSOAL"}:
        raise HTTPException(422, "categoria_lgpd deve ser PESSOAL, SENSIVEL ou NAO_PESSOAL")
    _compilar_regex(corpo.regex)
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "privacidade.configurar", cur)
        try:
            cur.execute(
                "INSERT INTO clsf.PadraoPii (NomePadrao, Regex, CategoriaLgpd, Confianca, EstaAtivo) "
                "OUTPUT INSERTED.PadraoId VALUES (?,?,?,?,?)",
                corpo.nome_padrao.lower(), corpo.regex,
                corpo.categoria_lgpd.upper() if corpo.categoria_lgpd else None,
                corpo.confianca, 1 if corpo.esta_ativo else 0,
            )
            padrao_id = int(cur.fetchone()[0])
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe padrao com esse nome") from exc
        cur.execute("SELECT PadraoId, NomePadrao, Regex, CategoriaLgpd, Confianca, EstaAtivo "
                    "FROM clsf.PadraoPii WHERE PadraoId = ?", padrao_id)
        depois = linhas_como_dict(cur)[0]
        auditoria.registrar(usuario, "CRIAR_PADRAO_PII", "clsf.PadraoPii", str(padrao_id),
                            antes=None, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.put("/padroes-pii/{padrao_id}", responses={503: _RESPOSTA_REGEX_INDISPONIVEL})
def editar_padrao(padrao_id: int, corpo: CorpoPadraoPii, request: Request,
                  usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:   # regra de classificacao = ADMIN
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "privacidade.configurar")
    if corpo.categoria_lgpd and corpo.categoria_lgpd.upper() not in {"PESSOAL", "SENSIVEL", "NAO_PESSOAL"}:
        raise HTTPException(422, "categoria_lgpd deve ser PESSOAL, SENSIVEL ou NAO_PESSOAL")
    _compilar_regex(corpo.regex)
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "privacidade.configurar", cur)
        cur.execute("SELECT PadraoId, NomePadrao, Regex, CategoriaLgpd, Confianca, EstaAtivo "
                    "FROM clsf.PadraoPii WHERE PadraoId = ?", padrao_id)
        linhas = linhas_como_dict(cur)
        if not linhas:
            raise HTTPException(404, "Padrao nao encontrado")
        antes = linhas[0]
        try:
            cur.execute(
                "UPDATE clsf.PadraoPii SET NomePadrao=?, Regex=?, CategoriaLgpd=?, Confianca=?, "
                "EstaAtivo=? WHERE PadraoId=?",
                corpo.nome_padrao.lower(), corpo.regex,
                corpo.categoria_lgpd.upper() if corpo.categoria_lgpd else None,
                corpo.confianca, 1 if corpo.esta_ativo else 0, padrao_id,
            )
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe padrao com esse nome") from exc
        cur.execute("SELECT PadraoId, NomePadrao, Regex, CategoriaLgpd, Confianca, EstaAtivo "
                    "FROM clsf.PadraoPii WHERE PadraoId = ?", padrao_id)
        depois = linhas_como_dict(cur)[0]
        auditoria.registrar(usuario, "EDITAR_PADRAO_PII", "clsf.PadraoPii", str(padrao_id),
                            antes=antes, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


# ============================== BASES LEGAIS ===================================
# clsf.ReferenciaBaseLegal so tinha GET (rotas_curadoria) - e nasce semeada pela
# lei (sql/19). Sem escrita, o cliente ficava preso as 18 hipoteses dos arts. 7 e
# 11: quase nenhuma empresa opera so com elas (ha base legal setorial por regulador, e
# regulador muda). Sem DELETE de proposito - a marcacao ja gravada referencia o
# NOME; desativar tira da lista nova e preserva o historico. (auditoria 2026-08-12)
_COLS_BASE_LEGAL = "BaseLegalId, Nome, Artigo, Descricao, EstaAtivo"


class CorpoBaseLegal(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    artigo: str = Field(min_length=1, max_length=20)
    descricao: str | None = Field(default=None, max_length=400)
    esta_ativo: bool = True


@router.get("/bases-legais")
def listar_bases_legais(usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:
    """Todas as bases legais, INCLUSIVE as inativas (a tela de gestao reativa).
    O select da marcacao usa GET /api/lgpd/referencias/bases-legais, que so traz ativas."""
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "privacidade.configurar")
    with cursor() as cur:
        cur.execute(f"SELECT {_COLS_BASE_LEGAL} FROM clsf.ReferenciaBaseLegal ORDER BY Artigo, Nome")
        return {"itens": linhas_como_dict(cur)}


@router.post("/bases-legais", status_code=201,
             summary="Cadastrar base legal (vocabulario juridico, ADMIN)")
def criar_base_legal(corpo: CorpoBaseLegal, request: Request,
                     usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:   # vocabulario juridico = ADMIN
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "privacidade.configurar")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "privacidade.configurar", cur)
        try:
            cur.execute(
                "INSERT INTO clsf.ReferenciaBaseLegal (Nome, Artigo, Descricao, EstaAtivo) "
                "OUTPUT INSERTED.BaseLegalId VALUES (?,?,?,?)",
                corpo.nome.strip(), corpo.artigo.strip(),
                corpo.descricao, 1 if corpo.esta_ativo else 0,
            )
            base_id = int(cur.fetchone()[0])
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe base legal com esse nome") from exc
        cur.execute(f"SELECT {_COLS_BASE_LEGAL} FROM clsf.ReferenciaBaseLegal WHERE BaseLegalId = ?", base_id)
        depois = linhas_como_dict(cur)[0]
        auditoria.registrar(usuario, "CRIAR_BASE_LEGAL", "clsf.ReferenciaBaseLegal", str(base_id),
                            antes=None, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


@router.put("/bases-legais/{base_id}")
def editar_base_legal(base_id: int, corpo: CorpoBaseLegal, request: Request,
                      usuario: Usuario = Depends(acl.usuario_gestao)) -> dict:   # vocabulario juridico = ADMIN
    if not acl.moderno(usuario):
        exigir_admin(usuario)
    if acl.moderno(usuario):
        acl.global_gestao(usuario, "privacidade.configurar")
    with transacao() as cur:
        if acl.moderno(usuario):
            acl.global_gestao(usuario, "privacidade.configurar", cur)
        cur.execute(f"SELECT {_COLS_BASE_LEGAL} FROM clsf.ReferenciaBaseLegal WHERE BaseLegalId = ?", base_id)
        linhas = linhas_como_dict(cur)
        if not linhas:
            raise HTTPException(404, "Base legal nao encontrada")
        antes = linhas[0]
        try:
            cur.execute(
                "UPDATE clsf.ReferenciaBaseLegal SET Nome=?, Artigo=?, Descricao=?, EstaAtivo=? "
                "WHERE BaseLegalId=?",
                corpo.nome.strip(), corpo.artigo.strip(),
                corpo.descricao, 1 if corpo.esta_ativo else 0, base_id,
            )
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, "Ja existe base legal com esse nome") from exc
        cur.execute(f"SELECT {_COLS_BASE_LEGAL} FROM clsf.ReferenciaBaseLegal WHERE BaseLegalId = ?", base_id)
        depois = linhas_como_dict(cur)[0]
        auditoria.registrar(usuario, "EDITAR_BASE_LEGAL", "clsf.ReferenciaBaseLegal", str(base_id),
                            antes=antes, depois=depois, correlacao_id=_correlacao(request), cur=cur)
    return depois


# ============================ EXECUCAO SOB DEMANDA =============================
# ver ADR-0026
# Categorias e regras de combinacao da execucao sob demanda.
CodigoDominioColeta = Literal[
    "CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL"
]
CodigoRotinaDerivada = Literal["DETECCAO_PII"]
CodigoRotinaInterna = Literal["EXPURGO", "EXPORT_LEDGER", "DIGEST_LEDGER"]


class OpcaoExecucao(BaseModel):
    codigo: str
    rotulo: str
    descricao: str


class OpcaoDominioColeta(OpcaoExecucao):
    codigo: CodigoDominioColeta


class OpcaoRotinaDerivada(OpcaoExecucao):
    codigo: CodigoRotinaDerivada
    requer_fonte: Literal[True] = True
    consulta_alvo: Literal[False] = False
    agendavel: Literal[False] = False
    requer_catalogo_publicado: Literal[True] = True


class OpcaoRotinaInterna(OpcaoExecucao):
    codigo: CodigoRotinaInterna


class RespostaOpcoesExecucao(BaseModel):
    tipo_fonte: str
    dominios_coleta: list[OpcaoDominioColeta]
    rotinas_derivadas: list[OpcaoRotinaDerivada]
    rotinas_internas: list[OpcaoRotinaInterna]


_OPCOES_DOMINIOS_COLETA = [
    OpcaoDominioColeta(codigo="CATALOGO", rotulo="Catálogo",
                       descricao="Inventário de instâncias, bancos, esquemas, objetos e colunas."),
    OpcaoDominioColeta(codigo="SEGURANCA", rotulo="Segurança",
                       descricao="Usuários, grupos e permissões da fonte."),
    OpcaoDominioColeta(codigo="CLASSIFICACAO", rotulo="Classificação",
                       descricao="Rótulos de sensibilidade e sugestões de dados pessoais."),
    OpcaoDominioColeta(codigo="LINHAGEM", rotulo="Linhagem",
                       descricao="Dependências conhecidas entre objetos."),
    OpcaoDominioColeta(codigo="QUALIDADE", rotulo="Qualidade",
                       descricao="Metadados de qualidade e perfil estrutural."),
    OpcaoDominioColeta(codigo="OPERACIONAL", rotulo="Operacional",
                       descricao="Capacidade, uso, crescimento e indicadores operacionais."),
]
_OPCOES_ROTINAS_DERIVADAS = [
    OpcaoRotinaDerivada(
        codigo="DETECCAO_PII",
        rotulo="Reprocessar detecção de dados pessoais",
        descricao="Aplica novamente as regras de detecção aos nomes do catálogo, sem consultar a fonte.",
    )
]
_OPCOES_ROTINAS_INTERNAS = [
    OpcaoRotinaInterna(codigo="EXPURGO", rotulo="Limpeza de histórico",
                       descricao="Remove registros antigos do Farol conforme os prazos de retenção configurados."),
    OpcaoRotinaInterna(codigo="EXPORT_LEDGER", rotulo="Exportar registros protegidos (ledger)",
                       descricao="Exporta os registros protegidos para o armazenamento de recuperação configurado."),
    OpcaoRotinaInterna(codigo="DIGEST_LEDGER", rotulo="Gerar comprovante de integridade (ledger)",
                       descricao="Gera e salva o comprovante usado para verificar a integridade dos registros protegidos."),
]


@router.get(
    "/opcoes-execucao",
    response_model=RespostaOpcoesExecucao,
    summary="Listar capacidades da execucao sob demanda",
)
def obter_opcoes_execucao(tipo_fonte: str = "SQLSERVER", usuario: Usuario = Depends(acl.usuario_gestao)) -> RespostaOpcoesExecucao:
    """Contrato pequeno para a UI. O filtro explicito por engine permite que um
    futuro TipoFonte publique somente as capacidades que realmente implementar."""
    tipo = _validar_tipo_fonte(tipo_fonte)
    def permite(acao):
        if not acl.moderno(usuario):
            return True
        try:
            exigir_em_algum_escopo(usuario, acao)
            return True
        except HTTPException as exc:
            if exc.status_code == 403:
                return False
            raise
    return RespostaOpcoesExecucao(
        tipo_fonte=tipo,
        dominios_coleta=_OPCOES_DOMINIOS_COLETA if permite("operacao.coletar") else [],
        rotinas_derivadas=_OPCOES_ROTINAS_DERIVADAS if permite("privacidade.curar") else [],
        rotinas_internas=_OPCOES_ROTINAS_INTERNAS if permite("admin.parametros") else [],
    )


class CorpoSolicitacao(BaseModel):
    fonte_id: int | None = Field(
        default=None,
        description="Obrigatorio para coleta e rotina derivada; nulo para rotina interna.",
    )
    dominios: list[str] = Field(
        min_length=1,
        max_length=6,
        description="Um ou mais dominios de coleta, ou exatamente uma rotina isolada.",
    )


class SolicitacaoCriada(BaseModel):
    solicitacao_id: int
    dominio: str


class RespostaSolicitarExecucao(BaseModel):
    criadas: list[SolicitacaoCriada]
    ja_pendentes: list[str]


class ModeloRespostaBanco(BaseModel):
    model_config = ConfigDict(populate_by_name=True)


EstadoAcompanhamento = Literal[
    "NA_FILA", "PREPARANDO", "AGUARDANDO_DOMINIO", "EM_EXECUCAO",
    "DOMINIO_ENCERRADO", "CICLO_ENCERRADO", "FINALIZADA", "AMBIGUA",
]


class AcompanhamentoSolicitacao(ModeloRespostaBanco):
    diagnostico_disponivel: bool = True
    ciclo_id: int | None = Field(alias="CicloId")
    execucao_id: int | None = Field(alias="ExecucaoId")
    status_execucao: str | None = Field(alias="StatusExecucao")
    fase_execucao: str | None = Field(alias="FaseExecucao")
    encerrado_em_execucao: datetime | None = Field(alias="EncerradoEmExecucao")
    estado_acompanhamento: EstadoAcompanhamento = Field(alias="EstadoAcompanhamento")


class ItemFilaSolicitacao(AcompanhamentoSolicitacao):
    ambiente: str | None = Field(default=None, alias="Ambiente")
    nome_servidor: str | None = Field(default=None, alias="NomeServidor")
    tipo_fonte: str | None = Field(default=None, alias="TipoFonte")
    solicitacao_id: int = Field(alias="SolicitacaoId")
    fonte_id: int | None = Field(alias="FonteId")
    fonte_contexto_id: int | None = Field(default=None, alias="FonteContextoId")
    nome_fonte: str = Field(alias="NomeFonte")
    dominio: str = Field(alias="Dominio")
    solicitado_por: str = Field(alias="SolicitadoPor")
    solicitado_em: datetime = Field(alias="SolicitadoEm")
    status: str = Field(alias="Status")
    consumida_em: datetime | None = Field(alias="ConsumidaEm")
    resultado_resumo: str | None = Field(alias="ResultadoResumo")


class RespostaListaSolicitacoes(BaseModel):
    versao_contrato: int = 2
    ambiente_aplicado: str | None = None
    fonte_id_aplicada: int | None = None
    itens: list[ItemFilaSolicitacao]
    total: int
    limite: int
    pagina: int = 1
    tamanho: int = 50
    paginas: int = 1
    pagina_ajustada: bool = False


class DetalheSolicitacao(AcompanhamentoSolicitacao):
    solicitacao_id: int = Field(alias="SolicitacaoId")
    fonte_id: int | None = Field(alias="FonteId")
    dominio: str = Field(alias="Dominio")
    solicitado_por: str = Field(alias="SolicitadoPor")
    solicitado_em: datetime = Field(alias="SolicitadoEm")
    status: str = Field(alias="Status")
    consumida_em: datetime | None = Field(alias="ConsumidaEm")
    resultado_resumo: str | None = Field(alias="ResultadoResumo")
    servidor_alvo: str | None = Field(alias="ServidorAlvo")
    credencial_id: int | None = Field(alias="CredencialId")


TipoSolicitacao = Literal["HARVEST", "ROTINA_DERIVADA", "ROTINA_INTERNA"]


def _validar_solicitacao(corpo: CorpoSolicitacao) -> tuple[list[str], TipoSolicitacao]:
    # ver ADR-0026 - matriz de combinacoes deliberadamente fechada.
    dominios = [dominio.strip().upper() for dominio in corpo.dominios]
    invalidos = [dominio for dominio in dominios if dominio not in CODIGOS_SOB_DEMANDA]
    if invalidos:
        raise HTTPException(422, f"Dominio invalido: {invalidos[0]}")
    if len(set(dominios)) != len(dominios):
        raise HTTPException(422, "Nao repita o mesmo dominio na solicitacao")

    conjunto = set(dominios)
    if conjunto <= set(DOMINIOS_COLETA):
        if corpo.fonte_id is None:
            raise HTTPException(422, "fonte_id e obrigatorio para dominios de coleta")
        return dominios, "HARVEST"

    if "DETECCAO_PII" in conjunto:
        if len(dominios) != 1:
            raise HTTPException(
                422,
                "DETECCAO_PII e uma rotina derivada e deve ser solicitada isoladamente",
            )
        if corpo.fonte_id is None:
            raise HTTPException(422, "fonte_id e obrigatorio para DETECCAO_PII")
        return dominios, "ROTINA_DERIVADA"

    if conjunto & set(ROTINAS_INTERNAS):
        if len(dominios) != 1:
            raise HTTPException(422, "Rotinas internas devem ser solicitadas isoladamente")
        if corpo.fonte_id is not None:
            raise HTTPException(422, f"{dominios[0]} e rotina interna (fonte_id deve ser nulo)")
        return dominios, "ROTINA_INTERNA"

    # Defesa para categoria nova adicionada ao allowlist sem contrato de combinacao.
    raise HTTPException(422, "Combinacao de execucao sob demanda invalida")


# O estado da ficha representa posse/recibo, nao o inicio do dominio. A unica
# correlacao aceita e o vinculo persistido ao ciclo, com fonte e dominio exatos.
# COUNT evita escolher arbitrariamente uma execucao se houver dados ambiguos;
# legado sem vinculo nunca herda a ultima execucao da fonte.
_COLUNAS_ACOMPANHAMENTO_SOLICITACAO = """
    s.CicloId,
    ExecucaoId = CASE WHEN e.Quantidade = 1 THEN e.ExecucaoId END,
    StatusExecucao = CASE WHEN e.Quantidade = 1 THEN e.Status END,
    FaseExecucao = CASE WHEN e.Quantidade = 1 THEN e.Fase END,
    EncerradoEmExecucao = CASE WHEN e.Quantidade = 1 THEN e.EncerradoEm END,
    EstadoAcompanhamento = CASE
        WHEN s.Status = 'PENDENTE' THEN 'NA_FILA'
        WHEN s.Status = 'CONSUMIDA' THEN 'FINALIZADA'
        WHEN s.CicloId IS NULL THEN 'PREPARANDO'
        WHEN c.CicloId IS NULL OR e.Quantidade > 1 THEN 'AMBIGUA'
        WHEN e.Quantidade = 1 AND e.Status = 'EXECUTANDO'
             AND e.EncerradoEm IS NULL THEN 'EM_EXECUCAO'
        WHEN e.Quantidade = 1 AND e.Status <> 'EXECUTANDO'
             AND e.EncerradoEm IS NOT NULL THEN 'DOMINIO_ENCERRADO'
        WHEN e.Quantidade = 1 THEN 'AMBIGUA'
        WHEN c.EncerradoEm IS NOT NULL THEN 'CICLO_ENCERRADO'
        ELSE 'AGUARDANDO_DOMINIO'
    END
"""
_JUNCOES_ACOMPANHAMENTO_SOLICITACAO = """
    LEFT JOIN ctrl.CicloColeta c ON c.CicloId = s.CicloId AND c.FonteId = s.FonteId
    OUTER APPLY (
        SELECT Quantidade = COUNT_BIG(*), ExecucaoId = MAX(x.ExecucaoId),
               Status = MAX(x.Status), Fase = MAX(x.Fase), EncerradoEm = MAX(x.EncerradoEm)
        FROM pub.vExecucaoDetalhe x
        WHERE x.CicloId = c.CicloId AND x.FonteId = s.FonteId AND x.Dominio = s.Dominio
    ) e
"""


@router.get("/solicitacoes", response_model=RespostaListaSolicitacoes,
            summary="Listar a fila de execucao sob demanda")
def listar_solicitacoes(
    limite: int = 50,
    pagina: int = Query(1, ge=1),
    ambiente: FiltroAmbienteLeitura | None = None,
    fonte_id: int | None = Query(None, ge=1),
    usuario: Usuario = Depends(acl.usuario_gestao),
) -> RespostaListaSolicitacoes:
    lim = max(1, min(limite, 200))
    with leitura_snapshot() as cur:
        sigla = resolver_ambiente_filtrado(cur, usuario, ambiente)
        autorizacao, autorizacao_params = acl.predicado_solicitacao(usuario)
        filtros, params = [autorizacao], list(autorizacao_params)
        if sigla is not None:
            filtros.append("COALESCE(f.Ambiente, ax.Ambiente) = ?" if acl.moderno(usuario) else "f.Ambiente = ?")
            params.append(sigla)
        if fonte_id is not None:
            filtros.append("COALESCE(s.FonteId,ax.FonteId) = ?" if acl.moderno(usuario) else "s.FonteId = ?")
            params.append(fonte_id)
        where = " WHERE " + " AND ".join(filtros) if filtros else ""
        origem = " FROM ctrl.SolicitacaoExecucao s LEFT JOIN ctrl.Fonte f ON f.FonteId = s.FonteId"
        if acl.moderno(usuario):
            origem += " LEFT JOIN web.AutorizacaoSolicitacao ax ON ax.SolicitacaoId=s.SolicitacaoId"
        total = int(cur.execute("SELECT COUNT(*)" + origem + where, *params).fetchval())
        paginas = max(1, (total + lim - 1) // lim)
        efetiva = min(pagina, paginas)
        ambiente_projetado = "COALESCE(f.Ambiente,ax.Ambiente)" if acl.moderno(usuario) else "f.Ambiente"
        resumo = ("CASE WHEN s.Dominio='TESTE_CONEXAO' THEN s.ResultadoResumo END"
                  if acl.moderno(usuario) else "s.ResultadoResumo")
        contexto_fonte = "COALESCE(s.FonteId,ax.FonteId)" if acl.moderno(usuario) else "s.FonteId"
        cur.execute(f"""
            SELECT s.SolicitacaoId, s.FonteId, FonteContextoId = {contexto_fonte},
                   NomeFonte = ISNULL(f.NomeFonte, ISNULL(s.ServidorAlvo, N'(interno)')),
                   Ambiente = {ambiente_projetado}, NomeServidor = COALESCE(f.NomeServidor, s.ServidorAlvo),
                   f.TipoFonte, s.Dominio, s.SolicitadoPor, s.SolicitadoEm, s.Status,
                   s.ConsumidaEm, ResultadoResumo = {resumo}, {_COLUNAS_ACOMPANHAMENTO_SOLICITACAO}
            {origem}
            {_JUNCOES_ACOMPANHAMENTO_SOLICITACAO}
            {where}
            ORDER BY s.SolicitacaoId DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
        """, *params, (efetiva - 1) * lim, lim)
        return RespostaListaSolicitacoes(
            itens=[{**item, "diagnostico_disponivel": not acl.moderno(usuario) or item["Dominio"] == "TESTE_CONEXAO"}
                   for item in linhas_como_dict(cur)], total=total, limite=lim,
            ambiente_aplicado=sigla, fonte_id_aplicada=fonte_id,
            pagina=efetiva, tamanho=lim, paginas=paginas, pagina_ajustada=efetiva != pagina,
        )


@router.get("/solicitacoes/{solicitacao_id}", response_model=DetalheSolicitacao,
            summary="Consultar uma solicitacao da fila")
def obter_solicitacao(solicitacao_id: int, usuario: Usuario = Depends(acl.usuario_gestao)) -> DetalheSolicitacao:
    """Poll do pre-teste de conexao: a UI acompanha ate Status=CONSUMIDA."""
    with cursor() as cur:
        autorizado, params = acl.predicado_solicitacao(usuario)
        resumo = ("CASE WHEN s.Dominio='TESTE_CONEXAO' THEN s.ResultadoResumo END"
                  if acl.moderno(usuario) else "s.ResultadoResumo")
        cur.execute(f"""
            SELECT s.SolicitacaoId, s.FonteId, s.Dominio, s.SolicitadoPor, s.SolicitadoEm,
                   s.Status, s.ConsumidaEm, ResultadoResumo = {resumo}, s.ServidorAlvo, s.CredencialId,
                   {_COLUNAS_ACOMPANHAMENTO_SOLICITACAO}
            FROM ctrl.SolicitacaoExecucao s
            {_JUNCOES_ACOMPANHAMENTO_SOLICITACAO}
            WHERE s.SolicitacaoId = ? AND ({autorizado})
        """, solicitacao_id, *params)
        linhas = linhas_como_dict(cur)
        if not linhas:
            raise HTTPException(404, "Solicitacao nao encontrada")
        return DetalheSolicitacao.model_validate({**linhas[0],
            "diagnostico_disponivel": not acl.moderno(usuario) or linhas[0]["Dominio"] == "TESTE_CONEXAO"})


@router.post("/solicitacoes", status_code=201, response_model=RespostaSolicitarExecucao,
             summary="Enfileirar execucao sob demanda")
def solicitar_execucao(corpo: CorpoSolicitacao, request: Request,
                       usuario: Usuario = Depends(acl.usuario_gestao)) -> RespostaSolicitarExecucao:
    """Persiste o pedido e retorna seus IDs, sem esperar a coleta.
    O inicio depende da disponibilidade do coletor e da fonte, sem prazo fixo.
    Dominios repetidos com pedido PENDENTE viram 'ja_pendentes' (indice unico).
    A deduplicacao usa FonteId + dominio, mesmo com credencial compartilhada."""
    dominios, tipo_solicitacao = _validar_solicitacao(corpo)

    criadas, ja_pendentes = [], []
    with transacao() as cur:
        acao = "privacidade.curar" if tipo_solicitacao == "ROTINA_DERIVADA" else "operacao.coletar"
        acl.alvo(usuario, cur, acao, corpo.fonte_id)
        if corpo.fonte_id is not None:
            fonte = _fonte_por_id(cur, corpo.fonte_id)     # 404 se nao existe
            # kill-switch respeitado (docs/13): desativar e o UNICO meio de o
            # coletor parar de tocar um alvo - sob demanda nao pode contornar
            if not fonte["EstaAtiva"]:
                raise HTTPException(422, "Fonte desativada - reative antes de coletar")
            if tipo_solicitacao == "ROTINA_DERIVADA":
                cur.execute(
                    # Mesma presenca de cat.Instancia/EstaPresente usada pelo
                    # scheduler, pelo contrato pub.* que a identidade web pode ler.
                    "SELECT 1 FROM pub.vInstancia WHERE FonteId = ?",
                    corpo.fonte_id,
                )
                if cur.fetchone() is None:
                    raise HTTPException(
                        422,
                        "DETECCAO_PII exige catalogo publicado para a fonte; "
                        "solicite CATALOGO e repita apos a publicacao",
                    )
        for d in dominios:
            try:
                cur.execute(
                    "INSERT INTO ctrl.SolicitacaoExecucao (FonteId, Dominio, SolicitadoPor) "
                    "OUTPUT INSERTED.SolicitacaoId VALUES (?,?,?)",
                    corpo.fonte_id, d, usuario.email,
                )
                solicitacao_id = int(cur.fetchone()[0])
                acl.registrar_evidencia(cur, usuario, solicitacao_id,
                                        acao if corpo.fonte_id is not None else "admin.parametros")
                criadas.append({"solicitacao_id": solicitacao_id, "dominio": d})
            except pyodbc.IntegrityError as exc:
                if acl.moderno(usuario) and not _integridade_duplicada(exc):
                    raise
                ja_pendentes.append(d)             # dedupe: pedido identico ja na fila
        resultado = {"criadas": criadas, "ja_pendentes": ja_pendentes}
        auditoria.registrar(usuario, "SOLICITAR_EXECUCAO", "ctrl.SolicitacaoExecucao",
                            str(corpo.fonte_id) if corpo.fonte_id is not None else dominios[0],
                            antes=None, depois=resultado, correlacao_id=_correlacao(request), cur=cur)
    return RespostaSolicitarExecucao.model_validate(resultado)
