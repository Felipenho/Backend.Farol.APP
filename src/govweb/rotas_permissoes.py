"""Administracao global e delegada de permissoes do Farol (ADR-0046).

Pessoas, grupos e vinculos corporativos exigem administracao global. Concessoes
e simulacao respeitam a autoridade delegada; claims corporativos nunca sao
aceitos no corpo de simulacao nem convertidos em membros locais.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

import pyodbc
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import acesso_repositorio as repo
from . import contrato_acesso, gestao_permissoes
from . import hierarquia_administrativa as hierarquia
from .acesso_http import exigir_em_algum_escopo, exigir_recurso, politica_de_snapshot, predicado_banco
from .autorizacao import (
    ACOES_POR_PERFIL,
    ACOES_PUBLICADAS,
    PERFIS_BANCO,
    Acao,
    Atribuicao,
    Escopo,
    LimitesDelegacao,
    Perfil,
    Recurso,
    TipoEscopo,
)
from .db import leitura_snapshot, linhas_como_dict
from .esquemas import RESPOSTAS_COMUNS
from .seguranca import Usuario, obter_usuario_atual

router = APIRouter(prefix="/admin/permissoes", tags=["Administracao"],
                   responses=RESPOSTAS_COMUNS)

# ADR-0046: o contrato puro pode evoluir antes da cobertura integral das rotas.
# A API publicada permanece fechada ate a migracao e os testes de isolamento.
PerfilPublicado = Literal[
    "LEITOR_CATALOGO", "OPERADOR_COLETAS", "CURADOR_PRIVACIDADE", "ANALISTA_ACESSOS",
    "GESTOR_FONTES", "EXPORTADOR", "USUARIO_CREDENCIAL", "ADMINISTRADOR", "ADMIN_ESCOPO",
]
EscopoPublicado = Literal["GLOBAL", "AMBIENTE", "FONTE", "CREDENCIAL", "BANCO"]
_GLOBAL = Recurso(TipoEscopo.GLOBAL)
_NOMES = {
    Perfil.LEITOR_CATALOGO: "Leitor do catálogo",
    Perfil.OPERADOR_COLETAS: "Operador de coletas",
    Perfil.CURADOR_PRIVACIDADE: "Curador de privacidade",
    Perfil.ANALISTA_ACESSOS: "Analista de acessos",
    Perfil.GESTOR_FONTES: "Gestor de fontes",
    Perfil.EXPORTADOR: "Exportador",
    Perfil.USUARIO_CREDENCIAL: "Usuário de credencial",
    Perfil.ADMINISTRADOR: "Administrador global",
    Perfil.ADMIN_ESCOPO: "Administrador de escopo",
}


def _admin(ator: Usuario = Depends(obter_usuario_atual)) -> Usuario:
    exigir_recurso(ator, Acao.ADMIN_PERMISSOES, _GLOBAL)
    return ator


def _gestor(ator: Usuario = Depends(obter_usuario_atual)) -> Usuario:
    if not contrato_acesso.GRANULAR_PUBLICADO:
        return _admin(ator)
    exigir_em_algum_escopo(ator, Acao.PERMISSOES_GERIR)
    return ator


def _conferir_revisao(cur, ator):
    revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
    if ator.politica is not None and ator.politica.revisao != revisao:
        raise HTTPException(409, "As permissões mudaram. Atualize a página.")
    return revisao


def _gate_escopo(tipo, perfil=None):
    if not contrato_acesso.GRANULAR_PUBLICADO and (tipo == "BANCO" or perfil == "ADMIN_ESCOPO"):
        raise ValueError("Contrato granular ainda nao habilitado")


class Entrada(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Mutacao(Entrada):
    revisao_esperada: Annotated[int, Field(ge=0, strict=True)]


class GrupoNovo(Mutacao):
    nome: Annotated[str, Field(min_length=1, max_length=128)]


class Estado(Mutacao):
    ativo: bool


class VinculoNovo(Mutacao):
    grupo_id: Annotated[int, Field(gt=0, strict=True)]
    issuer: Annotated[str, Field(min_length=1, max_length=2048)]
    claim: Literal["groups", "roles"]
    valor: Annotated[str, Field(min_length=1, max_length=512)]
    ativo: bool = True


class DelegacaoNova(Entrada):
    perfis: list[Perfil]
    pode_subdelegar: bool = False

    @model_validator(mode="after")
    def validar(self):
        if len(set(self.perfis)) != len(self.perfis):
            raise ValueError("Não repita perfis")
        self.limites()
        return self

    def limites(self):
        return LimitesDelegacao(frozenset(self.perfis), self.pode_subdelegar)


class AtribuicaoNova(Mutacao):
    pessoa_id: UUID | None = None
    grupo_id: Annotated[int, Field(gt=0, strict=True)] | None = None
    perfil: PerfilPublicado
    tipo_escopo: EscopoPublicado
    ambiente_sigla: str | None = None
    fonte_id: Annotated[int, Field(gt=0, strict=True)] | None = None
    credencial_id: Annotated[int, Field(gt=0, strict=True)] | None = None
    recurso_banco_id: Annotated[int, Field(gt=0, le=9007199254740991, strict=True)] | None = None
    valida_ate: datetime | None = None
    delegacao: DelegacaoNova | None = None

    @model_validator(mode="after")
    def validar_alvo(self):
        _gate_escopo(self.tipo_escopo, self.perfil)
        if (self.pessoa_id is None) == (self.grupo_id is None):
            raise ValueError("Escolha uma pessoa ou um grupo")
        escopo = Escopo(self.tipo_escopo, self.ambiente_sigla, self.fonte_id, self.credencial_id,
                        self.recurso_banco_id)
        Atribuicao(1, self.perfil, escopo, valida_ate=self.valida_ate,
                   delegacao=self.delegacao.limites() if self.delegacao is not None else None)
        if self.valida_ate is not None and self.valida_ate <= datetime.now(UTC):
            raise ValueError("A validade deve estar no futuro")
        self.ambiente_sigla = escopo.ambiente
        return self


class Simulacao(Entrada):
    pessoa_id: UUID
    acao: Acao
    tipo_escopo: EscopoPublicado
    ambiente_sigla: str | None = None
    fonte_id: Annotated[int, Field(gt=0, strict=True)] | None = None
    credencial_id: Annotated[int, Field(gt=0, strict=True)] | None = None
    recurso_banco_id: Annotated[int, Field(gt=0, le=9007199254740991, strict=True)] | None = None

    @model_validator(mode="after")
    def validar_escopo(self):
        _gate_escopo(self.tipo_escopo)
        if not contrato_acesso.GRANULAR_PUBLICADO and self.acao == Acao.PERMISSOES_GERIR:
            raise ValueError("Administracao delegada ainda nao habilitada")
        # Em fonte, o ambiente vem sempre do cadastro atual.
        if self.tipo_escopo == TipoEscopo.FONTE and self.ambiente_sigla is not None:
            raise ValueError("O ambiente da fonte é resolvido pelo Farol")
        Escopo(self.tipo_escopo, self.ambiente_sigla, self.fonte_id, self.credencial_id,
               self.recurso_banco_id)
        return self


def _pagina(cur, colunas, origem, where, params, ordem, pagina, tamanho):
    revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
    total = int(cur.execute(f"SELECT COUNT(*) {origem} {where}", *params).fetchval())
    cur.execute(
        f"SELECT {colunas} {origem} {where} ORDER BY {ordem} OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
        *params, (pagina - 1) * tamanho, tamanho,
    )
    itens = linhas_como_dict(cur)
    for item in itens:
        if item.get("pessoa_id"):
            item["pessoa_id"] = str(UUID(str(item["pessoa_id"])))
    return {"itens": itens, "total": total, "pagina": pagina, "tamanho": tamanho, "revisao": revisao}


@router.get("/referencias")
def referencias(ator: Usuario = Depends(_gestor)):
    granular = contrato_acesso.GRANULAR_PUBLICADO
    global_ = gestao_permissoes.global_no_instante(ator)
    agora = datetime.now(UTC)
    poderes = gestao_permissoes.autoridades(ator, agora)
    with leitura_snapshot() as cur:
        revisao = _conferir_revisao(cur, ator)
        proprietario = hierarquia.proprietario_no_cursor(cur, ator)
        cur.execute("SELECT Sigla AS sigla, Nome AS nome FROM ctrl.Ambiente ORDER BY Nome,Sigla")
        ambientes = [a for a in linhas_como_dict(cur) if global_ or gestao_permissoes.pode_gerir(
            ator, Recurso(TipoEscopo.AMBIENTE, ambiente=a["sigla"]), agora)]
        cur.execute(
            "SELECT FonteId AS id, NomeFonte AS nome, Ambiente AS ambiente_sigla FROM ctrl.Fonte ORDER BY NomeFonte,FonteId",
        )
        candidatas = linhas_como_dict(cur)
        fontes = []
        bancos_do_ator = []
        if not global_ and granular:
            filtro, params = predicado_banco(ator, Acao.PERMISSOES_GERIR, "b.FonteId", "b.RecursoBancoId")
            cur.execute(f"SELECT DISTINCT b.FonteId FROM pub.vRecursoBancoAtual b WHERE {filtro}", *params)
            bancos_do_ator = [int(row[0]) for row in cur.fetchall()]
        for fonte in candidatas:
            gerenciavel = global_ or gestao_permissoes.pode_gerir(
                ator, Recurso(TipoEscopo.FONTE, fonte["ambiente_sigla"], fonte["id"]), agora)
            if gerenciavel or fonte["id"] in bancos_do_ator:
                fontes.append({**fonte, "gerenciavel": gerenciavel})
        credenciais = []
        if global_:
            # Metadados, jamais SegredoCifrado.
            cur.execute("SELECT CredencialId AS id, NomeCredencial AS nome FROM ctrl.Credencial ORDER BY NomeCredencial,CredencialId")
            credenciais = linhas_como_dict(cur)
        nomes_fontes = {f["id"]: f["nome"] for f in candidatas}
        nomes_bancos = {}
        ids_bancos = [a.escopo.recurso_banco_id for a in poderes if a.escopo.tipo == TipoEscopo.BANCO]
        if ids_bancos:
            cur.execute(
                "SELECT RecursoBancoId,NomeBanco,FonteId FROM pub.vRecursoBancoGeracao "
                "WHERE RecursoBancoId IN (SELECT id FROM OPENJSON(?) WITH(id bigint '$'))",
                json.dumps(ids_bancos),
            )
            nomes_bancos = {int(row.RecursoBancoId): row.NomeBanco + " · " + nomes_fontes.get(row.FonteId, "Fonte")
                            for row in cur.fetchall()}
        rotulos = {
            a.atribuicao_id: ("Todo o Farol" if a.escopo.tipo == TipoEscopo.GLOBAL else
                             "Ambiente " + a.escopo.ambiente if a.escopo.tipo == TipoEscopo.AMBIENTE else
                             nomes_fontes.get(a.escopo.fonte_id, "Fonte") if a.escopo.tipo == TipoEscopo.FONTE else
                             nomes_bancos.get(a.escopo.recurso_banco_id, "Banco indisponível"))
            for a in poderes
        }
    codigos = set(_NOMES)
    if not granular:
        codigos.discard(Perfil.ADMIN_ESCOPO)
    if not global_:
        codigos = {p for a in poderes if a.delegacao is not None for p in a.delegacao.perfis}
        if any(a.delegacao is not None and a.delegacao.pode_subdelegar for a in poderes):
            codigos.add(Perfil.ADMIN_ESCOPO)
    escopos = {a.escopo.tipo.value for a in poderes}
    pode_ambiente = global_ or "AMBIENTE" in escopos
    pode_fonte = pode_ambiente or "FONTE" in escopos
    perfis = []
    for perfil in _NOMES:
        if perfil not in codigos:
            continue
        tipos = (["GLOBAL"] if perfil == Perfil.ADMINISTRADOR else
                 ["CREDENCIAL"] if perfil == Perfil.USUARIO_CREDENCIAL else
                 (["GLOBAL"] if global_ and perfil != Perfil.ADMIN_ESCOPO else [])
                 + (["AMBIENTE"] if pode_ambiente else [])
                 + (["FONTE"] if pode_fonte else [])
                 + (["BANCO"] if granular and perfil in PERFIS_BANCO else []))
        if tipos:
            perfis.append({"codigo": perfil.value, "nome": _NOMES[perfil],
                           "acoes": sorted(a.value for a in ACOES_POR_PERFIL[perfil]
                                           if granular or a in ACOES_PUBLICADAS),
                           "escopos": tipos,
                           "pode_conceder": perfil != Perfil.ADMINISTRADOR or proprietario,
                           "motivo_bloqueio": (hierarquia.PROPRIETARIO_NECESSARIO
                                               if perfil == Perfil.ADMINISTRADOR and not proprietario else None)})
    return {
        "revisao": revisao, "administracao_global": global_, "granular_disponivel": granular,
        "proprietario_local": proprietario, "pode_alterar_pessoas": proprietario,
        "pode_conceder_administrador_global": proprietario,
        "motivo_alterar_pessoas": None if proprietario else hierarquia.PROPRIETARIO_NECESSARIO,
        "perfis": perfis, "acoes": [a.value for a in Acao if granular or a in ACOES_PUBLICADAS],
        "ambientes": ambientes, "fontes": fontes, "credenciais": credenciais,
        "autoridades": [{
            "id": a.atribuicao_id, "perfil": a.perfil.value, "rotulo_escopo": rotulos[a.atribuicao_id],
            "tipo_escopo": a.escopo.tipo.value, "ambiente_sigla": a.escopo.ambiente,
            "fonte_id": a.escopo.fonte_id, "recurso_banco_id": a.escopo.recurso_banco_id,
            "ambiente_limite": a.ambiente_limite, "valida_ate": a.valida_ate,
            "delegacao": ({"perfis": sorted(p.value for p in a.delegacao.perfis),
                           "pode_subdelegar": a.delegacao.pode_subdelegar}
                          if a.delegacao is not None else None),
        } for a in poderes],
    }


@router.get("/bancos")
def bancos_delegaveis(fonte_id: int = Query(..., gt=0),
                      q: str = Query("", max_length=128),
                      pagina: int = Query(1, ge=1), tamanho: int = Query(25, ge=1, le=100),
                      ator: Usuario = Depends(_gestor)):
    if not contrato_acesso.GRANULAR_PUBLICADO:
        raise HTTPException(404, "Recurso indisponível")
    filtro, params = predicado_banco(ator, Acao.PERMISSOES_GERIR, "b.FonteId", "b.RecursoBancoId")
    with leitura_snapshot() as cur:
        _conferir_revisao(cur, ator)
        return _pagina(cur, "b.RecursoBancoId AS id,b.NomeBanco AS nome,b.FonteId AS fonte_id,"
                       "b.AmbienteSigla AS ambiente_sigla", "FROM pub.vRecursoBancoAtual b",
                       f"WHERE b.FonteId=? AND b.NomeBanco LIKE ? AND ({filtro})",
                       [fonte_id, f"%{q}%", *params], "b.NomeBanco,b.RecursoBancoId", pagina, tamanho)


@router.get("/destinatarios")
def destinatarios(tipo: Literal["pessoa", "grupo"], q: str = Query("", max_length=128),
                   pagina: int = Query(1, ge=1), tamanho: int = Query(25, ge=1, le=100),
                   ator: Usuario = Depends(_gestor)):
    # Selecao de destinatarios existentes. Nao revela identidade externa,
    # claims, associacoes de grupo, permissões nem dados do catalogo.
    with leitura_snapshot() as cur:
        _conferir_revisao(cur, ator)
        if tipo == "pessoa":
            return _pagina(cur, "p.PessoaId AS pessoa_id,p.Rotulo AS rotulo",
                           "FROM web.Pessoa p", "WHERE p.Ativa=1 AND p.Rotulo LIKE ?", [f"%{q}%"],
                           "p.Rotulo,p.PessoaId", pagina, tamanho)
        return _pagina(cur, "g.GrupoId AS id,g.Nome AS nome", "FROM web.GrupoAcesso g",
                       "WHERE g.Ativo=1 AND g.Nome LIKE ?", [f"%{q}%"],
                       "g.Nome,g.GrupoId", pagina, tamanho)


@router.get("/pessoas")
def pessoas(pagina: int = Query(1, ge=1), tamanho: int = Query(25, ge=1, le=100),
            q: str = Query("", max_length=256), ator: Usuario = Depends(_admin)):
    where, params = ("WHERE p.Rotulo LIKE ?", [f"%{q}%"]) if q else ("", [])
    with leitura_snapshot() as cur:
        _conferir_revisao(cur, ator)
        resultado = _pagina(cur, "p.PessoaId AS pessoa_id,p.Rotulo AS rotulo,p.Ativa AS ativo,"
                            "p.CriadaEm AS criada_em", "FROM web.Pessoa p", where, params,
                            "p.Rotulo,p.PessoaId", pagina, tamanho)
        proprietario = hierarquia.proprietario_no_cursor(cur, ator)
        ancoras = set(hierarquia.ancoras_no_cursor(cur).values()) if proprietario else set()
        for item in resultado["itens"]:
            local = hierarquia.pessoa_local_no_cursor(cur, item["pessoa_id"])
            motivo = (hierarquia.CONTA_LOCAL_PROTEGIDA if local else
                      hierarquia.PROPRIETARIO_NECESSARIO if not proprietario else
                      hierarquia.ULTIMA_ANCORA if item["ativo"] and ancoras == {item["pessoa_id"]} else None)
            item.update(proprietario_local=local, pode_alterar_estado=motivo is None,
                        motivo_bloqueio_estado=motivo)
        return resultado


@router.get("/grupos")
def grupos(pagina: int = Query(1, ge=1), tamanho: int = Query(25, ge=1, le=100),
           q: str = Query("", max_length=128), ator: Usuario = Depends(_admin)):
    where, params = ("WHERE g.Nome LIKE ?", [f"%{q}%"]) if q else ("", [])
    with leitura_snapshot() as cur:
        _conferir_revisao(cur, ator)
        resultado = _pagina(cur, "g.GrupoId AS id,g.Nome AS nome,g.Ativo AS ativo,"
                            "(SELECT COUNT(*) FROM web.MembroGrupo m WHERE m.GrupoId=g.GrupoId AND m.Ativo=1) "
                            "AS membros_locais", "FROM web.GrupoAcesso g", where, params,
                            "g.Nome,g.GrupoId", pagina, tamanho)
        proprietario = hierarquia.proprietario_no_cursor(cur, ator)
        for item in resultado["itens"]:
            item.update(hierarquia.capacidade_grupo_no_cursor(cur, ator, item["id"], proprietario=proprietario))
        return resultado


@router.get("/grupos/{grupo_id}/membros")
def membros(grupo_id: int, pagina: int = Query(1, ge=1), tamanho: int = Query(25, ge=1, le=100),
            q: str = Query("", max_length=256), ator: Usuario = Depends(_admin)):
    with leitura_snapshot() as cur:
        if cur.execute("SELECT 1 FROM web.GrupoAcesso WHERE GrupoId=?", grupo_id).fetchone() is None:
            raise HTTPException(404, "Grupo não encontrado")
        _conferir_revisao(cur, ator)
        capacidade = hierarquia.capacidade_grupo_no_cursor(cur, ator, grupo_id)
        resultado = _pagina(cur, "p.PessoaId AS pessoa_id,p.Rotulo AS rotulo,m.Ativo AS ativo",
                            "FROM web.MembroGrupo m JOIN web.Pessoa p ON p.PessoaId=m.PessoaId",
                            "WHERE m.GrupoId=? AND p.Rotulo LIKE ?", [grupo_id, f"%{q}%"],
                            "p.Rotulo,p.PessoaId", pagina, tamanho)
        resultado.update(capacidade)
        for item in resultado["itens"]:
            item.update(pode_alterar_estado=capacidade["pode_gerir_membros"],
                        motivo_bloqueio_estado=capacidade["motivo_bloqueio"])
        return resultado


@router.get("/atribuicoes")
def atribuicoes(pagina: int = Query(1, ge=1), tamanho: int = Query(25, ge=1, le=100),
                q: str = Query("", max_length=256), ator: Usuario = Depends(_gestor)):
    with leitura_snapshot() as cur:
        _conferir_revisao(cur, ator)
        if contrato_acesso.GRANULAR_PUBLICADO:
            return gestao_permissoes.listar_atribuicoes(cur, ator, q=q, pagina=pagina, tamanho=tamanho)
        return _pagina(
            cur, "a.AtribuicaoId AS id,a.PessoaId AS pessoa_id,a.GrupoId AS grupo_id,"
            "COALESCE(p.Rotulo,g.Nome) AS destinatario,a.Perfil AS perfil,a.TipoEscopo AS tipo_escopo,"
            "a.AmbienteSigla AS ambiente_sigla,a.FonteId AS fonte_id,f.NomeFonte AS fonte_nome,"
            "a.CredencialId AS credencial_id,c.NomeCredencial AS credencial_nome,"
            "a.CriadaEm AS criada_em,a.ValidaAte AS valida_ate,a.RevogadaEm AS revogada_em",
            "FROM web.AtribuicaoAcesso a LEFT JOIN web.Pessoa p ON p.PessoaId=a.PessoaId "
            "LEFT JOIN web.GrupoAcesso g ON g.GrupoId=a.GrupoId "
            "LEFT JOIN ctrl.Fonte f ON f.FonteId=a.FonteId "
            "LEFT JOIN ctrl.Credencial c ON c.CredencialId=a.CredencialId",
            "WHERE COALESCE(p.Rotulo,g.Nome) LIKE ?", [f"%{q}%"],
            "a.AtribuicaoId DESC", pagina, tamanho,
        )


@router.get("/vinculos-oidc")
def vinculos(pagina: int = Query(1, ge=1), tamanho: int = Query(25, ge=1, le=100),
             q: str = Query("", max_length=512), ator: Usuario = Depends(_admin)):
    with leitura_snapshot() as cur:
        _conferir_revisao(cur, ator)
        resultado = _pagina(
            cur, "v.VinculoId AS id,v.GrupoId AS grupo_id,g.Nome AS grupo_nome,"
            "v.Issuer AS issuer,v.Claim AS claim,v.Valor AS valor,v.Ativo AS ativo",
            "FROM web.VinculoGrupoOidc v JOIN web.GrupoAcesso g ON g.GrupoId=v.GrupoId",
            "WHERE g.Nome LIKE ? OR v.Valor LIKE ?", [f"%{q}%", f"%{q}%"],
            "g.Nome,v.VinculoId", pagina, tamanho,
        )
        proprietario = hierarquia.proprietario_no_cursor(cur, ator)
        for item in resultado["itens"]:
            capacidade = hierarquia.capacidade_grupo_no_cursor(
                cur, ator, item["grupo_id"], proprietario=proprietario,
            )
            motivo = (capacidade["motivo_bloqueio"] if item["ativo"] else "Este vínculo já foi revogado.")
            item.update(pode_revogar=motivo is None, motivo_bloqueio_revogacao=motivo,
                        administracao_global_protegida=capacidade["administracao_global_protegida"])
        return resultado


def _escrever(funcao, entrada: Mutacao, ator: Usuario, request: Request, **kwargs):
    politica = getattr(ator, "politica", None)
    if politica is not None and politica.revisao != entrada.revisao_esperada:
        raise HTTPException(409, "As permissões mudaram. Atualize a página antes de salvar.")
    try:
        resultado = funcao(
            ator=ator, revisao_esperada=entrada.revisao_esperada,
            correlacao_id=getattr(request.state, "correlacao_id", None), **kwargs,
        )
    except (repo.ConflitoPoliticaError, repo.UltimoAdministradorError) as exc:
        raise HTTPException(409, str(exc)) from exc
    except repo.RecursoAcessoInexistenteError as exc:
        raise HTTPException(404, "Registro de acesso não encontrado") from exc
    except hierarquia.ProprietarioNecessarioError as exc:
        raise HTTPException(403, {"codigo": exc.codigo, "mensagem": str(exc)}) from exc
    except PermissionError as exc:
        raise HTTPException(403, "Administração de permissões não autorizada") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except pyodbc.IntegrityError as exc:
        raise HTTPException(409, "Confira o destinatário, o escopo e se o registro já existe.") from exc
    return {"revisao": resultado["Revisao"],
            **{k: resultado[v] for k, v in (
                ("id", "AtribuicaoId"), ("grupo_id", "GrupoId"), ("vinculo_id", "VinculoId"),
                ("pessoa_id", "PessoaId"),
            ) if v in resultado}}


@router.post("/grupos", status_code=201)
def criar_grupo(entrada: GrupoNovo, request: Request, ator: Usuario = Depends(_admin)):
    return _escrever(repo.criar_grupo, entrada, ator, request, nome=entrada.nome)


@router.put("/grupos/{grupo_id}")
def estado_grupo(grupo_id: int, entrada: Estado, request: Request, ator: Usuario = Depends(_admin)):
    return _escrever(repo.mudar_estado_grupo, entrada, ator, request, grupo_id=grupo_id, ativo=entrada.ativo)


@router.put("/pessoas/{pessoa_id}/estado")
def estado_pessoa(pessoa_id: UUID, entrada: Estado, request: Request, ator: Usuario = Depends(_admin)):
    return _escrever(repo.mudar_estado_pessoa, entrada, ator, request,
                     pessoa_id=str(pessoa_id), ativa=entrada.ativo)


@router.put("/grupos/{grupo_id}/membros/{pessoa_id}")
def estado_membro(grupo_id: int, pessoa_id: UUID, entrada: Estado, request: Request,
                  ator: Usuario = Depends(_admin)):
    return _escrever(repo.mudar_membro, entrada, ator, request,
                     grupo_id=grupo_id, pessoa_id=str(pessoa_id), ativo=entrada.ativo)


@router.post("/vinculos-oidc", status_code=201)
def criar_vinculo(entrada: VinculoNovo, request: Request, ator: Usuario = Depends(_admin)):
    return _escrever(repo.vincular_grupo_oidc, entrada, ator, request,
                     **entrada.model_dump(exclude={"revisao_esperada"}))


@router.post("/vinculos-oidc/{vinculo_id}/revogar")
def revogar_vinculo(vinculo_id: int, entrada: Mutacao, request: Request,
                    ator: Usuario = Depends(_admin)):
    return _escrever(repo.revogar_vinculo_oidc, entrada, ator, request, vinculo_id=vinculo_id)


@router.post("/atribuicoes", status_code=201)
def conceder(entrada: AtribuicaoNova, request: Request, ator: Usuario = Depends(_gestor)):
    valores = entrada.model_dump(exclude={"revisao_esperada", "delegacao"})
    valores["delegacao"] = entrada.delegacao.limites() if entrada.delegacao is not None else None
    if valores["pessoa_id"] is not None:
        valores["pessoa_id"] = str(valores["pessoa_id"])
    return _escrever(repo.criar_atribuicao, entrada, ator, request, **valores)


@router.post("/atribuicoes/{atribuicao_id}/revogar")
def revogar(atribuicao_id: int, entrada: Mutacao, request: Request, ator: Usuario = Depends(_gestor)):
    return _escrever(repo.revogar_atribuicao, entrada, ator, request, atribuicao_id=atribuicao_id)


@router.post("/simular")
def simular(entrada: Simulacao, ator: Usuario = Depends(_gestor)):
    pessoa_id = str(entrada.pessoa_id)
    agora = datetime.now(UTC)
    propria = pessoa_id == getattr(ator, "pessoa_id", None)
    prova_ate = getattr(ator, "grupos_oidc_validos_ate", None)
    usar_prova = propria and prova_ate is not None and prova_ate > agora
    with leitura_snapshot() as cur:
        if cur.execute("SELECT 1 FROM web.Pessoa WHERE PessoaId=?", pessoa_id).fetchone() is None:
            raise HTTPException(404, "Pessoa não encontrada")
        snapshot = repo.carregar_politica_no_cursor(
            cur, pessoa_id, issuer=getattr(ator, "issuer_oidc", None) if usar_prova else None,
            claims=getattr(ator, "claims_oidc", None) if usar_prova else None,
        )
        _conferir_revisao(cur, ator)
        try:
            alvo = repo.resolver_escopo_no_cursor(cur, Escopo(
                entrada.tipo_escopo, entrada.ambiente_sigla, entrada.fonte_id,
                entrada.credencial_id, entrada.recurso_banco_id))
        except repo.RecursoAcessoInexistenteError:
            raise HTTPException(404, "Recurso não encontrado") from None
        if not gestao_permissoes.pode_gerir(ator, alvo, agora):
            raise HTTPException(404, "Recurso não encontrado")
        politica = politica_de_snapshot(snapshot)
        decisao = politica.avaliar(entrada.acao, alvo, agora=agora)
    return {
        "revisao": snapshot.revisao, "permitido": decisao.permitido, "motivo": decisao.motivo,
        "evidencia": "SESSAO_ATUAL" if usar_prova else "LOCAL",
        "aviso": ("Inclui a prova de grupos da sua sessão atual."
                  if usar_prova else
                  "Considera atribuições diretas e grupos locais. Grupos corporativos de outra pessoa "
                  "dependem de uma prova de login válida e não são presumidos nesta simulação."),
        "atribuicoes": [{
            "id": a.atribuicao_id, "perfil": a.perfil.value, "origem": a.origem,
            "escopo": {"tipo": a.escopo.tipo.value, "ambiente_sigla": a.escopo.ambiente,
                       "fonte_id": a.escopo.fonte_id, "credencial_id": a.escopo.credencial_id,
                       "recurso_banco_id": a.escopo.recurso_banco_id},
            "expira_em": a.valida_ate,
        } for a in politica.atribuicoes if a.atribuicao_id in decisao.atribuicoes
          and gestao_permissoes.global_no_instante(ator, agora)],
    }
