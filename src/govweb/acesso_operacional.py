"""Bootstrap e recuperacao OIDC pelo operador da instalacao.

Nao abre login de emergencia, nao aceita ID token avulso e nao restaura ACL antiga.
Execute em terminal privado com conexao operacional e chaves externas ao banco.
"""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import re
import sys
from contextlib import contextmanager
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from hmac import compare_digest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

import pyodbc

from . import acesso_repositorio as acl
from . import auditoria, oidc_fluxo
from . import oidc_repositorio as oidc
from .acesso_http import politica_de_snapshot
from .autorizacao import Acao, Recurso, TipoEscopo
from .config import Settings, get_settings
from .db import leitura_snapshot, transacao
from .identidade import Usuario
from .identidade_repositorio import hash_exato, registrar_identidade_verificada, texto_exato
from .oidc_runtime import configuracao_rede

RETORNO_OPERACIONAL = "/auth/oidc/operacional"
ENTRA_ISSUER = "https://login.microsoftonline.com/{tenant_id}/v2.0"
ENTRA_SEGREDO_ENV = "FAROL_ENTRA_CLIENT_SECRET"
ENTRA_SEGREDO_ARQUIVO_ENV = "FAROL_ENTRA_CLIENT_SECRET_FILE"


class EtapaOperacional(StrEnum):
    RETORNO = "RETORNO"
    CONSUMO = "CONSUMO"
    TROCA_OIDC = "TROCA_OIDC"
    IDENTIDADE = "IDENTIDADE"
    PERMISSOES = "PERMISSOES"
    PROVA = "PROVA"
    ATIVACAO = "ATIVACAO"


class CodigoOperacional(StrEnum):
    RETORNO_FORMATO = "RETORNO_FORMATO"
    RETORNO_ORIGEM = "RETORNO_ORIGEM"
    RETORNO_STATE = "RETORNO_STATE"
    RETORNO_PROVEDOR = "RETORNO_PROVEDOR"
    TRANSACAO_INDISPONIVEL = "TRANSACAO_INDISPONIVEL"
    MATERIAL_INVALIDO = "MATERIAL_INVALIDO"
    LOGIN_OIDC_INVALIDO = "LOGIN_OIDC_INVALIDO"
    ACESSO_RECUSADO = "ACESSO_RECUSADO"
    ADMIN_PERMANENTE_AUSENTE = "ADMIN_PERMANENTE_AUSENTE"
    PERSISTENCIA_FALHOU = "PERSISTENCIA_FALHOU"
    DADOS_INVALIDOS = "DADOS_INVALIDOS"
    ERRO_INTERNO = "ERRO_INTERNO"


_ORIENTACOES = {
    CodigoOperacional.ADMIN_PERMANENTE_AUSENTE: (
        "Garanta uma pessoa ativa com acesso direto de administrador global, sem expiracao, "
        "no provedor candidato e refaca o teste. O bootstrap exige concessao explicita."
    ),
    CodigoOperacional.RETORNO_FORMATO: (
        "Copie a URL inteira diretamente da barra do navegador, sem Markdown e sem quebrar linhas."
    ),
    CodigoOperacional.RETORNO_ORIGEM: (
        "Use o retorno operacional desta instalacao; nao cole a pagina de login do provedor."
    ),
    CodigoOperacional.RETORNO_STATE: (
        "Use o retorno do teste atual. Se o teste foi encerrado, inicie um novo login."
    ),
    CodigoOperacional.RETORNO_PROVEDOR: (
        "Conclua o login no provedor configurado e inicie um novo teste se ele tiver sido recusado."
    ),
    CodigoOperacional.TRANSACAO_INDISPONIVEL: (
        "Inicie um novo teste; o retorno anterior nao pode ser reutilizado."
    ),
}


class RetornoOperacionalInvalido(ValueError):
    def __init__(self, codigo: CodigoOperacional):
        self.codigo = CodigoOperacional(codigo)
        super().__init__(self.codigo.value)


class FalhaOperacional(RuntimeError):
    def __init__(self, etapa: EtapaOperacional, codigo: CodigoOperacional):
        self.etapa = EtapaOperacional(etapa)
        self.codigo = CodigoOperacional(codigo)
        super().__init__(f"{self.etapa.value}: {self.codigo.value}")


@contextmanager
def etapa_operacional(etapa: EtapaOperacional):
    """Identificar a fronteira que falhou sem transportar texto externo."""
    try:
        yield
    except (oidc.TransicaoOidcOcupada, oidc.VersaoOidcDivergente, EOFError):
        raise
    except Exception as erro:
        if isinstance(erro, RetornoOperacionalInvalido):
            codigo = erro.codigo
        elif isinstance(erro, oidc.FluxoOidcInvalido):
            codigo = CodigoOperacional.TRANSACAO_INDISPONIVEL
        elif isinstance(erro, oidc.MaterialOidcInvalido):
            codigo = CodigoOperacional.MATERIAL_INVALIDO
        elif isinstance(erro, oidc_fluxo.FalhaOidc):
            codigo = CodigoOperacional.LOGIN_OIDC_INVALIDO
        elif isinstance(erro, acl.UltimoAdministradorError):
            codigo = CodigoOperacional.ADMIN_PERMANENTE_AUSENTE
        elif isinstance(erro, PermissionError):
            codigo = CodigoOperacional.ACESSO_RECUSADO
        elif isinstance(erro, pyodbc.Error):
            codigo = CodigoOperacional.PERSISTENCIA_FALHOU
        elif isinstance(erro, ValueError):
            codigo = CodigoOperacional.DADOS_INVALIDOS
        else:
            codigo = CodigoOperacional.ERRO_INTERNO
        raise FalhaOperacional(etapa, codigo) from None


def entrada_oculta(mensagem):
    if not sys.stdin.isatty():
        raise ValueError("Use terminal interativo para informar material de autenticacao")
    return getpass.getpass(mensagem)


def segredo_preparacao(nome_variavel: str | None, arquivo: str | None = None) -> str:
    """Entrada explicita da automacao; nunca transporta o valor em argumentos."""
    if nome_variavel is not None and arquivo is not None:
        raise ValueError("Informe uma unica origem para o segredo")
    if arquivo is not None:
        if not isinstance(arquivo, str) or not arquivo or "\x00" in arquivo:
            raise ValueError("Caminho do segredo invalido")
        caminho = Path(arquivo)
        if not caminho.is_absolute():
            raise ValueError("O arquivo de segredo exige caminho absoluto")
        try:
            bruto = caminho.read_bytes()
            if len(bruto) > 16_384:
                raise ValueError("Arquivo de segredo excede o limite")
            segredo = bruto.decode("utf-8")
        except (OSError, UnicodeError) as exc:
            raise ValueError("Arquivo de segredo indisponivel") from exc
        if not segredo.strip():
            raise ValueError("Arquivo de segredo ausente ou vazio")
        return segredo
    if nome_variavel is None:
        return entrada_oculta("Segredo do cliente OIDC (entrada oculta): ")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", nome_variavel):
        raise ValueError("Nome de variavel de segredo invalido")
    segredo = os.environ.pop(nome_variavel, None)
    if segredo is None or not segredo.strip():
        raise ValueError("Variavel de segredo ausente ou vazia")
    return segredo


def _ambiente_obrigatorio(nome: str, limite: int, campo: str) -> str:
    valor = os.environ.get(nome, "").strip()
    if not valor:
        raise ValueError(f"{campo} obrigatorio")
    return texto_exato(valor, limite, campo)


def _uuid_ambiente(nome: str, campo: str) -> str:
    try:
        return str(UUID(_ambiente_obrigatorio(nome, 64, campo)))
    except (ValueError, AttributeError):
        raise ValueError(f"{campo} invalido") from None


def configuracao_entra_ambiente() -> tuple[oidc.ConfiguracaoOidc, str, str, str]:
    """Monta o candidato Entra sem publicar nem registrar o segredo recebido."""
    tenant_id = _uuid_ambiente("FAROL_ENTRA_TENANT_ID", "tenant ID")
    client_id = _uuid_ambiente("FAROL_ENTRA_CLIENT_ID", "client ID")
    nome = os.environ.get("FAROL_ENTRA_NOME", "Microsoft Entra ID").strip()
    operador = _ambiente_obrigatorio("FAROL_ENTRA_OPERADOR", 128, "operador")
    motivo = os.environ.get(
        "FAROL_ENTRA_MOTIVO", "Importacao da service principal do Microsoft Entra ID",
    ).strip()
    texto_exato(nome, 128, "nome")
    texto_exato(motivo, 500, "motivo")
    config = oidc.ConfiguracaoOidc(
        nome, ENTRA_ISSUER.format(tenant_id=tenant_id), client_id,
        ("openid", "profile", "email"), "client_secret_post",
    )
    arquivo = os.environ.get(ENTRA_SEGREDO_ARQUIVO_ENV) or None
    tem_variavel = ENTRA_SEGREDO_ENV in os.environ
    if arquivo is None and not tem_variavel:
        raise ValueError("Client secret do Entra obrigatorio para a importacao")
    nome_variavel = ENTRA_SEGREDO_ENV if tem_variavel else None
    segredo = segredo_preparacao(nome_variavel, arquivo)
    return config, segredo, operador, motivo


def _material_igual(revisao: dict | None, config: oidc.ConfiguracaoOidc, segredo: str, chave: str) -> bool:
    if revisao is None:
        return False
    material = oidc.obter_material_login(revisao["revisao_id"], chave=chave)
    return material.configuracao == config and compare_digest(
        material.segredo.encode("utf-8"), segredo.encode("utf-8"),
    )


def preparar_entra_ambiente(args) -> dict:
    """Importa a service principal como candidata; nunca ativa ou altera a conta local."""
    settings = validar_configuracao_operacional()
    if args.dry_run:
        # O dry-run nao le nem consome o segredo. Configuracao e discovery ainda
        # sao validados com os mesmos limites da importacao definitiva.
        tenant_id = _uuid_ambiente("FAROL_ENTRA_TENANT_ID", "tenant ID")
        client_id = _uuid_ambiente("FAROL_ENTRA_CLIENT_ID", "client ID")
        nome = os.environ.get("FAROL_ENTRA_NOME", "Microsoft Entra ID").strip()
        config = oidc.ConfiguracaoOidc(
            nome, ENTRA_ISSUER.format(tenant_id=tenant_id), client_id,
            ("openid", "profile", "email"), "client_secret_post",
        )
        operador = _ambiente_obrigatorio("FAROL_ENTRA_OPERADOR", 128, "operador")
        motivo = os.environ.get(
            "FAROL_ENTRA_MOTIVO", "Importacao da service principal do Microsoft Entra ID",
        ).strip()
        texto_exato(operador, 128, "operador")
        texto_exato(motivo, 500, "motivo")
    else:
        config, segredo, operador, motivo = configuracao_entra_ambiente()
    rede, transporte = configuracao_rede()
    oidc_fluxo.descobrir(
        config, revisao_id=1, criar_transporte=transporte, validar_url=rede.validar_url,
    )
    if args.dry_run:
        return {"estado": "discovery_validado", "alterada": False}

    chave = settings.sso_key.get_secret_value()
    estado = oidc.ler_configuracao()
    candidata = estado.get("candidata")
    if _material_igual(candidata, config, segredo, chave):
        return {
            "estado": "candidata", "alterada": False,
            "revisao_id": candidata["revisao_id"], "versao": estado["versao"],
        }
    if candidata is not None and not args.substituir_candidata:
        raise oidc.VersaoOidcDivergente(
            "Ja existe uma configuracao candidata diferente; revise antes de substituir",
        )
    ativa = estado.get("ativa")
    if candidata is None and _material_igual(ativa, config, segredo, chave):
        return {
            "estado": "ativa", "alterada": False,
            "revisao_id": ativa["revisao_id"], "versao": estado["versao"],
        }
    autor = autor_operacional(operador)
    resultado = oidc.criar_revisao(
        config, segredo, chave=chave, versao_esperada=estado["versao"], autor=autor,
    )
    auditoria.registrar(
        autor, "SSO_PREPARAR_OPERACIONAL", "sso.Revisao", str(resultado["revisao_id"]),
        None, {"Motivo": motivo, "Origem": "DOCKER_SECRET", "Provedor": "MICROSOFT_ENTRA"}, None,
    )
    return {**resultado, "estado": "candidata", "alterada": True}


def validar_configuracao_operacional():
    # Preparar em laboratorio nao dispensa validar as raizes do modo OIDC.
    atual = get_settings()
    return Settings.model_validate({**atual.model_dump(), "auth_mode": "oidc"})


def autor_operacional(nome: str) -> Usuario:
    nome = texto_exato(nome.strip(), 128, "operador")
    return Usuario(nome, "ADMIN", "operacao:" + sha256(nome.encode()).hexdigest())


def validar_retorno(url: str, redirect_uri: str, state: str, issuer: str) -> str:
    if not isinstance(url, str):
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_FORMATO)
    # Aceitar somente espacos exteriores acidentais da copia. Nao extrair URLs
    # de Markdown, juntar linhas, nem corrigir state/codigo do provedor.
    url = url.strip()
    if not url or len(url) > 32768 or any(c.isspace() or ord(c) < 32 for c in url):
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_FORMATO)
    try:
        partes, esperado = urlsplit(url), urlsplit(redirect_uri)
    except ValueError:
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_FORMATO) from None
    if (not partes.scheme or not partes.netloc or partes.fragment
            or partes.username is not None or partes.password is not None):
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_FORMATO)
    if (partes.scheme, partes.netloc, partes.path) != (esperado.scheme, esperado.netloc, esperado.path):
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_ORIGEM)
    try:
        params = parse_qs(partes.query, keep_blank_values=True, max_num_fields=20, errors="strict")
    except (ValueError, UnicodeError):
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_FORMATO) from None
    if "error" in params:
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_PROVEDOR)
    if (len(params.get("state", [])) != 1 or len(params.get("code", [])) != 1
            or not params["code"][0] or len(params["code"][0]) > 16384
            or any(ord(c) < 32 for c in params["code"][0])):
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_FORMATO)
    if not compare_digest(params["state"][0].encode(), state.encode()):
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_STATE)
    if "iss" in params and params["iss"] != [issuer]:
        raise RetornoOperacionalInvalido(CodigoOperacional.RETORNO_PROVEDOR)
    return params["code"][0]


def _localizar_pessoa(cur, issuer, subject):
    row = cur.execute(
        "SELECT i.PessoaId,i.Issuer,i.Subject,p.Ativa FROM web.IdentidadeExterna i "
        "JOIN web.Pessoa p ON p.PessoaId=i.PessoaId WHERE i.IssuerHash=? AND i.SubjectHash=?",
        hash_exato(issuer), hash_exato(subject),
    ).fetchone()
    if row is None:
        return None
    if row.Issuer != issuer or row.Subject != subject:
        raise ValueError("Colisao de identidade; operacao recusada")
    if not row.Ativa:
        raise ValueError("Pessoa inativa; recuperacao nao reativa identidade implicitamente")
    return str(UUID(str(row.PessoaId)))


def conceder_administracao_verificada(identidade, *, autor: Usuario, motivo: str) -> str:
    """Provisionamento explicito APOS a validacao criptografica do fluxo local."""
    motivo = texto_exato(motivo.strip(), 500, "motivo")
    if identidade.expira_em <= datetime.now(UTC):
        raise ValueError("Prova OIDC vencida; refaca o teste")
    with leitura_snapshot() as cur:
        _localizar_pessoa(cur, identidade.issuer, identidade.subject)
    pessoa_id = registrar_identidade_verificada(
        identidade.issuer, identidade.subject, identidade.rotulo,
    )
    with transacao() as cur:
        revisao = int(cur.execute(
            "SELECT Revisao FROM web.PoliticaAcesso WITH(UPDLOCK,HOLDLOCK) WHERE PoliticaId=1",
        ).fetchval())
        if identidade.expira_em <= datetime.now(UTC):
            raise ValueError("Prova OIDC vencida; refaca o teste")
        # Revalida o estado apos adquirir o lock de politica.
        _localizar_pessoa(cur, identidade.issuer, identidade.subject)
        existente = cur.execute(
            "SELECT AtribuicaoId FROM web.AtribuicaoAcesso WHERE PessoaId=? "
            "AND Perfil='ADMINISTRADOR' AND TipoEscopo='GLOBAL' AND RevogadaEm IS NULL "
            "AND ValidaAte IS NULL", pessoa_id,
        ).fetchone()
        if existente is None:
            atribuicao_id = int(cur.execute(
                "INSERT INTO web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo) "
                "OUTPUT INSERTED.AtribuicaoId VALUES(?,'ADMINISTRADOR','GLOBAL')", pessoa_id,
            ).fetchval())
            cur.execute(
                "UPDATE web.PoliticaAcesso SET Revisao=Revisao+1,AtualizadaEm=SYSUTCDATETIME() WHERE PoliticaId=1",
            )
            auditoria.registrar(
                autor, "SSO_CONCEDER_ADMIN_OPERACIONAL", "web.AtribuicaoAcesso", str(atribuicao_id),
                None, {"PessoaId": pessoa_id, "Issuer": identidade.issuer, "Motivo": motivo,
                       "Revisao": revisao + 1}, None, cur=cur,
            )
    return pessoa_id


def validar_administrador_operacional(autor_esperado: Usuario):
    def validar(cur, autor: Usuario, candidato: dict):
        if autor.sujeito_id != autor_esperado.sujeito_id or not autor.sujeito_id.startswith("operacao:"):
            raise PermissionError("Autor operacional divergente")
        snapshot = acl.carregar_politica_no_cursor(
            cur, candidato["pessoa_id"], issuer=candidato["issuer"], claims=candidato["claims"],
        )
        politica = politica_de_snapshot(snapshot)
        if (snapshot.revisao != candidato["revisao_acl"]
                or candidato["valida_ate"] <= datetime.now(UTC)
                or not politica.avaliar(Acao.ADMIN_SSO, Recurso(TipoEscopo.GLOBAL),
                                       agora=datetime.now(UTC)).permitido):
            raise PermissionError("A identidade testada nao tem administracao local vigente")
    return validar


def testar_e_ativar(args, *, receber_retorno=None, apresentar=print):
    settings = validar_configuracao_operacional()
    # Nao pedir autenticacao/conceder administracao para uma transicao ja
    # impedida. A confirmacao definitiva repete o guard apos o retorno OIDC.
    oidc.verificar_transicao_execucao()
    chave = settings.sso_key.get_secret_value()
    origem = settings.public_origin
    politica_rede, transporte = configuracao_rede()
    redirect_uri = origem + RETORNO_OPERACIONAL
    autor = autor_operacional(args.operador)
    estado = oidc.ler_configuracao()
    if estado["versao"] != args.versao_esperada:
        raise oidc.VersaoOidcDivergente("Configuracao mudou; confira situacao antes de continuar")
    material = oidc.obter_material_login(args.revisao, chave=chave)
    descoberta = oidc_fluxo.descobrir(
        material.configuracao, revisao_id=args.revisao,
        criar_transporte=transporte, validar_url=politica_rede.validar_url,
    )
    vinculo = oidc.gerar_token()
    inicio = oidc.criar_transacao(
        args.revisao, vinculo, chave=chave, finalidade="TESTE",
        iniciador_sujeito_id=autor.sujeito_id, vinculo_iniciador=vinculo,
    )
    url = oidc_fluxo.criar_url_login(
        material, inicio, descoberta, redirect_uri=redirect_uri,
        origem_publica=origem, validar_url=politica_rede.validar_url,
    )
    apresentar("Abra o endereco abaixo em uma janela privada e autentique a conta administradora pretendida.")
    apresentar(url)
    receber = receber_retorno or (lambda: entrada_oculta("Cole o retorno copiado no navegador (entrada oculta): "))
    with etapa_operacional(EtapaOperacional.RETORNO):
        codigo = validar_retorno(receber(), redirect_uri, inicio.state, material.configuracao.issuer)
    with etapa_operacional(EtapaOperacional.CONSUMO):
        contexto = oidc.consumir_transacao(inicio.state, vinculo, finalidade="TESTE", chave=chave)
    with etapa_operacional(EtapaOperacional.TROCA_OIDC):
        identidade = oidc_fluxo.concluir_login(
            material, contexto, descoberta, codigo=codigo, redirect_uri=redirect_uri,
            origem_publica=origem, criar_transporte=transporte, validar_url=politica_rede.validar_url,
        )
    with etapa_operacional(EtapaOperacional.IDENTIDADE):
        if args.conceder_admin:
            pessoa_id = conceder_administracao_verificada(identidade, autor=autor, motivo=args.motivo)
        else:
            with leitura_snapshot() as cur:
                pessoa_id = _localizar_pessoa(cur, identidade.issuer, identidade.subject)
            if pessoa_id is None:
                raise PermissionError("Identidade sem cadastro local; nenhum acesso foi concedido")
    with etapa_operacional(EtapaOperacional.PERMISSOES):
        with leitura_snapshot() as cur:
            snapshot = acl.carregar_politica_no_cursor(
                cur, pessoa_id, issuer=identidade.issuer, claims=identidade.claims,
            )
        if not politica_de_snapshot(snapshot).avaliar(
                Acao.ADMIN_SSO, Recurso(TipoEscopo.GLOBAL), agora=datetime.now(UTC)).permitido:
            raise PermissionError("A conta testada nao possui administracao local")
    with etapa_operacional(EtapaOperacional.PROVA):
        prova = oidc.registrar_prova_teste(
            contexto, issuer=identidade.issuer, subject=identidade.subject, claims=identidade.claims,
            expira_prova_oidc=identidade.expira_em, revisao_acl=snapshot.revisao, chave=chave,
        )
    with etapa_operacional(EtapaOperacional.ATIVACAO):
        resultado = oidc.ativar_revisao(
            args.revisao, versao_esperada=args.versao_esperada, revisao_acl=snapshot.revisao,
            prova_id=prova["prova_id"], autor=autor, vinculo_iniciador=vinculo, chave=chave,
            validar_administradores=validar_administrador_operacional(autor),
        )
    return {**resultado, "pessoa_id": pessoa_id, "autorizacao_execucao": "OBRIGATORIA"}


def parser():
    p = argparse.ArgumentParser(description="Preparar, testar e ativar o login OIDC do Farol.")
    sub = p.add_subparsers(dest="comando", required=True)
    sub.add_parser("situacao", help="Mostrar configuracao sem segredos e revisao da politica.")
    sub.add_parser("verificar-ativacao",
                   help="Verificar drenagem com a identidade SQL atual, sem alterar configuracao ou acessos.")
    preparar = sub.add_parser("preparar", help="Criar candidato; a revisao ativa permanece intacta.")
    preparar.add_argument("--nome", required=True)
    preparar.add_argument("--issuer", required=True)
    preparar.add_argument("--client-id", required=True)
    preparar.add_argument("--scopes", default="openid profile email")
    preparar.add_argument("--metodo-autenticacao", choices=["client_secret_post", "client_secret_basic"],
                          default="client_secret_post")
    preparar.add_argument("--versao-esperada", type=int, required=True)
    preparar.add_argument("--operador", required=True)
    preparar.add_argument("--motivo", required=True)
    preparar.add_argument("--dry-run", action="store_true", help="Validar discovery sem gravar nem pedir segredo.")
    segredo = preparar.add_mutually_exclusive_group()
    segredo.add_argument("--segredo-env", metavar="NOME_VARIAVEL",
                         help="Consumir o segredo de uma variavel do processo, sem prompt; nunca informe o valor.")
    segredo.add_argument("--segredo-arquivo", metavar="CAMINHO",
                         help="Ler o segredo de um arquivo montado, como /run/secrets; nunca informe o valor.")
    entra = sub.add_parser(
        "preparar-entra-env",
        help="Importar uma service principal Entra do ambiente/Docker Secret como candidata.",
    )
    entra.add_argument("--dry-run", action="store_true", help="Validar discovery sem ler o segredo ou gravar.")
    entra.add_argument(
        "--substituir-candidata", action="store_true",
        help="Substituir explicitamente um rascunho diferente ja existente.",
    )
    ativar = sub.add_parser("testar-ativar", help="Testar OIDC real e ativar com prova de administrador.")
    ativar.add_argument("--revisao", type=int, required=True)
    ativar.add_argument("--versao-esperada", type=int, required=True)
    ativar.add_argument("--operador", required=True)
    ativar.add_argument("--motivo", required=True)
    ativar.add_argument("--conceder-admin", action="store_true",
                        help="Conceder ADMIN explicitamente a identidade comprovada; nao restaura acessos antigos.")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    try:
        if args.comando == "preparar-entra-env":
            resultado = preparar_entra_ambiente(args)
            print(json.dumps(resultado, ensure_ascii=False, default=str))
            return 0
        settings = get_settings()
        if args.comando == "verificar-ativacao":
            oidc.verificar_transicao_execucao()
            print("Pre-verificacao concluida. A ativacao repetira as verificacoes sob lock.")
            return 0
        if args.comando == "situacao":
            with leitura_snapshot() as cur:
                revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
            print(json.dumps({"sso": oidc.ler_configuracao(), "revisao_permissoes": revisao},
                             ensure_ascii=False, default=str))
            return 0
        settings = validar_configuracao_operacional()
        texto_exato(args.motivo.strip(), 500, "motivo")
        if args.comando == "preparar":
            config = oidc.ConfiguracaoOidc(
                args.nome, args.issuer, args.client_id, tuple(args.scopes.split()), args.metodo_autenticacao,
            )
            rede, transporte = configuracao_rede()
            oidc_fluxo.descobrir(config, revisao_id=1, criar_transporte=transporte, validar_url=rede.validar_url)
            if args.dry_run:
                print("Discovery compativel. Nenhuma configuracao ou permissao foi alterada.")
                return 0
            segredo = segredo_preparacao(args.segredo_env, args.segredo_arquivo)
            resultado = oidc.criar_revisao(
                config, segredo, chave=settings.sso_key.get_secret_value(),
                versao_esperada=args.versao_esperada, autor=autor_operacional(args.operador),
            )
            auditoria.registrar(
                autor_operacional(args.operador), "SSO_PREPARAR_OPERACIONAL", "sso.Revisao",
                str(resultado["revisao_id"]), None, {"Motivo": args.motivo}, None,
            )
        else:
            resultado = testar_e_ativar(args)
        print(json.dumps(resultado, ensure_ascii=False, default=str))
        return 0
    except FalhaOperacional as erro:
        orientacao = _ORIENTACOES.get(
            erro.codigo, "Consulte a situacao antes de iniciar um novo teste.",
        )
        parcial = ""
        if erro.etapa in {EtapaOperacional.IDENTIDADE,
                          EtapaOperacional.PERMISSOES, EtapaOperacional.PROVA, EtapaOperacional.ATIVACAO}:
            parcial = " Concessoes operacionais ja confirmadas nao sao desfeitas por uma falha posterior."
        print(f"Operacao nao concluida. Etapa: {erro.etapa.value}; codigo: {erro.codigo.value}. "
              + orientacao + parcial, file=sys.stderr)
        return 1
    except oidc.TransicaoOidcOcupada:
        print("Ativacao adiada: aguarde os trabalhos em andamento e atualize todas as replicas "
              "do coletor antes de repetir o teste.", file=sys.stderr)
        return 3
    except oidc.VersaoOidcDivergente:
        print("Configuracao ou permissoes alteradas. Consulte situacao e refaca o teste.", file=sys.stderr)
        return 4
    except (KeyboardInterrupt, EOFError):
        print("Operacao interrompida. Consulte a situacao antes de tentar novamente.", file=sys.stderr)
        return 2
    except Exception:
        # Excecoes SQL/Pydantic/HTTP podem carregar parametros; nao imprimir traceback.
        print("Operacao nao concluida. Confira configuracao, revisoes, prova e permissoes SQL. "
              "Consulte a auditoria antes de repetir; concessoes operacionais explicitas ja confirmadas "
              "nao sao desfeitas por uma falha posterior de ativacao.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
