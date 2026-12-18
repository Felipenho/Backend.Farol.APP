"""Fronteira confiavel entre BFF, sessao OIDC e politica local (ADR-0045)."""
from __future__ import annotations

import logging
from datetime import UTC, datetime
from hmac import compare_digest

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool

from . import acesso_repositorio, hierarquia_administrativa, local_repositorio, oidc_repositorio
from .acesso_http import politica_de_snapshot
from .autorizacao import ACOES_POR_PERFIL, ACOES_PUBLICADAS, Acao, Recurso, TipoEscopo
from .config import get_settings
from .db import leitura_snapshot
from .identidade import Usuario
from .manifesto_autorizacao import OPERACOES_OIDC
from .oidc_rede import PoliticaRedeOidc, TransporteOidc

log = logging.getLogger("govweb.oidc_runtime")
_ESCRITAS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def header_unico(request: Request, nome: str) -> str:
    valores = request.headers.getlist(nome)
    if len(valores) != 1:
        raise HTTPException(401, "Canal de autenticacao invalido")
    return valores[0]


def exigir_modo_oidc() -> None:
    if get_settings().auth_mode != "oidc":
        raise HTTPException(409, {"codigo": "SSO_MODO_INDISPONIVEL",
                                 "mensagem": "O login corporativo local requer a preparacao operacional inicial"})


def validar_canal_bff(request: Request) -> None:
    exigir_modo_oidc()
    informado = header_unico(request, "X-Farol-BFF-Key")
    esperado = get_settings().bff_key.get_secret_value()
    if not esperado or not compare_digest(informado.encode(), esperado.encode()):
        raise HTTPException(401, "Canal de autenticacao invalido")


def validar_origem(request: Request) -> None:
    valores = request.headers.getlist("X-Farol-Origin")
    if len(valores) != 1 or valores[0] != get_settings().public_origin:
        raise HTTPException(403, "Origem da requisicao nao autorizada")


def referencia_sessao(request: Request) -> str:
    return header_unico(request, "X-Farol-Session")


def configuracao_rede():
    s = get_settings()
    politica = PoliticaRedeOidc(s.sso_allowed_hosts, s.sso_allowed_ports, s.sso_private_networks)
    return politica, lambda: TransporteOidc(politica, ca_file=s.sso_ca_file)


def callback_uri(finalidade: str) -> str:
    if finalidade not in {"LOGIN", "TESTE"}:
        raise ValueError("Finalidade OIDC invalida")
    caminho = "/auth/oidc/callback" if finalidade == "LOGIN" else "/auth/oidc/teste/callback"
    return get_settings().public_origin + caminho


def usuario_de_sessao(cur, sessao: dict, *, referencia_local: str | None = None) -> Usuario:
    snapshot = acesso_repositorio.carregar_politica_no_cursor(
        cur, sessao["pessoa_id"], issuer=sessao["issuer"], claims=sessao["claims"],
    )
    politica = politica_de_snapshot(snapshot)
    if not politica.pessoa_ativa:
        raise HTTPException(401, "Sessao indisponivel")
    agora = datetime.now(UTC)
    acoes = {acao for item in politica.atribuicoes
             if item.vigente(agora)
             for acao in ACOES_POR_PERFIL[item.perfil] if acao in ACOES_PUBLICADAS}
    # Compatibilidade visual; nenhuma decisao local consulta esse rotulo.
    papel = ("ADMIN" if Acao.ADMIN_PERMISSOES in acoes else
             "CURADOR" if Acao.PRIVACIDADE_CURAR in acoes else
             "OPERADOR" if Acao.OPERACAO_COLETAR in acoes else "VIEWER")
    return Usuario(email=sessao["rotulo"], papel=papel, sujeito_id="farol:" + sessao["pessoa_id"],
                   politica=politica, pessoa_id=sessao["pessoa_id"],
                   grupos_oidc=snapshot.grupos_oidc, geracao_oidc=sessao["geracao_oidc"], grupos_oidc_validos_ate=sessao["valida_ate"],
                   issuer_oidc=sessao["issuer"], claims_oidc=sessao["claims"],
                   metodo_autenticacao=sessao.get("autenticacao", "oidc"),
                   referencia_sessao_local=(referencia_local if sessao.get("autenticacao") == "local" else None))


def obter_sessao_autenticada_no_cursor(cur, referencia: str, *, chave: str, csrf: str | None = None, bloquear: bool = False):
    local = local_repositorio.obter_sessao_no_cursor(cur, referencia, csrf=csrf)
    if local is not None:
        return local_repositorio.obter_sessao_no_cursor(cur, referencia, csrf=csrf, bloquear=True) if bloquear else local
    return oidc_repositorio.obter_sessao_no_cursor(cur, referencia, chave=chave, csrf=csrf)


def autenticar_oidc(request: Request, *, validar_escrita: bool = True) -> Usuario:
    validar_canal_bff(request)
    referencia = referencia_sessao(request)
    csrf = None
    if validar_escrita and request.method in _ESCRITAS:
        validar_origem(request)
        csrf = header_unico(request, "X-Farol-CSRF")
    try:
        with leitura_snapshot() as cur:
            exigir_instalacao_operacional(cur)
            sessao = obter_sessao_autenticada_no_cursor(
                cur, referencia, chave=get_settings().sso_key.get_secret_value(), csrf=csrf,
            )
            if sessao is None:
                raise HTTPException(401, "Sessao indisponivel")
            usuario = usuario_de_sessao(cur, sessao, referencia_local=referencia)
        request.state.sessao_oidc_valida_ate = sessao["valida_ate"]
        if sessao.get("autenticacao") == "local":
            request.state.sessao_local_publica = {k: sessao[k] for k in ("absoluta_ate", "perfil_local", "mfa_recente_ate")}
        return usuario
    except HTTPException:
        raise
    except Exception:
        # Nao serializar SQL, claims, identificadores ou material cifrado em logs.
        log.warning("Autenticacao OIDC indisponivel")
        raise HTTPException(503, "Autenticacao temporariamente indisponivel") from None


def sessao_publica(usuario: Usuario, valida_ate: datetime) -> dict:
    agora = datetime.now(UTC)
    politica = usuario.politica
    if politica is None or not politica.pessoa_ativa:
        raise HTTPException(401, "Sessao indisponivel")
    capacidades = sorted({str(acao) for item in politica.atribuicoes
                          if item.vigente(agora)
                          for acao in ACOES_POR_PERFIL[item.perfil] if acao in ACOES_PUBLICADAS})
    expiracoes = [item.valida_ate for item in politica.atribuicoes
                  if item.valida_ate is not None and item.valida_ate > agora]
    if usuario.grupos_oidc and usuario.grupos_oidc_validos_ate is not None:
        expiracoes.append(usuario.grupos_oidc_validos_ate)
    return {"modo": "oidc", "autenticacao": usuario.metodo_autenticacao, "user": {"email": usuario.email, "papel": usuario.papel,
                                   "sujeitoId": usuario.sujeito_id, "pessoaId": usuario.pessoa_id},
            "capacidades": capacidades, "revisao_politica": politica.revisao,
            "autorizacao_valida_ate": min(expiracoes, default=None),
            "valida_ate": valida_ate}


def exigir_admin_sso(usuario: Usuario) -> None:
    if usuario.politica is None or not usuario.politica.avaliar(
            Acao.ADMIN_SSO, Recurso(TipoEscopo.GLOBAL), agora=datetime.now(UTC)).permitido:
        raise HTTPException(403, "Permissao para administrar login corporativo necessaria")


def autorizador_ativacao(request: Request, *, conceder_admin_testado: bool = False):
    """Reavalia iniciador e candidato na mesma transacao de CAS da ativacao."""
    referencia = referencia_sessao(request)
    csrf = header_unico(request, "X-Farol-CSRF")
    chave = get_settings().sso_key.get_secret_value()

    def validar(cur, autor: Usuario, candidato: dict) -> bool:
        sessao = obter_sessao_autenticada_no_cursor(cur, referencia, chave=chave, csrf=csrf, bloquear=True)
        if sessao is None or "farol:" + sessao["pessoa_id"] != autor.sujeito_id:
            raise HTTPException(401, "Sessao iniciadora indisponivel")
        atual = usuario_de_sessao(cur, sessao, referencia_local=referencia)
        exigir_admin_sso(atual)
        hierarquia_administrativa.exigir_proprietario_no_cursor(cur, atual)
        concedido = False
        if conceder_admin_testado:
            if atual.metodo_autenticacao != "local":
                raise HTTPException(403, "A concessao inicial exige autenticacao local de emergencia")
            if candidato["valida_ate"] <= datetime.now(UTC):
                raise HTTPException(409, "A prova corporativa expirou")
            existe = cur.execute(
                "SELECT COUNT(*) FROM web.AtribuicaoAcesso WHERE PessoaId=? AND Perfil='ADMINISTRADOR' "
                "AND TipoEscopo='GLOBAL' AND GrupoId IS NULL AND RevogadaEm IS NULL AND ValidaAte IS NULL",
                candidato["pessoa_id"],
            ).fetchval()
            if not existe:
                cur.execute(
                    "INSERT web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo,ConcedidaPorPessoaId,ConcedidaPorSujeitoId) "
                    "VALUES(?,'ADMINISTRADOR','GLOBAL',?,?)", candidato["pessoa_id"], atual.pessoa_id, atual.sujeito_id,
                )
                oidc_repositorio._auditar(cur, atual, "SSO_CONCEDER_ADMIN_TESTADO", "web.Pessoa",
                                         candidato["pessoa_id"], {"revisao_acl": candidato["revisao_acl"] + 1})
                concedido = True
        snapshot = acesso_repositorio.carregar_politica_no_cursor(
            cur, candidato["pessoa_id"], issuer=candidato["issuer"], claims=candidato["claims"],
        )
        politica = politica_de_snapshot(snapshot)
        if (snapshot.revisao != candidato["revisao_acl"]
                or candidato["valida_ate"] <= datetime.now(UTC)
                or not politica.avaliar(Acao.ADMIN_SSO, Recurso(TipoEscopo.GLOBAL),
                                       agora=datetime.now(UTC)).permitido):
            raise HTTPException(403, "A conta testada precisa ter administracao local vigente")
        return concedido
    return validar


def exigir_instalacao_operacional(cur) -> None:
    try:
        cur.execute("EXEC web.sp_ExigirInstalacaoOperacional")
        while cur.nextset():
            pass
    except Exception as exc:
        raise HTTPException(503, "Conclua o primeiro acesso antes de operar o Farol") from exc


async def proteger_rota_oidc(request: Request) -> None:
    """Dependencia global: o router ja resolveu o handler, antes de chama-lo."""
    if get_settings().auth_mode != "oidc":
        return
    endpoint = request.scope.get("endpoint")
    nome = getattr(endpoint, "__module__", "") + ":" + getattr(endpoint, "__name__", "")
    if nome == "govweb.main:health" and request.method == "GET":
        return
    if (request.method, nome) not in OPERACOES_OIDC:
        raise HTTPException(404, "Recurso nao encontrado")
    if ((nome.startswith("govweb.rotas_oidc:") and request.url.path.startswith("/internal/oidc/"))
            or (nome.startswith("govweb.rotas_local:") and request.url.path.startswith("/internal/local/"))):
        validar_canal_bff(request)
        return
    request.state.usuario_oidc = await run_in_threadpool(autenticar_oidc, request)
