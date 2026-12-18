"""govweb-api - backend da Web UI de governanca (FastAPI).

Nunca exposto publicamente: o frontend Next.js faz proxy de /api/* para ca
(sessao opaca autenticada pelo BFF; sem aceitar Bearer avulso).
"""
from __future__ import annotations

import logging
import os
import re
import uuid

import structlog
from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import (
    __version__,
    rotas,
    rotas_acompanhamento_ciclo,
    rotas_admin,
    rotas_crescimento,
    rotas_curadoria,
    rotas_diagnostico,
    rotas_empresas,
    rotas_escopo_coleta,
    rotas_gestao,
    rotas_inventario,
    rotas_local,
    rotas_oidc,
    rotas_panorama,
    rotas_permissoes,
    rotas_saude,
)
from .config import get_settings
from .esquemas import DESCRICAO_API, TAGS_OPENAPI, ErroDetalhe, ErroValidacao
from .oidc_runtime import proteger_rota_oidc

logging.basicConfig(level=get_settings().log_level)
structlog.configure(processors=[
    structlog.processors.add_log_level,
    structlog.processors.TimeStamper(fmt="iso"),
    structlog.processors.JSONRenderer(),
])
log = structlog.get_logger()
_CORRELACAO_CLIENTE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")

# Swagger/OpenAPI so por opt-in (auditoria 2026-08-11): o mapa completo da API
# e material de reconhecimento - em servidor de rede, qualquer logado (VIEWER
# via senha dev) enumeraria todos os endpoints de gestao/admin antes de atacar.
_expor_docs = os.environ.get("GOVWEB_EXPOR_DOCS", "0") == "1" and get_settings().auth_mode == "dev"
app = FastAPI(
    dependencies=[Depends(proteger_rota_oidc)],
    title="Farol — API de Governança de Dados",
    summary="Inventário, classificação LGPD e controle de acesso do parque de dados.",
    description=DESCRICAO_API,
    version=__version__,
    openapi_tags=TAGS_OPENAPI,
    contact={"name": "Time do Farol"},
    docs_url="/api/docs" if _expor_docs else None,
    openapi_url="/api/openapi.json" if _expor_docs else None,
)

# O modo DEV exige escolha explicita; a implantacao de nuvem fixa OIDC.
if get_settings().auth_mode == "dev":
    log.warning(
        "MODO DEV: autenticacao restrita ao laboratorio. "
        "Use GOVWEB_AUTH_MODE=oidc para login corporativo e administrador local."
    )


def _correlacao_id(request: Request) -> str:
    """Le o id criado pelo middleware, com fallback para testes/ASGI interno."""
    return getattr(request.state, "correlacao_id", None) or uuid.uuid4().hex[:16]


def _correlacao_da_requisicao(request: Request) -> str:
    """Aceita IDs interoperaveis sem deixar metadado do cliente quebrar DML.

    web.AuditoriaAcao.CorrelacaoId e NVARCHAR(64); o mesmo limite precisa valer
    antes de o valor chegar a logs, respostas e transacoes auditadas.
    """
    recebido = request.headers.get("X-Request-ID")
    if recebido and _CORRELACAO_CLIENTE.fullmatch(recebido):
        return recebido
    if recebido is not None:
        # Nunca registrar o valor recusado: ele ainda e entrada nao confiavel.
        log.warning(
            "correlacao_cliente_rejeitada",
            rota=str(request.url.path),
            tamanho=len(recebido),
        )
    return uuid.uuid4().hex[:16]


def _resposta_erro(
    request: Request,
    status_code: int,
    detail: str,
    *,
    codigo: str | None = None,
    impacto_atual: int | None = None,
    erros: list[ErroValidacao] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    correlacao_id = _correlacao_id(request)
    corpo = ErroDetalhe(
        detail=detail,
        correlacao_id=correlacao_id,
        codigo=codigo,
        impacto_atual=impacto_atual,
        erros=erros,
    ).model_dump(exclude_none=True)
    resposta_headers = dict(headers or {})
    resposta_headers["X-Request-ID"] = correlacao_id
    if request.url.path.startswith(("/internal/oidc", "/internal/local", "/api/admin/sso")):
        resposta_headers["Cache-Control"] = "no-store"
        resposta_headers["Pragma"] = "no-cache"
    return JSONResponse(status_code=status_code, content=corpo, headers=resposta_headers)


def _mensagem_http(status_code: int, detail: object) -> str:
    """Preserva mensagens 4xx intencionais e mascara falhas de infraestrutura."""
    if status_code >= 500:
        return "Servico temporariamente indisponivel" if status_code == 503 else "Erro interno"
    if isinstance(detail, str) and detail.strip():
        return detail
    if isinstance(detail, dict):
        mensagem = detail.get("mensagem")
        if isinstance(mensagem, str) and mensagem.strip():
            return mensagem
    return "Requisicao recusada"


def _codigo_http(status_code: int, detail: object) -> str | None:
    """Aceita apenas o pequeno codigo de negocio; nunca ecoa objetos arbitrarios."""
    if status_code >= 500 or not isinstance(detail, dict):
        return None
    codigo = detail.get("codigo")
    if not isinstance(codigo, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", codigo):
        return None
    return codigo


def _impacto_atual_http(status_code: int, detail: object) -> int | None:
    """Preserva somente a contagem publica do conflito, nunca o detail arbitrario."""
    if status_code != 409 or not isinstance(detail, dict):
        return None
    if detail.get("codigo") != "JANELA_IMPACTO_DIVERGENTE":
        return None
    impacto = detail.get("impacto_atual")
    if type(impacto) is not int or impacto < 0:  # bool nao e uma contagem valida
        return None
    return impacto


@app.exception_handler(StarletteHTTPException)
async def erro_http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    if exc.status_code >= 500:
        log.error(
            "erro_http_servidor",
            correlacao_id=_correlacao_id(request),
            rota=str(request.url.path),
            status=exc.status_code,
            detalhe=str(exc.detail),
        )
    return _resposta_erro(
        request,
        exc.status_code,
        _mensagem_http(exc.status_code, exc.detail),
        codigo=_codigo_http(exc.status_code, exc.detail),
        impacto_atual=_impacto_atual_http(exc.status_code, exc.detail),
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def erro_validacao(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Nao devolvemos `input` nem `ctx`: ambos podem conter senha, token ou
    # representacao de objetos internos. Campo/msg/type bastam para corrigir a chamada.
    erros = [
        ErroValidacao(
            campo=".".join(str(parte) for parte in erro.get("loc", ())) or "requisicao",
            mensagem=str(erro.get("msg") or "Valor invalido")[:200],
            codigo=str(erro.get("type") or "validation_error")[:100],
        )
        for erro in exc.errors()
    ]
    return _resposta_erro(request, 422, "Requisicao invalida", erros=erros)


@app.middleware("http")
async def correlacao(request: Request, call_next):
    """CorrelationId por request (padrao gd) - amarra logs, resposta e auditoria."""
    correlacao_id = _correlacao_da_requisicao(request)
    request.state.correlacao_id = correlacao_id
    try:
        resposta = await call_next(request)
    except Exception:
        log.exception("erro_nao_tratado", correlacao_id=correlacao_id, rota=str(request.url.path))
        return _resposta_erro(request, 500, "Erro interno")
    resposta.headers["X-Request-ID"] = correlacao_id
    if request.url.path.startswith(("/internal/oidc", "/internal/local", "/api/admin/sso")):
        resposta.headers["Cache-Control"] = "no-store"
        resposta.headers["Pragma"] = "no-cache"
    return resposta


@app.get("/api/health", tags=["Saude"], summary="Liveness do serviço")
async def health() -> dict:
    """Responde 200 enquanto o processo estiver vivo. **Não toca o banco** de propósito:
    é liveness, não readiness — um metastore indisponível não deve derrubar o contêiner.
    A coroutine não disputa o pool de workers das consultas síncronas; sua resposta
    não indica disponibilidade ou capacidade do metastore."""
    return {
        "status": "ok",
        "servico": "govweb-api",
        "versao": __version__,
        "revisao": os.environ.get("FAROL_REVISION", "local-unversioned"),
    }


app.include_router(rotas.router, prefix="/api")
app.include_router(rotas_empresas.router, prefix="/api")
app.include_router(rotas_inventario.router, prefix="/api")
app.include_router(rotas_panorama.router, prefix="/api")
app.include_router(rotas_crescimento.router, prefix="/api")
app.include_router(rotas_saude.router, prefix="/api")
app.include_router(rotas_curadoria.router, prefix="/api")
app.include_router(rotas_gestao.router, prefix="/api")
app.include_router(rotas_diagnostico.router, prefix="/api")
app.include_router(rotas_escopo_coleta.router, prefix="/api")
app.include_router(rotas_admin.router, prefix="/api")
app.include_router(rotas_acompanhamento_ciclo.router, prefix="/api")

app.include_router(rotas_oidc.router, prefix="/api")
app.include_router(rotas_oidc.interno)
app.include_router(rotas_local.interno)

app.include_router(rotas_permissoes.router, prefix="/api")
