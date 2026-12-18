"""Toda rota HTTP ativa deve ter uma decisão explícita no modo OIDC."""

from fastapi.routing import APIRoute

from govweb.main import app
from govweb.manifesto_autorizacao import OPERACOES_OIDC


def test_manifesto_oidc_corresponde_exatamente_aos_handlers_ativos():
    operacoes = set()
    for item in app.routes:
        router = getattr(item, "original_router", None)
        candidatas = router.routes if router is not None else [item]
        for rota in candidatas:
            if not isinstance(rota, APIRoute):
                continue
            nome = f"{rota.endpoint.__module__}:{rota.endpoint.__name__}"
            operacoes.update((metodo, nome) for metodo in rota.methods)
    # Health e liveness publica; todas as outras operacoes exigem decisao.
    operacoes.discard(("GET", "govweb.main:health"))
    assert operacoes == OPERACOES_OIDC
