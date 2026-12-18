"""Liveness ASGI permanece independente do pool de consultas sincronas."""
from __future__ import annotations

import asyncio
import os
import threading

os.environ.setdefault("GOVWEB_AUTH_MODE", "dev")

import anyio
import httpx2
import pytest

from govweb.main import app


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Sombreia o fixture SQL global: esta regressao usa somente ASGI em memoria."""
    yield


def test_health_responde_com_pool_ocupado_sem_consultar_banco(monkeypatch):
    def conexao_proibida(*_args, **_kwargs):
        raise AssertionError("Liveness nao pode consultar o metastore")

    monkeypatch.setattr("govweb.db._connect", conexao_proibida)

    async def exercitar():
        limiter = anyio.to_thread.current_default_thread_limiter()
        capacidade_anterior = limiter.total_tokens
        limiter.total_tokens = 1
        iniciou = asyncio.Event()
        liberar = threading.Event()
        loop = asyncio.get_running_loop()

        def consulta_ocupada():
            loop.call_soon_threadsafe(iniciou.set)
            # Limite apenas de seguranca do teste; finally sempre libera o worker.
            liberar.wait(timeout=10)

        ocupacao = asyncio.create_task(anyio.to_thread.run_sync(consulta_ocupada))
        try:
            await asyncio.wait_for(iniciou.wait(), timeout=2)
            assert limiter.borrowed_tokens == limiter.total_tokens == 1
            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app), base_url="http://asgi-teste",
            ) as cliente:
                resposta = await asyncio.wait_for(cliente.get("/api/health"), timeout=2)
            assert resposta.status_code == 200
            assert resposta.json()["status"] == "ok"
            assert resposta.json()["servico"] == "govweb-api"
            assert resposta.headers["X-Request-ID"]
            assert not liberar.is_set()
            assert limiter.borrowed_tokens == 1
        finally:
            liberar.set()
            try:
                await ocupacao
            finally:
                limiter.total_tokens = capacidade_anterior

    asyncio.run(exercitar())
