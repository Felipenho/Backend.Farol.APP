"""Limite do resumo por processo, pela fronteira HTTP e sem metastore."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import BoundedSemaphore, Event, Lock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from govweb import db, rotas, seguranca
from govweb.config import Settings
from govweb.main import app

VIEWER = {"X-Dev-Email": "viewer@teste", "X-Dev-Papel": "VIEWER"}


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Sombreia o fixture SQL global: este arquivo nao abre conexoes."""
    yield


class CursorResumo:
    description = []

    def execute(self, sql, *params):
        self.sql = sql
        return self

    def fetchone(self):
        return None if "FROM ctrl.BatimentoColetor" in self.sql else (1,)

    def fetchall(self):
        return []


@contextmanager
def cursor_disponivel():
    yield CursorResumo()


@pytest.fixture
def cliente(monkeypatch):
    def proibir_sql():
        raise AssertionError("este teste nao pode acessar o metastore")

    monkeypatch.setattr(db, "_connect", proibir_sql)
    monkeypatch.setattr(seguranca, "_jit_usuario", lambda *_: None)
    monkeypatch.setattr(seguranca, "get_settings", lambda: Settings(auth_mode="dev"))
    monkeypatch.setattr(rotas, "_vagas_resumo", BoundedSemaphore(2))
    monkeypatch.setattr(rotas, "leitura_snapshot", cursor_disponivel)
    with TestClient(app, raise_server_exceptions=False) as cliente_http:
        yield cliente_http


def test_duas_ocupadas_recusam_terceira_sem_esperar_e_preservam_outras_rotas(cliente, monkeypatch):
    duas_ocupadas = Event()
    liberar = Event()
    trava = Lock()
    iniciadas = 0

    class SemaforoObservavel:
        def __init__(self):
            self._semaforo = BoundedSemaphore(2)

        def acquire(self, blocking=True):
            nonlocal iniciadas
            adquiriu = self._semaforo.acquire(blocking=blocking)
            if not adquiriu:
                return False
            with trava:
                iniciadas += 1
                if iniciadas == 2:
                    duas_ocupadas.set()
            assert liberar.wait(timeout=15), "o teste deve liberar os calculos"
            return True

        def release(self):
            self._semaforo.release()

    monkeypatch.setattr(rotas, "_vagas_resumo", SemaforoObservavel())
    with ThreadPoolExecutor(max_workers=3) as pool:
        primeiras = [
            pool.submit(cliente.get, "/api/insights/resumo", headers=VIEWER)
            for _ in range(2)
        ]
        try:
            assert duas_ocupadas.wait(timeout=5)
            recusada = pool.submit(
                cliente.get, "/api/insights/resumo", headers=VIEWER,
            ).result(timeout=3)
            assert recusada.status_code == 503
            assert recusada.headers["Retry-After"] == "3"
            assert recusada.json()["detail"] == "Servico temporariamente indisponivel"
            assert recusada.headers["X-Request-ID"]

            # A autenticacao continua antes do limite, mesmo quando ele esta cheio.
            sem_sessao = pool.submit(cliente.get, "/api/insights/resumo").result(timeout=3)
            assert sem_sessao.status_code == 401
            assert "Retry-After" not in sem_sessao.headers

            fontes = pool.submit(cliente.get, "/api/fontes", headers=VIEWER).result(timeout=3)
            assert fontes.status_code == 200
            assert fontes.json()["itens"] == []
            assert cliente.get("/api/health").status_code == 200
            assert iniciadas == 2  # a terceira nao abriu cursor nem ficou na fila
        finally:
            liberar.set()

        for primeira in primeiras:
            resposta = primeira.result(timeout=5)
            assert resposta.status_code == 200
            assert resposta.json()["objetos_catalogados"] == 1

    resposta = cliente.get("/api/insights/resumo", headers=VIEWER)
    assert resposta.status_code == 200
    assert iniciadas == 3  # a vaga voltou e a nova resposta foi recalculada


@pytest.mark.parametrize("fase", ["abrir", "calcular", "fechar"])
def test_falha_libera_vaga_sem_expor_detalhe_interno(cliente, monkeypatch, fase):
    monkeypatch.setattr(rotas, "_vagas_resumo", BoundedSemaphore(1))

    class CursorComFalha(CursorResumo):
        def execute(self, sql, *params):
            raise RuntimeError("detalhe-interno-sintetico")

    @contextmanager
    def cursor_com_falha():
        if fase == "abrir":
            raise RuntimeError("detalhe-interno-sintetico")
        yield CursorComFalha() if fase == "calcular" else CursorResumo()
        if fase == "fechar":
            raise RuntimeError("detalhe-interno-sintetico")

    monkeypatch.setattr(rotas, "leitura_snapshot", cursor_com_falha)
    falha = cliente.get("/api/insights/resumo", headers=VIEWER)
    assert falha.status_code == 500
    assert "detalhe-interno" not in falha.text

    monkeypatch.setattr(rotas, "leitura_snapshot", cursor_disponivel)
    recuperada = cliente.get("/api/insights/resumo", headers=VIEWER)
    assert recuperada.status_code == 200
    assert recuperada.json()["objetos_catalogados"] == 1


def test_limite_padrao_e_configuracao_por_ambiente(monkeypatch):
    monkeypatch.delenv("GOVWEB_INSIGHTS_RESUMO_MAX_CONCORRENTES", raising=False)
    assert Settings(auth_mode="dev").insights_resumo_max_concorrentes == 2
    monkeypatch.setenv("GOVWEB_INSIGHTS_RESUMO_MAX_CONCORRENTES", "3")
    assert Settings(auth_mode="dev").insights_resumo_max_concorrentes == 3


@pytest.mark.parametrize("limite", ["0", "-1", "invalido"])
def test_configuracao_recusa_limite_invalido(monkeypatch, limite):
    monkeypatch.setenv("GOVWEB_INSIGHTS_RESUMO_MAX_CONCORRENTES", limite)
    with pytest.raises(ValidationError):
        Settings(auth_mode="dev")
