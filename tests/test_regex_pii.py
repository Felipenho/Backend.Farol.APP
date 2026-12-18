"""Contrato HTTP do limite de regex, sem banco (ADR-0035)."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from govweb import regex_seguro, rotas_gestao
from govweb.identidade import Usuario
from govweb.main import app
from govweb.seguranca import obter_usuario_atual


@pytest.fixture(autouse=True)
def banco_da_suite():
    """Este modulo puro substitui explicitamente a fixture SQL autouse."""
    yield


class Catalogo:
    def __init__(self, lotes):
        self.lotes = iter(lotes)
        self.lido = 0

    def execute(self, *_args):
        return self

    def fetchmany(self, tamanho):
        assert tamanho == regex_seguro.NOMES_POR_LOTE
        self.lido += 1
        return next(self.lotes, [])


@pytest.fixture
def cliente(monkeypatch):
    anteriores = app.dependency_overrides.copy()
    clientes = ExitStack()
    usuario = Usuario("regex@teste", "ADMIN", "dev:regex")
    app.dependency_overrides[obter_usuario_atual] = lambda: usuario

    def instalar(lotes):
        catalogo = Catalogo(lotes)

        @contextmanager
        def cursor():
            yield catalogo

        monkeypatch.setattr(rotas_gestao, "cursor", cursor)
        return clientes.enter_context(TestClient(app)), catalogo

    try:
        yield instalar
    finally:
        clientes.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(anteriores)


def test_preview_streaming_preserva_contagem_amostra_e_semantica(cliente):
    lotes = [
        [(i, "CPF" if i % 2 == 0 else "nada", "objeto", "banco") for i in range(1000)],
        [(1000, "cpf", "ultimo", "banco")],
    ]
    api, catalogo = cliente(lotes)
    resposta = api.post("/api/gestao/padroes-pii/testar", json={"regex": "(?<!x)cpf"})
    assert resposta.status_code == 200
    assert resposta.json() == {
        "valida": True, "colunas_afetadas": 501,
        "amostra": [{"NomeColuna": "CPF", "NomeObjeto": "objeto", "NomeBanco": "banco"}] * 10,
    }
    assert catalogo.lido == 3


def test_preview_redos_retornou_erro_sem_contagem_parcial(cliente, monkeypatch):
    api, catalogo = cliente([[(1, "a", "o", "b")], [(2, "a" * 60 + "!", "o", "b")]])
    monkeypatch.setattr(regex_seguro, "SEGUNDOS_LOTE", 0.4)
    resposta = api.post("/api/gestao/padroes-pii/testar", json={"regex": "^(a+)+$"})
    assert resposta.status_code == 422
    assert "REGEX_TEMPO" in resposta.json()["detail"]
    assert "colunas_afetadas" not in resposta.json()
    assert catalogo.lido == 2


def test_preview_saturado_sinaliza_503_e_retry_after(cliente, monkeypatch):
    api, catalogo = cliente([])
    eventos = []
    monkeypatch.setattr(rotas_gestao, "log", SimpleNamespace(
        warning=lambda evento, **campos: eventos.append((evento, campos)),
    ))
    assert regex_seguro._VAGAS.acquire(blocking=False)
    assert regex_seguro._VAGAS.acquire(blocking=False)
    try:
        resposta = api.post("/api/gestao/padroes-pii/testar", json={"regex": "cpf"})
    finally:
        regex_seguro._VAGAS.release()
        regex_seguro._VAGAS.release()
    assert resposta.status_code == 503
    assert resposta.headers["Retry-After"] == "1"
    assert resposta.json()["detail"] == "Servico temporariamente indisponivel"
    assert eventos == [("avaliacao_regex_interrompida", {"codigo": "saturacao"})]
    assert catalogo.lido == 0


@pytest.mark.parametrize("metodo,url", [("post", "/api/gestao/padroes-pii"), ("put", "/api/gestao/padroes-pii/1")])
def test_compilacao_rejeitada_antes_de_abrir_transacao(cliente, monkeypatch, metodo, url):
    api, _ = cliente([])

    def transacao():
        raise AssertionError("Regex rejeitada nao pode abrir transacao de escrita")

    monkeypatch.setattr(rotas_gestao, "transacao", transacao)
    resposta = getattr(api, metodo)(url, json={"nome_padrao": "invalido", "regex": "("})
    assert resposta.status_code == 422
    assert "Regex rejeitada" in resposta.json()["detail"]


def test_orcamento_do_preview_nao_reinicia_entre_lotes(cliente, monkeypatch):
    # O mesmo avaliador atravessa as leituras. Um prazo expirado impede lote novo.
    api, catalogo = cliente([[(1, "cpf", "o", "b")], [(2, "cpf", "o", "b")]])
    avaliar = regex_seguro.AvaliadorRegex.avaliar

    def avaliar_e_expirar(self, nomes):
        resposta = avaliar(self, nomes)
        self.orcamento._fim = 0
        return resposta

    monkeypatch.setattr(regex_seguro.AvaliadorRegex, "avaliar", avaliar_e_expirar)
    resposta = api.post("/api/gestao/padroes-pii/testar", json={"regex": "cpf"})
    assert resposta.status_code == 422
    assert "REGEX_TEMPO" in resposta.json()["detail"]
    assert catalogo.lido == 1


def test_openapi_503_regex_descreve_avaliador_e_preserva_retry_after():
    contrato = app.openapi()
    for caminho, metodo in (
        ("/api/gestao/padroes-pii/testar", "post"),
        ("/api/gestao/padroes-pii", "post"),
        ("/api/gestao/padroes-pii/{padrao_id}", "put"),
    ):
        resposta = contrato["paths"][caminho][metodo]["responses"]["503"]
        assert "regex" in resposta["description"].lower()
        assert "batimento" not in resposta["description"].lower()
        assert "Retry-After" in resposta["headers"]
