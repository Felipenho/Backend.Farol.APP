"""R07: movimentos concorrentes na arvore de grupos usam conexoes SQL reais."""
from __future__ import annotations

import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

os.environ.setdefault("GOVWEB_AUTH_MODE", "dev")

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb import rotas_gestao
from govweb.main import app

cliente = TestClient(app, raise_server_exceptions=False)
OPERADOR = {"X-Dev-Email": "r07-operador@teste", "X-Dev-Papel": "OPERADOR"}


@pytest.fixture
def grupos(banco_da_suite):
    sufixo = uuid.uuid4().hex[:10]
    criados = []
    try:
        for nome in ("A", "B", "C"):
            resposta = cliente.post(
                "/api/gestao/colecoes", headers=OPERADOR, json={"nome": f"r07-{nome}-{sufixo}"},
            )
            assert resposta.status_code == 201, resposta.text
            criados.append(resposta.json())
        yield criados
    finally:
        with closing(_connect(TEST_DB)) as conn:
            for grupo in criados:
                conn.cursor().execute(
                    "UPDATE ctrl.Colecao SET ColecaoPaiId=NULL WHERE ColecaoId=?", grupo["ColecaoId"],
                )
            for grupo in criados:
                conn.cursor().execute(
                    "DELETE ctrl.Colecao WHERE ColecaoId=?", grupo["ColecaoId"],
                )


def _mover(grupo, pai):
    return cliente.put(
        f"/api/gestao/colecoes/{grupo['ColecaoId']}", headers=OPERADOR,
        json={"nome": grupo["Nome"], "colecao_pai_id": pai["ColecaoId"] if pai else None},
    )


def test_movimentos_concorrentes_nao_confirmam_ciclo(grupos, monkeypatch):
    a, b, _ = grupos
    primeiro_validou, segundo_validou, liberar_primeiro = Event(), Event(), Event()
    validar_real = rotas_gestao._validar_novo_pai

    def controlar_intercalacao(cur, colecao_id, pai_id):
        validar_real(cur, colecao_id, pai_id)
        if colecao_id == a["ColecaoId"]:
            primeiro_validou.set()
            assert liberar_primeiro.wait(10), "coordenador nao liberou o primeiro movimento"
        elif colecao_id == b["ColecaoId"]:
            segundo_validou.set()

    monkeypatch.setattr(rotas_gestao, "_validar_novo_pai", controlar_intercalacao)
    with ThreadPoolExecutor(max_workers=2) as executor:
        primeiro = executor.submit(_mover, a, b)
        try:
            assert primeiro_validou.wait(10)
            segundo = executor.submit(_mover, b, a)
            # No codigo antigo o segundo valida e confirma enquanto o primeiro
            # esta pausado. Com serializacao ele so valida depois do commit.
            if segundo_validou.wait(1):
                segundo.result(timeout=10)
        finally:
            liberar_primeiro.set()
        respostas = [primeiro.result(timeout=10), segundo.result(timeout=10)]
    assert sorted(r.status_code for r in respostas) == [200, 422], [
        (r.status_code, r.text) for r in respostas
    ]
    with closing(_connect(TEST_DB)) as conn:
        pais = {
            row.ColecaoId: row.ColecaoPaiId for row in conn.cursor().execute(
                "SELECT ColecaoId,ColecaoPaiId FROM ctrl.Colecao WHERE ColecaoId IN (?,?)",
                a["ColecaoId"], b["ColecaoId"],
            ).fetchall()
        }
    assert not (pais[a["ColecaoId"]] == b["ColecaoId"] and pais[b["ColecaoId"]] == a["ColecaoId"])


def test_ciclo_legado_e_recusado_e_pode_ser_reparado(grupos):
    a, b, c = grupos
    with closing(_connect(TEST_DB)) as conn:
        conn.cursor().execute(
            "UPDATE ctrl.Colecao SET ColecaoPaiId=? WHERE ColecaoId=?",
            b["ColecaoId"], a["ColecaoId"],
        )
        conn.cursor().execute(
            "UPDATE ctrl.Colecao SET ColecaoPaiId=? WHERE ColecaoId=?",
            a["ColecaoId"], b["ColecaoId"],
        )
    resposta = _mover(c, a)
    assert resposta.status_code == 409, resposta.text
    assert "arvore" in resposta.json()["detail"].lower()
    # Desvincular um no continua possivel para corrigir o cadastro legado.
    resposta = _mover(a, None)
    assert resposta.status_code == 200, resposta.text
    assert _mover(c, a).status_code == 200
