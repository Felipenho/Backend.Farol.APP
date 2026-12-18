"""R24: contrato de credencial com concorrencia e grants reais no SQL descartavel."""
from __future__ import annotations

import re
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import conftest
import pyodbc
import pytest
from fastapi.testclient import TestClient

from govweb import rotas_gestao
from govweb.db import cursor
from govweb.main import app

ADMIN = {"X-Dev-Email": "r24@teste", "X-Dev-Papel": "ADMIN"}


def criar():
    corpo = {"nome_credencial": "r24-" + uuid.uuid4().hex[:12],
             "tipo_autenticacao": "SENHA", "usuario_sql": "usuario-a",
             "segredo": "senha-a", "descricao": "original"}
    with TestClient(app) as client:
        resposta = client.post("/api/gestao/credenciais", json=corpo, headers=ADMIN)
    assert resposta.status_code == 201, resposta.text
    leitura = resposta.json()
    assert re.fullmatch(r"c1:[0-9A-F]{16}", leitura["versao_credencial"])
    assert "senha-a" not in resposta.text and "SegredoCifrado" not in leitura
    return corpo, leitura


def editar(cid, corpo):
    with TestClient(app) as client:
        return client.put(f"/api/gestao/credenciais/{cid}", json=corpo, headers=ADMIN)


def ler(cid):
    with TestClient(app) as client:
        resposta = client.get(f"/api/gestao/credenciais/{cid}", headers=ADMIN)
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def test_formulario_antigo_nao_mistura_usuario_segredo_nem_reativa():
    original, cred = criar()
    cid = cred["CredencialId"]
    antigo = {**original, "segredo": None, "descricao": "rascunho",
              "esta_ativa": True, "versao_esperada": cred["versao_credencial"]}
    novo = {**original, "usuario_sql": "usuario-b", "segredo": "senha-b",
            "esta_ativa": False, "versao_esperada": cred["versao_credencial"]}
    aceita = editar(cid, novo)
    assert aceita.status_code == 200, aceita.text
    assert aceita.json()["versao_credencial"] != cred["versao_credencial"]
    with conftest._connect(conftest.TEST_DB) as conn:
        blob = bytes(conn.cursor().execute(
            "SELECT SegredoCifrado FROM ctrl.Credencial WHERE CredencialId=?", cid).fetchval())
        auditorias = conn.cursor().execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Entidade='ctrl.Credencial' AND EntidadeId=?",
            str(cid)).fetchval()
    rejeita = editar(cid, antigo)
    assert rejeita.status_code == 409, rejeita.text
    assert rejeita.json()["codigo"] == "CREDENCIAL_VERSAO_DIVERGENTE"
    atual = ler(cid)
    assert atual["UsuarioSql"] == "usuario-b" and not atual["EstaAtiva"]
    assert atual["Descricao"] == "original"
    assert atual["versao_credencial"] == aceita.json()["versao_credencial"]
    with conftest._connect(conftest.TEST_DB) as conn:
        assert bytes(conn.cursor().execute(
            "SELECT SegredoCifrado FROM ctrl.Credencial WHERE CredencialId=?", cid).fetchval()) == blob
        assert conn.cursor().execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Entidade='ctrl.Credencial' AND EntidadeId=?",
            str(cid)).fetchval() == auditorias


def test_duas_edicoes_depois_da_mesma_leitura_so_uma_confirma(monkeypatch):
    original, cred = criar()
    cid = cred["CredencialId"]
    barreira = threading.Barrier(2)
    leu = threading.local()
    ler_real = rotas_gestao._credencial_por_id

    def ler_com_barreira(cur, ident):
        resultado = ler_real(cur, ident)
        if ident == cid and not getattr(leu, "primeira", False):
            leu.primeira = True
            barreira.wait(timeout=15)
        return resultado

    monkeypatch.setattr(rotas_gestao, "_credencial_por_id", ler_com_barreira)
    corpos = [{**original, "segredo": None, "descricao": texto,
               "versao_esperada": cred["versao_credencial"]} for texto in ("edicao-a", "edicao-b")]
    with ThreadPoolExecutor(max_workers=2) as pool:
        respostas = list(pool.map(lambda corpo: editar(cid, corpo), corpos))
    assert sorted(r.status_code for r in respostas) == [200, 409], [r.text for r in respostas]
    vencedor = next(r.json() for r in respostas if r.status_code == 200)
    monkeypatch.setattr(rotas_gestao, "_credencial_por_id", ler_real)
    assert ler(cid)["Descricao"] == vencedor["Descricao"]


@pytest.mark.parametrize("versao", [None, "", "f1:0000000000000001", "c1:ZZZZZZZZZZZZZZZZ"])
def test_put_exige_versao_valida(versao):
    original, cred = criar()
    corpo = {**original, "segredo": None}
    if versao is not None:
        corpo["versao_esperada"] = versao
    resposta = editar(cred["CredencialId"], corpo)
    assert resposta.status_code == 422, resposta.text
    assert ler(cred["CredencialId"])["versao_credencial"] == cred["versao_credencial"]


def test_edicao_sem_segredo_preserva_blob_e_token_aceita_hex_minusculo():
    original, cred = criar()
    cid = cred["CredencialId"]
    with conftest._connect(conftest.TEST_DB) as conn:
        antes = bytes(conn.cursor().execute(
            "SELECT SegredoCifrado FROM ctrl.Credencial WHERE CredencialId=?", cid).fetchval())
    resposta = editar(cid, {**original, "segredo": None, "descricao": "alterada",
                           "versao_esperada": cred["versao_credencial"].lower()})
    assert resposta.status_code == 200, resposta.text
    with conftest._connect(conftest.TEST_DB) as conn:
        assert bytes(conn.cursor().execute(
            "SELECT SegredoCifrado FROM ctrl.Credencial WHERE CredencialId=?", cid).fetchval()) == antes


def test_web_le_versao_mas_nao_segredo_e_papel_nao_admin_nao_edita():
    original, cred = criar()
    with cursor() as cur:
        assert cur.execute("SELECT VersaoCredencial FROM ctrl.Credencial WHERE CredencialId=?",
                           cred["CredencialId"]).fetchval() is not None
        with pytest.raises(pyodbc.Error):
            cur.execute("SELECT SegredoCifrado FROM ctrl.Credencial WHERE CredencialId=?",
                        cred["CredencialId"]).fetchval()
    for papel in ("VIEWER", "CURADOR", "OPERADOR"):
        with TestClient(app) as client:
            resposta = client.put(f'/api/gestao/credenciais/{cred["CredencialId"]}',
                json={**original, "versao_esperada": cred["versao_credencial"]},
                headers={**ADMIN, "X-Dev-Papel": papel})
        assert resposta.status_code == 403, resposta.text


def test_rotacao_sql_invalida_editor_e_migracao_preserva_segredo():
    original, cred = criar()
    cid = cred["CredencialId"]
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        cur.execute("UPDATE ctrl.Credencial SET SegredoCifrado=SegredoCifrado, "
                    "AtualizadoPor='rotate-cred-key' WHERE CredencialId=?", cid)
        antes = cur.execute("SELECT UsuarioSql, SegredoCifrado FROM ctrl.Credencial "
                            "WHERE CredencialId=?", cid).fetchone()
        # Modela instalacao anterior sem token, somente neste banco reservado.
        cur.execute("ALTER TABLE ctrl.Credencial DROP COLUMN VersaoCredencial")
        for _ in range(2):
            for lote in conftest._batches(conftest._script_teste("17-credenciais.sql")):
                cur.execute(lote)
        for lote in conftest._batches(conftest._script_teste("32-seguranca-webui.sql")):
            cur.execute(lote)
        depois = cur.execute("SELECT UsuarioSql, SegredoCifrado FROM ctrl.Credencial "
                             "WHERE CredencialId=?", cid).fetchone()
        assert antes.UsuarioSql == depois.UsuarioSql
        assert bytes(antes.SegredoCifrado) == bytes(depois.SegredoCifrado)
    resposta = editar(cid, {**original, "segredo": None, "versao_esperada": cred["versao_credencial"]})
    assert resposta.status_code == 409, resposta.text
