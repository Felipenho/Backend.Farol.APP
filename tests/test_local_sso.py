"""Ativacao SSO pelo administrador local: prova, confirmacao e grants atomicos."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import conftest
from fastapi.testclient import TestClient
from test_local_repositorio import criar
from test_local_repositorio import local as local

from govweb import config, oidc_fluxo
from govweb import oidc_repositorio as oidc
from govweb.db import cursor
from govweb.main import app


def preparar(local, monkeypatch):
    conta = criar(local)
    headers = {"X-Farol-BFF-Key": config.get_settings().bff_key.get_secret_value(),
               "X-Farol-Session": conta.session_token, "X-Farol-CSRF": conta.csrf_token,
               "X-Farol-Origin": config.get_settings().public_origin}
    client = TestClient(app)
    issuer = "https://idp.exemplo.invalid/" + uuid4().hex
    monkeypatch.setattr(oidc_fluxo, "descobrir", lambda *a, **kw: {})
    rev = client.post("/api/admin/sso/revisoes", headers=headers, json={
        "versao_esperada": oidc.ler_configuracao()["versao"], "nome": "Entra de teste",
        "issuer": issuer, "client_id": "farol", "segredo": "segredo-sintetico-do-provedor",
    })
    assert rev.status_code == 201, rev.text
    sessao = client.get("/internal/oidc/sessao", headers=headers).json()
    return conta, headers, client, issuer, rev.json(), sessao


def prova(conta, issuer, rev, sessao, *, subject="admin-comprovado"):
    chave = config.get_settings().sso_key.get_secret_value()
    binding = oidc.gerar_token()
    tx = oidc.criar_transacao(rev["revisao_id"], binding, chave=chave, finalidade="TESTE",
                             iniciador_sujeito_id=sessao["user"]["sujeitoId"], vinculo_iniciador=conta.session_token)
    contexto = oidc.consumir_transacao(tx.state, binding, finalidade="TESTE", chave=chave)
    with cursor() as cur:
        acl = cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval()
    return oidc.registrar_prova_teste(
        contexto, issuer=issuer, subject=subject, claims={"roles": ["admin"]},
        expira_prova_oidc=datetime.now(UTC) + timedelta(minutes=20),
        revisao_acl=acl, chave=chave, rotulo="Conta corporativa verificada",
    )


def test_primeira_ativacao_exige_confirmacao_da_prova_e_concede_atomicamente(local, monkeypatch):
    conta, headers, client, issuer, rev, sessao = preparar(local, monkeypatch)
    comprovacao = prova(conta, issuer, rev, sessao)
    dados = client.get("/api/admin/sso", headers=headers).json()
    assert dados["teste"]["conta_rotulo"] == "Conta corporativa verificada"
    assert dados["teste"]["conta_emissor"] == issuer
    assert dados["teste"]["conta_subject"] == "admin-comprovado"
    corpo = {"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
             "revisao_acl": comprovacao["revisao_acl"], "teste_id": dados["teste"]["teste_id"]}
    assert client.post("/api/admin/sso/ativar", headers=headers, json=corpo).status_code == 403
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.IdentidadeExterna WHERE Issuer=?", issuer).fetchval() == 0
    resposta = client.post("/api/admin/sso/ativar", headers=headers,
                           json=corpo | {"conceder_admin_testado": True})
    assert resposta.status_code == 200, resposta.text
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.AtribuicaoAcesso a JOIN web.IdentidadeExterna i "
                           "ON i.PessoaId=a.PessoaId WHERE i.Issuer=? AND a.Perfil='ADMINISTRADOR' "
                           "AND a.TipoEscopo='GLOBAL' AND a.ValidaAte IS NULL", issuer).fetchval() == 1
        assert cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval() == comprovacao["revisao_acl"] + 1
    assert client.get("/internal/oidc/sessao", headers=headers).status_code == 401


def test_outra_aba_nao_troca_o_destinatario_confirmado(local, monkeypatch):
    conta, headers, client, issuer, rev, sessao = preparar(local, monkeypatch)
    a = prova(conta, issuer, rev, sessao, subject="conta-A")
    prova(conta, issuer, rev, sessao, subject="conta-B")
    corpo = {"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
             "revisao_acl": a["revisao_acl"], "teste_id": a["prova_id"], "conceder_admin_testado": True}
    assert client.post("/api/admin/sso/ativar", headers=headers, json=corpo).status_code == 409
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.IdentidadeExterna WHERE Issuer=?", issuer).fetchval() == 0
        assert cur.execute("SELECT RevisaoAtivaId FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval() is None


def test_conflito_acl_nao_deixa_concessao_parcial(local, monkeypatch):
    conta, headers, client, issuer, rev, sessao = preparar(local, monkeypatch)
    comprovacao = prova(conta, issuer, rev, sessao)
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    corpo = {"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
             "revisao_acl": comprovacao["revisao_acl"], "teste_id": comprovacao["prova_id"],
             "conceder_admin_testado": True}
    assert client.post("/api/admin/sso/ativar", headers=headers, json=corpo).status_code == 409
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.IdentidadeExterna WHERE Issuer=?", issuer).fetchval() == 0


def test_nao_aceita_confirmacao_sem_referencia_da_conta(local, monkeypatch):
    conta, headers, client, issuer, rev, sessao = preparar(local, monkeypatch)
    comprovacao = prova(conta, issuer, rev, sessao)
    corpo = {"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
             "revisao_acl": comprovacao["revisao_acl"], "conceder_admin_testado": True}
    assert client.post("/api/admin/sso/ativar", headers=headers, json=corpo).status_code == 409
