"""Políticas de sessão e reserva com SQL isolado e assinaturas WebAuthn reais."""
import secrets
from datetime import timedelta

import conftest
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from test_hierarquia_administrativa import proprietario
from test_local_crypto import _authentication, _registration
from test_local_mfa import _codigo, _criar, _sessao
from test_local_repositorio import SENHA
from test_local_repositorio import local as local

from govweb import config
from govweb import hierarquia_administrativa as hierarquia
from govweb import local_crypto as crypto
from govweb import local_repositorio as repo
from govweb.db import cursor, transacao
from govweb.main import app
from govweb.oidc_repositorio import _hash_token, gerar_token


def _ler(conta):
    with cursor() as cur:
        return repo.obter_sessao_no_cursor(cur, conta.session_token)


def test_cotidiano_dura_8h_com_limite_independente_de_30min(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    inicio = _ler(conta)
    assert inicio["perfil_local"] == "cotidiano"
    assert inicio["absoluta_ate"] - inicio["valida_ate"] == timedelta(hours=7, minutes=30)
    conta.clock.agora += timedelta(minutes=20)
    assert _ler(conta) is not None
    # GET/polling nunca altera a data registrada.
    for _ in range(5):
        assert _ler(conta)["valida_ate"] == inicio["valida_ate"]
    conta.clock.agora = inicio["valida_ate"]
    assert _ler(conta) is None
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.registrar_atividade(**_sessao(conta))


def test_atividade_autorizada_nao_ultrapassa_limite_absoluto(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    inicio = _ler(conta)
    for _ in range(23):
        conta.clock.agora += timedelta(minutes=20)
        atual = repo.registrar_atividade(**_sessao(conta))
        assert atual["absoluta_ate"] == inicio["absoluta_ate"]
    conta.clock.agora = inicio["absoluta_ate"] - timedelta(minutes=1)
    assert repo.registrar_atividade(**_sessao(conta))["valida_ate"] == inicio["absoluta_ate"]
    conta.clock.agora = inicio["absoluta_ate"]
    assert _ler(conta) is None


def test_atividade_com_csrf_errado_nao_renova(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    antes = _ler(conta)["valida_ate"]
    conta.clock.agora += timedelta(minutes=20)
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.registrar_atividade(sessao=conta.session_token, csrf=gerar_token())
    assert _ler(conta)["valida_ate"] == antes


def test_reautenticacao_rotaciona_tokens_sem_reiniciar_8h(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    antes = _ler(conta)
    conta.clock.agora += timedelta(minutes=6)
    vinculo = gerar_token()
    desafio = repo.iniciar_reautenticacao(vinculo, metodo="totp", **_sessao(conta))
    nova = repo.concluir_reautenticacao(desafio["transacao"], vinculo,
        codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None, **_sessao(conta))
    assert nova["session_token"] != conta.session_token and nova["csrf_token"] != conta.csrf_token
    assert nova["absoluta_ate"] == antes["absoluta_ate"]
    assert nova["mfa_recente_ate"] == conta.clock.agora + timedelta(minutes=5)
    assert _ler(conta) is None
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.concluir_reautenticacao(desafio["transacao"], vinculo,
            codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None, **_sessao(conta))


def test_guard_e_http_exigem_mfa_recente_mantendo_sessao_vigente(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    ator = proprietario(conta)
    conta.clock.agora += timedelta(minutes=5)
    assert _ler(conta) is not None
    with pytest.raises(hierarquia.MfaRecenteNecessarioError), transacao() as cur:
        hierarquia.exigir_proprietario_no_cursor(cur, ator)
    headers = {"X-Farol-BFF-Key": config.get_settings().bff_key.get_secret_value(),
               "X-Farol-Session": conta.session_token, "X-Farol-CSRF": conta.csrf_token,
               "X-Farol-Origin": config.get_settings().public_origin}
    client = TestClient(app)
    # Uma escrita real na hierarquia deve recusar antes de tocar no alvo.
    with cursor() as cur:
        revisao = cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval()
    from uuid import uuid4
    r = client.post("/api/admin/permissoes/atribuicoes", headers=headers, json={
        "pessoa_id": str(uuid4()), "perfil": "ADMINISTRADOR", "tipo_escopo": "GLOBAL", "revisao_esperada": revisao})
    assert r.status_code == 403, r.text
    assert r.json()["codigo"] == "MFA_RECENTE_NECESSARIO"


def test_sessao_contingencia_nao_renova_por_atividade(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        revisao = cur.execute("INSERT sso.Revisao(ConfiguracaoJson,SegredoCifrado,CriadaPor) OUTPUT INSERTED.RevisaoId VALUES(N'{}',0x01,N'teste')").fetchval()
        cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=? WHERE ConfiguracaoId=1", revisao)
    vinculo = gerar_token()
    inicio = repo.iniciar_login(SENHA, vinculo, "Provedor indisponível no teste")
    nova = repo.concluir_login(inicio["transacao"], vinculo, codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None)
    conta.session_token, conta.csrf_token = nova["session_token"], nova["csrf_token"]
    atual = _ler(conta)
    assert atual["perfil_local"] == "contingencia"
    assert atual["valida_ate"] == atual["absoluta_ate"]
    conta.clock.agora += timedelta(minutes=10)
    assert repo.registrar_atividade(**_sessao(conta))["valida_ate"] == atual["valida_ate"]
    conta.clock.agora = atual["valida_ate"]
    assert _ler(conta) is None


def _adicionar_chave(conta):
    vinculo = gerar_token()
    inicio = repo.iniciar_gestao_fator(SENHA, vinculo, metodo_atual="totp", novo_metodo="webauthn", **_sessao(conta))
    candidato = repo.autorizar_novo_fator(inicio["transacao"], vinculo,
        codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None, **_sessao(conta))
    key = ec.generate_private_key(ec.SECP256R1())
    credential_id = secrets.token_bytes(32)
    origin = config.get_settings().public_origin
    from urllib.parse import urlsplit
    resposta = _registration(key, credential_id, crypto._bytes(candidato["public_key"]["challenge"]),
                             origin=origin, rp=urlsplit(origin).hostname)
    nova = repo.concluir_novo_fator(candidato["transacao"], vinculo, codigo_totp=None,
        credencial=resposta, confirmacao_perda=True, **_sessao(conta))
    conta.session_token, conta.csrf_token = nova["session_token"], nova["csrf_token"]
    return key, credential_id


def test_reserva_real_coexiste_com_totp_e_pode_autenticar(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    key, credential_id = _adicionar_chave(conta)
    metadados = repo.ler_credencial(**_sessao(conta))
    assert {(f["metodo"], f["principal"]) for f in metadados["fatores"]} == {("totp", True), ("webauthn", False)}
    vinculo = gerar_token()
    inicio = repo.iniciar_login(SENHA, vinculo, metodo="webauthn")
    from urllib.parse import urlsplit
    origin = config.get_settings().public_origin
    resposta = _authentication(key, credential_id, crypto._bytes(inicio["public_key"]["challenge"]), origin=origin, rp=urlsplit(origin).hostname)
    nova = repo.concluir_login(inicio["transacao"], vinculo, codigo_totp=None, credencial=resposta)
    assert nova["session_token"]
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.concluir_login(inicio["transacao"], vinculo, codigo_totp=None, credencial=resposta)
    conta.clock.agora += timedelta(seconds=30)
    vinculo = gerar_token()
    inicio = repo.iniciar_login(SENHA, vinculo, metodo="totp")
    assert repo.concluir_login(inicio["transacao"], vinculo, codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None)


def test_ultimo_fator_nao_pode_ser_removido(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    fator = repo.ler_credencial(**_sessao(conta))["fatores"][0]["id"]
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.iniciar_gestao_fator(SENHA, gerar_token(), metodo_atual="totp", fator_remover=fator, **_sessao(conta))


def test_remover_reserva_revoga_sessao_e_preserva_principal(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    _adicionar_chave(conta)
    reserva = next(f for f in repo.ler_credencial(**_sessao(conta))["fatores"] if f["metodo"] == "webauthn")
    conta.clock.agora += timedelta(seconds=30)
    vinculo = gerar_token()
    inicio = repo.iniciar_gestao_fator(SENHA, vinculo, metodo_atual="totp", fator_remover=reserva["id"], **_sessao(conta))
    nova = repo.concluir_remocao_fator(inicio["transacao"], vinculo, codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None, **_sessao(conta))
    assert _ler(conta) is None
    restantes = repo.ler_credencial(sessao=nova["session_token"], csrf=nova["csrf_token"])["fatores"]
    assert len(restantes) == 1 and restantes[0]["metodo"] == "totp" and restantes[0]["principal"]


def test_runtime_nao_pode_alterar_prazos_absolutos_ou_mfa(local, monkeypatch):
    import pyodbc
    conta = _criar(local, monkeypatch)
    with cursor() as cur:
        for campo in ("ValidaAte", "MfaEm", "Perfil"):
            with pytest.raises(pyodbc.Error):
                cur.execute("UPDATE authlocal.Sessao SET " + campo + "=" + campo + " WHERE Hash=?", _hash_token(conta.session_token))
