"""Ciclo local em SQL descartavel, sempre com os grants restritos do backend."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import conftest
import pyodbc
import pyotp
import pytest
from cryptography.fernet import Fernet

from govweb import config
from govweb import local_repositorio as repo
from govweb.db import cursor
from govweb.oidc_repositorio import _hash_token, gerar_token

SENHA = "Frase extensa exclusiva para o teste local 984!"
pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")


@pytest.fixture
def local(monkeypatch, banco_da_suite):
    envs = {"GOVWEB_AUTH_MODE": "oidc", "GOVWEB_PUBLIC_ORIGIN": "https://farol.exemplo.invalid",
            "GOVWEB_SSO_KEY": Fernet.generate_key().decode(), "GOVWEB_BFF_KEY": gerar_token(),
            "GOVWEB_LOCAL_AUTH_KEY": Fernet.generate_key().decode(), "GOVWEB_SSO_ALLOWED_HOSTS": '["idp.exemplo.invalid"]'}
    for nome, valor in envs.items():
        monkeypatch.setenv(nome, valor)
    config.get_settings.cache_clear()
    codigo = gerar_token()
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        anterior = cur.execute("SELECT RevisaoAtivaId FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval()
        cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=NULL WHERE ConfiguracaoId=1")
        cur.execute("DELETE authlocal.Sessao")
        cur.execute("DELETE authlocal.Desafio")
        cur.execute("DELETE authlocal.Conta")
        cur.execute("UPDATE authlocal.Instalacao SET ProvisionadaEm=NULL,CodigoHash=?,"
                    "CodigoValidoAte=DATEADD(MINUTE,15,SYSUTCDATETIME()),CodigoConsumidoEm=NULL WHERE Id=1",
                    _hash_token(codigo))
        cur.execute("UPDATE authlocal.Limitador SET Tentativas=0,JanelaEm=SYSUTCDATETIME() WHERE Id=1")
    yield SimpleNamespace(codigo=codigo)
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        ids = [r[0] for r in cur.execute("SELECT PessoaId FROM authlocal.Conta").fetchall()]
        cur.execute("DELETE authlocal.Sessao")
        cur.execute("DELETE authlocal.Desafio")
        cur.execute("DELETE authlocal.Conta")
        for ident in ids:
            cur.execute("DELETE web.AtribuicaoAcesso WHERE PessoaId=? OR ConcedidaPorPessoaId=?", ident, ident)
            cur.execute("DELETE web.Pessoa WHERE PessoaId=?", ident)
        cur.execute("UPDATE authlocal.Instalacao SET ProvisionadaEm=NULL,CodigoHash=NULL,"
                    "CodigoValidoAte=NULL,CodigoConsumidoEm=NULL WHERE Id=1")
        cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=? WHERE ConfiguracaoId=1", anterior)
    config.get_settings.cache_clear()


def criar(local):
    vinculo = gerar_token()
    inicio = repo.iniciar_instalacao(local.codigo, SENHA, "totp", vinculo)
    sessao = repo.concluir_instalacao(inicio["transacao"], vinculo,
                                      codigo_totp=pyotp.TOTP(inicio["totp_segredo"]).now(),
                                      credencial=None, confirmacao_perda=True)
    return SimpleNamespace(**sessao, segredo=inicio["totp_segredo"], inicio=inicio, vinculo=vinculo)


def codigo_novo(conta):
    return pyotp.TOTP(conta.segredo).at(datetime.now(UTC) + timedelta(seconds=30))


def test_primeira_conta_exige_dois_fatores_e_bloqueia_novo_bootstrap(local):
    vinculo = gerar_token()
    inicio = repo.iniciar_instalacao(local.codigo, SENHA, "totp", vinculo)
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM authlocal.Conta").fetchval() == 0
        assert cur.execute("SELECT COUNT(*) FROM authlocal.Sessao").fetchval() == 0
    conta = repo.concluir_instalacao(inicio["transacao"], vinculo,
                                     codigo_totp=pyotp.TOTP(inicio["totp_segredo"]).now(),
                                     credencial=None, confirmacao_perda=True)
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM authlocal.Conta").fetchval() == 1
        atual = repo.obter_sessao_no_cursor(cur, conta["session_token"], csrf=conta["csrf_token"])
        assert atual["autenticacao"] == "local"
        assert atual["issuer"] is None and atual["claims"] is None
        assert cur.execute("SELECT OBJECT_ID('web.ModoAutorizacaoExecucao')").fetchval() is None
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.iniciar_instalacao(local.codigo, SENHA, "totp", gerar_token())


def test_instalacao_local_nao_prepara_nem_altera_provedor_oidc(local, record_property):
    from govweb import oidc_repositorio as oidc

    antes = oidc.ler_configuracao()
    with cursor() as cur:
        revisoes_antes = cur.execute("SELECT COUNT(*) FROM sso.Revisao").fetchval()
    record_property("revisoes_oidc_antes", revisoes_antes)
    record_property("candidata_antes", antes["candidata"] is not None)
    record_property("ativa_antes", antes["ativa"] is not None)

    criar(local)

    assert oidc.ler_configuracao() == antes
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM sso.Revisao").fetchval() == revisoes_antes


def test_fator_invalido_consume_desafio_sem_criar_sessao(local):
    vinculo = gerar_token()
    inicio = repo.iniciar_instalacao(local.codigo, SENHA, "totp", vinculo)
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.concluir_instalacao(inicio["transacao"], vinculo, codigo_totp="abcdef",
                                 credencial=None, confirmacao_perda=True)
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.concluir_instalacao(inicio["transacao"], vinculo,
                                 codigo_totp=pyotp.TOTP(inicio["totp_segredo"]).now(),
                                 credencial=None, confirmacao_perda=True)
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM authlocal.Conta").fetchval() == 0
        assert cur.execute("SELECT ConsumidoEm FROM authlocal.Desafio").fetchval() is not None


def test_codigo_instalacao_expirado_nao_pode_provisionar(local):
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE authlocal.Instalacao SET CodigoValidoAte=DATEADD(SECOND,-1,SYSUTCDATETIME())")
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.iniciar_instalacao(local.codigo, SENHA, "totp", gerar_token())


def test_duas_conclusoes_instalacao_criam_somente_uma_conta(local):
    vinculos = [gerar_token(), gerar_token()]
    inicios = [repo.iniciar_instalacao(local.codigo, SENHA, "totp", v) for v in vinculos]

    def concluir(i):
        try:
            repo.concluir_instalacao(inicios[i]["transacao"], vinculos[i],
                                    codigo_totp=pyotp.TOTP(inicios[i]["totp_segredo"]).now(),
                                    credencial=None, confirmacao_perda=True)
            return True
        except repo.AcessoLocalInvalido:
            return False
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(concluir, range(2))) == [False, True]
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM authlocal.Conta").fetchval() == 1


def test_totp_nao_reutilizado_em_dois_logins_concorrentes(local):
    conta = criar(local)
    vinculos = [gerar_token(), gerar_token()]
    inicios = [repo.iniciar_login(SENHA, v) for v in vinculos]
    codigo = codigo_novo(conta)

    def concluir(i):
        try:
            repo.concluir_login(inicios[i]["transacao"], vinculos[i], codigo_totp=codigo, credencial=None)
            return True
        except repo.AcessoLocalInvalido:
            return False
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(concluir, range(2))) == [False, True]
    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token) is None


def test_sessao_csrf_logout_e_expiracao(local):
    conta = criar(local)
    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token, csrf=gerar_token()) is None
        assert repo.obter_sessao_no_cursor(cur, conta.session_token, csrf=conta.csrf_token)
    repo.revogar_sessao(conta.session_token)
    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token) is None


def test_troca_senha_exige_sessao_senha_e_novo_totp(local):
    conta = criar(local)
    vinculo = gerar_token()
    nova = SENHA + " alterada"
    inicio = repo.iniciar_login(SENHA, vinculo, nova_senha=nova,
                               sessao=conta.session_token, csrf=conta.csrf_token)
    resultado = repo.concluir_login(inicio["transacao"], vinculo, codigo_totp=codigo_novo(conta),
                                    credencial=None, alterar_senha=True,
                                    sessao=conta.session_token, csrf=conta.csrf_token)
    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token) is None
        assert repo.obter_sessao_no_cursor(cur, resultado["session_token"])
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.iniciar_login(SENHA, gerar_token())
    assert repo.iniciar_login(nova, gerar_token())["metodo"] == "totp"


def test_limite_sobrevive_as_falhas(local):
    for _ in range(10):
        with pytest.raises(repo.AcessoLocalInvalido):
            repo.iniciar_instalacao(gerar_token(), SENHA, "totp", gerar_token())
    with pytest.raises(repo.LimiteLocalExcedido):
        repo.iniciar_instalacao(local.codigo, SENHA, "totp", gerar_token())
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM authlocal.Conta").fetchval() == 0


def test_runtime_nao_emite_codigo_nem_apaga_conta(local):
    with cursor() as cur:
        with pytest.raises(pyodbc.Error):
            cur.execute("UPDATE authlocal.Instalacao SET CodigoHash=? WHERE Id=1", _hash_token(gerar_token()))
        with pytest.raises(pyodbc.Error):
            cur.execute("DELETE authlocal.Conta")


def test_chave_local_invalida_nao_invalida_settings_oidc(local, monkeypatch):
    monkeypatch.setenv("GOVWEB_LOCAL_AUTH_KEY", "invalid")
    config.get_settings.cache_clear()
    assert config.get_settings().auth_mode == "oidc"
    assert repo.estado()["disponivel"] is False


def test_sessao_local_passa_pelo_bff_e_logout_respeita_csrf(local):
    from fastapi.testclient import TestClient

    from govweb.main import app
    conta = criar(local)
    headers = {"X-Farol-BFF-Key": config.get_settings().bff_key.get_secret_value(),
               "X-Farol-Session": conta.session_token, "X-Farol-CSRF": conta.csrf_token,
               "X-Farol-Origin": config.get_settings().public_origin}
    client = TestClient(app)
    assert client.get("/internal/oidc/sessao").status_code == 401
    resposta = client.get("/internal/oidc/sessao", headers=headers)
    assert resposta.status_code == 200
    dados = resposta.json()
    assert dados["autenticacao"] == "local"
    assert dados["modo"] == "oidc"
    assert "admin.sso" in dados["capacidades"]
    assert "issuer" not in dados and "claims" not in dados
    assert client.post("/internal/oidc/logout", headers=headers | {"X-Farol-Origin": "https://evil.invalid"}).status_code == 403
    assert client.get("/internal/oidc/sessao", headers=headers).status_code == 200
    assert client.post("/internal/oidc/logout", headers=headers).status_code == 204
    assert client.get("/internal/oidc/sessao", headers=headers).status_code == 401


def test_instalacao_http_exige_canal_origem_e_nao_reflete_senha(local):
    from fastapi.testclient import TestClient

    from govweb.main import app
    client = TestClient(app)
    headers = {"X-Farol-BFF-Key": config.get_settings().bff_key.get_secret_value(),
               "X-Farol-Origin": config.get_settings().public_origin}
    caminho = "/internal/local/instalacao/iniciar"
    corpo = {"codigo_instalacao": local.codigo, "senha": SENHA, "metodo": "totp", "vinculo": gerar_token()}
    assert client.post(caminho, json=corpo).status_code == 401
    assert client.post(caminho, json=corpo, headers=headers | {"X-Farol-Origin": "https://evil.invalid"}).status_code == 403
    invalido = client.post(caminho, json=corpo | {"senha": "Senha!"}, headers=headers)
    assert invalido.status_code == 422 and "Senha!" not in invalido.text
    inicio = client.post(caminho, json=corpo, headers=headers)
    assert inicio.status_code == 200
    assert "no-store" in inicio.headers["cache-control"]
    dados = inicio.json()
    fim = client.post("/internal/local/instalacao/concluir", headers=headers,
                      json={"transacao": dados["transacao"], "vinculo": corpo["vinculo"],
                            "codigo_totp": pyotp.TOTP(dados["totp_segredo"]).now(),
                            "confirmacao_perda": True})
    assert fim.status_code == 200
    assert fim.json()["session_token"]
    assert client.post("/internal/local/recuperar", headers=headers, json={}).status_code == 404
