"""Regressoes de concorrencia/expiracao do acesso local no SQL descartavel.

O relogio controlado evita aguardar cinco minutos; conexoes, locks, consumo de
desafio, rollback, credenciais e auditoria continuam sendo os reais do backend.
Executar serialmente com a suite: conftest fotografa logins globais do servidor.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Event

import conftest
import pyodbc
import pyotp
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_local_repositorio import SENHA, codigo_novo, criar
from test_local_repositorio import local as local

from govweb import config, rotas_local
from govweb import local_repositorio as repo
from govweb.db import cursor
from govweb.oidc_repositorio import _hash_token, gerar_token

pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")


def _estado_conta():
    with cursor() as cur:
        conta = cur.execute("SELECT c.SenhaHash,f.UltimoPasso,c.Versao FROM authlocal.Conta c JOIN authlocal.Fator f ON f.ContaId=c.Id AND f.Principal=1 AND f.RemovidaEm IS NULL WHERE c.Id=1").fetchone()
        sessoes = cur.execute("SELECT COUNT(*) FROM authlocal.Sessao").fetchval()
    return tuple(conta), sessoes


def _assert_desafio_consumido(token):
    with cursor() as cur:
        consumido = cur.execute(
            "SELECT ConsumidoEm FROM authlocal.Desafio WHERE Hash=?", _hash_token(token),
        ).fetchval()
    assert consumido is not None


def test_login_recusa_prazo_ultrapassado_apos_adquirir_lock(local, monkeypatch):
    conta = criar(local)
    vinculo = gerar_token()
    inicio = repo.iniciar_login(SENHA, vinculo)
    antes = _estado_conta()
    depois_do_prazo = inicio["valida_ate"] + timedelta(seconds=1)
    # O fator e valido no horario avancado: sem revalidar o prazo a autenticacao
    # passaria. O teste nao pode passar incidentalmente por um TOTP expirado.
    codigo = pyotp.TOTP(conta.segredo).at(depois_do_prazo)
    lock_adquirido, liberar, expirou = Event(), Event(), Event()
    conta_original, agora_original = repo._conta, repo._agora

    def conta_com_barreira(cur, *, bloquear=False):
        resultado = conta_original(cur, bloquear=bloquear)
        if bloquear:
            lock_adquirido.set()
            assert liberar.wait(5), "A barreira do teste nao foi liberada"
        return resultado

    def agora_controlado(cur):
        return depois_do_prazo if expirou.is_set() else agora_original(cur)

    monkeypatch.setattr(repo, "_conta", conta_com_barreira)
    monkeypatch.setattr(repo, "_agora", agora_controlado)
    with ThreadPoolExecutor(max_workers=1) as pool:
        futuro = pool.submit(
            repo.concluir_login, inicio["transacao"], vinculo,
            codigo_totp=codigo, credencial=None,
        )
        try:
            assert lock_adquirido.wait(5), "A conclusao nao adquiriu o lock da conta"
            expirou.set()
        finally:
            liberar.set()
        with pytest.raises(repo.AcessoLocalInvalido, match="Desafio expirado"):
            futuro.result(timeout=8)

    assert _estado_conta() == antes
    _assert_desafio_consumido(inicio["transacao"])
    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token)


def test_prazo_apos_mfa_desfaz_contador_e_preserva_consumo_do_desafio(local, monkeypatch):
    conta = criar(local)
    vinculo = gerar_token()
    inicio = repo.iniciar_login(SENHA, vinculo)
    antes = _estado_conta()
    depois_do_prazo = inicio["valida_ate"] + timedelta(seconds=1)
    expirou = Event()
    verificar_original, agora_original = repo.crypto.verificar_totp, repo._agora

    def verificar_e_avancar(*args, **kwargs):
        passo = verificar_original(*args, **kwargs)
        assert passo is not None, "O segundo fator da massa precisa ser valido"
        expirou.set()
        return passo

    def agora_controlado(cur):
        return depois_do_prazo if expirou.is_set() else agora_original(cur)

    monkeypatch.setattr(repo.crypto, "verificar_totp", verificar_e_avancar)
    monkeypatch.setattr(repo, "_agora", agora_controlado)
    with pytest.raises(repo.AcessoLocalInvalido, match="Desafio expirado"):
        repo.concluir_login(
            inicio["transacao"], vinculo, codigo_totp=codigo_novo(conta), credencial=None,
        )

    assert _estado_conta() == antes
    _assert_desafio_consumido(inicio["transacao"])
    expirou.clear()
    with pytest.raises(repo.AcessoLocalInvalido, match="Desafio indisponivel"):
        repo.concluir_login(
            inicio["transacao"], vinculo, codigo_totp=codigo_novo(conta), credencial=None,
        )


def test_troca_de_senha_recusa_sessao_revogada_depois_do_primeiro_fator(local):
    conta = criar(local)
    vinculo = gerar_token()
    inicio = repo.iniciar_login(
        SENHA, vinculo, nova_senha=SENHA + " nova",
        sessao=conta.session_token, csrf=conta.csrf_token,
    )
    antes = _estado_conta()
    repo.revogar_sessao(conta.session_token)

    with pytest.raises(repo.AcessoLocalInvalido, match="Sessao local obrigatoria"):
        repo.concluir_login(
            inicio["transacao"], vinculo, codigo_totp=codigo_novo(conta),
            credencial=None, alterar_senha=True, sessao=conta.session_token, csrf=conta.csrf_token,
        )

    assert _estado_conta() == antes
    _assert_desafio_consumido(inicio["transacao"])
    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token) is None
        assert cur.execute("SELECT COUNT(*) FROM authlocal.Sessao WHERE RevogadaEm IS NULL").fetchval() == 0


def test_troca_de_senha_trava_sessao_entre_revalidacao_e_emissao(local, monkeypatch):
    conta = criar(local)
    vinculo = gerar_token()
    inicio = repo.iniciar_login(
        SENHA, vinculo, nova_senha=SENHA + " nova",
        sessao=conta.session_token, csrf=conta.csrf_token,
    )
    sessao_revalidada, liberar = Event(), Event()
    obter_original = repo.obter_sessao_no_cursor

    def obter_com_barreira(cur, token, *, csrf=None, bloquear=False):
        resultado = obter_original(cur, token, csrf=csrf, bloquear=bloquear)
        if bloquear:
            assert resultado is not None
            sessao_revalidada.set()
            assert liberar.wait(5), "A barreira da sessao nao foi liberada"
        return resultado

    monkeypatch.setattr(repo, "obter_sessao_no_cursor", obter_com_barreira)
    with ThreadPoolExecutor(max_workers=1) as pool:
        futuro = pool.submit(
            repo.concluir_login, inicio["transacao"], vinculo,
            codigo_totp=codigo_novo(conta), credencial=None, alterar_senha=True,
            sessao=conta.session_token, csrf=conta.csrf_token,
        )
        try:
            assert sessao_revalidada.wait(5), "A conclusao nao revalidou a sessao com lock"
            # Esta conexao injeta apenas a disputa pela MESMA sessao no banco da
            # suite. LOCK_TIMEOUT prova o bloqueio no SQL, sem inferir por sleep.
            with conftest._connect(conftest.TEST_DB) as conn:
                cur = conn.cursor()
                cur.execute("SET LOCK_TIMEOUT 250")
                try:
                    with pytest.raises(pyodbc.Error) as falha:
                        cur.execute(
                            "UPDATE authlocal.Sessao SET RevogadaEm=SYSUTCDATETIME() WHERE Hash=?",
                            _hash_token(conta.session_token),
                        )
                    assert "1222" in str(falha.value), "Esperado timeout do lock mantido pela troca"
                finally:
                    # ODBC pooling nao deve entregar LOCK_TIMEOUT reduzido a outro teste.
                    cur.execute("SET LOCK_TIMEOUT -1")
        finally:
            liberar.set()
        resultado = futuro.result(timeout=8)

    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token) is None
        assert repo.obter_sessao_no_cursor(cur, resultado["session_token"])
        assert cur.execute("SELECT Versao FROM authlocal.Conta WHERE Id=1").fetchval() == 2


def test_falha_mfa_http_audita_sem_segredos_apos_rollback(local):
    conta = criar(local)
    vinculo = gerar_token()
    inicio = repo.iniciar_login(SENHA, vinculo)
    antes = _estado_conta()
    with cursor() as cur:
        auditorias_antes = cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Acao='LOCAL_AUTENTICACAO_RECUSADA'",
        ).fetchval()
        tentativas_antes = cur.execute("SELECT Tentativas FROM authlocal.Limitador WHERE Id=1").fetchval()

    # Router real com suas dependencias de BFF/origem, sem depender da ordem de
    # integracao de main.py. O teste do manifesto global pertence a outra suite.
    app = FastAPI()
    app.include_router(rotas_local.interno)
    headers = {
        "X-Farol-BFF-Key": config.get_settings().bff_key.get_secret_value(),
        "X-Farol-Origin": config.get_settings().public_origin,
    }
    with TestClient(app) as client:
        resposta = client.post(
            "/internal/local/login/concluir", headers=headers,
            json={"vinculo": vinculo, "transacao": inicio["transacao"], "codigo_totp": "abcdef"},
        )
    assert resposta.status_code == 401
    assert _estado_conta() == antes
    _assert_desafio_consumido(inicio["transacao"])
    with cursor() as cur:
        auditorias = cur.execute(
            "SELECT DadosAntes,DadosDepois,Usuario,SujeitoId FROM web.AuditoriaAcao "
            "WHERE Acao='LOCAL_AUTENTICACAO_RECUSADA'",
        ).fetchall()
        assert len(auditorias) == auditorias_antes + 1
        assert cur.execute("SELECT Tentativas FROM authlocal.Limitador WHERE Id=1").fetchval() == tentativas_antes + 1
    assert any('"etapa": "credenciais_ou_desafio"' in (r.DadosDepois or "") for r in auditorias)
    material_publicado = resposta.text + "\n" + "\n".join(str(tuple(r)) for r in auditorias)
    for segredo in (SENHA, conta.segredo, conta.session_token, conta.csrf_token, vinculo, inicio["transacao"], "abcdef"):
        assert segredo not in material_publicado
