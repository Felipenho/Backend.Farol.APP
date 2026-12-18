"""Rotacao MFA em SQL descartavel; os fatores do laboratorio nunca sao acessados."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace

import conftest
import pyotp
import pytest
from test_local_repositorio import SENHA
from test_local_repositorio import local as local

from govweb import local_crypto as crypto
from govweb import local_repositorio as repo
from govweb.db import cursor
from govweb.oidc_repositorio import _hash_token, gerar_token

pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")


def _codigo(secret, clock, algoritmo="SHA1"):
    return pyotp.TOTP(secret, digest=crypto.algoritmo_totp(algoritmo)).at(clock.agora)


def _criar(local, monkeypatch, algoritmo="SHA1", *, legado=False):
    with cursor() as cur:
        clock = SimpleNamespace(agora=repo._agora(cur))
    monkeypatch.setattr(repo, "_agora", lambda cur: clock.agora)
    vinculo = gerar_token()
    inicio = repo.iniciar_instalacao(local.codigo, SENHA, "totp", vinculo, algoritmo=algoritmo)
    sessao = repo.concluir_instalacao(
        inicio["transacao"], vinculo, codigo_totp=_codigo(inicio["totp_segredo"], clock, algoritmo),
        credencial=None, confirmacao_perda=True,
    )
    if legado:
        # Massa representa o formato anterior; nenhuma migracao reescreve fatores.
        with conftest._connect(conftest.TEST_DB) as conn:
            cur = conn.cursor()
            pessoa = str(cur.execute("SELECT PessoaId FROM authlocal.Conta WHERE Id=1").fetchval()).lower()
            cur.execute("UPDATE authlocal.Fator SET SegredoCifrado=? WHERE Principal=1 AND RemovidaEm IS NULL",
                        repo._cifrar({"segredo": inicio["totp_segredo"]}, repo.chave_local(), "local:conta:" + pessoa))
    clock.agora += timedelta(seconds=30)
    return SimpleNamespace(**sessao, segredo=inicio["totp_segredo"], algoritmo=algoritmo,
                           clock=clock, vinculo=gerar_token())


def _sessao(conta):
    return {"sessao": conta.session_token, "csrf": conta.csrf_token}


def _iniciar(conta, algoritmo="SHA512"):
    return repo.iniciar_troca_mfa(SENHA, conta.vinculo, algoritmo, **_sessao(conta))


def _autorizar(conta, inicio):
    return repo.autorizar_troca_mfa(
        inicio["transacao"], conta.vinculo,
        codigo_totp=_codigo(conta.segredo, conta.clock, conta.algoritmo), **_sessao(conta),
    )


def _concluir(conta, candidato, **overrides):
    args = {"codigo_totp": _codigo(candidato["totp_segredo"], conta.clock, candidato["algoritmo"]),
            "confirmacao_perda": True, **_sessao(conta), **overrides}
    return repo.concluir_troca_mfa(candidato["transacao"], conta.vinculo, **args)


def _estado_conta():
    with cursor() as cur:
        row = cur.execute("SELECT f.SegredoCifrado,f.UltimoPasso,c.Versao FROM authlocal.Conta c JOIN authlocal.Fator f ON f.ContaId=c.Id AND f.Principal=1 AND f.RemovidaEm IS NULL WHERE c.Id=1").fetchone()
    return bytes(row.SegredoCifrado), row.UltimoPasso, row.Versao


def _consumido(token):
    with cursor() as cur:
        return cur.execute("SELECT ConsumidoEm FROM authlocal.Desafio WHERE Hash=?", _hash_token(token)).fetchval()


@pytest.mark.parametrize("origem,destino,legado", [("SHA1", "SHA512", True), ("SHA512", "SHA1", False)])
def test_rotacao_por_credencial_preserva_fator_ate_confirmacao(local, monkeypatch, origem, destino, legado):
    conta = _criar(local, monkeypatch, origem, legado=legado)
    antes = _estado_conta()
    assert {k: v for k, v in repo.ler_credencial(**_sessao(conta)).items() if k != "fatores"} == {
        "metodo": "totp", "algoritmo": origem, "digitos": 6, "periodo": 30,
    }
    inicio = _iniciar(conta, destino)
    assert set(inicio) == {"metodo", "transacao", "valida_ate"}
    assert _estado_conta() == antes
    candidato = _autorizar(conta, inicio)
    assert candidato["algoritmo"] == destino and candidato["totp_segredo"] != conta.segredo
    assert _estado_conta()[0] == antes[0]
    assert _consumido(inicio["transacao"]) is not None
    nova = _concluir(conta, candidato)
    assert _estado_conta()[0] != antes[0]
    assert _estado_conta()[2] == antes[2] + 1
    assert repo.ler_credencial(sessao=nova["session_token"], csrf=nova["csrf_token"])["algoritmo"] == destino
    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token) is None
        assert repo.obter_sessao_no_cursor(cur, nova["session_token"], csrf=nova["csrf_token"])
    with pytest.raises(repo.AcessoLocalInvalido):
        _concluir(conta, candidato)


@pytest.mark.parametrize("falha", ["senha", "csrf", "sessao"])
def test_iniciar_exige_tres_vinculos_sem_alterar_fator(local, monkeypatch, falha):
    conta = _criar(local, monkeypatch)
    antes = _estado_conta()
    args = _sessao(conta)
    senha = SENHA
    if falha == "senha":
        senha += " incorreta"
    else:
        args[falha] = gerar_token()
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.iniciar_troca_mfa(senha, conta.vinculo, "SHA512", **args)
    assert _estado_conta() == antes


def test_codigo_atual_reutilizado_nao_autoriza_novo_segredo(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    inicio1 = _iniciar(conta)
    inicio2 = _iniciar(conta)
    _autorizar(conta, inicio1)
    antes = _estado_conta()
    with pytest.raises(repo.AcessoLocalInvalido):
        _autorizar(conta, inicio2)
    assert _consumido(inicio2["transacao"]) is not None
    assert _estado_conta() == antes


@pytest.mark.parametrize("falha", ["codigo", "confirmacao", "prazo", "logout"])
def test_falha_na_confirmacao_preserva_fator_antigo(local, monkeypatch, falha):
    conta = _criar(local, monkeypatch)
    candidato = _autorizar(conta, _iniciar(conta))
    antes = _estado_conta()
    overrides = {}
    if falha == "codigo":
        overrides["codigo_totp"] = "abcdef"
    elif falha == "confirmacao":
        overrides["confirmacao_perda"] = False
    elif falha == "prazo":
        conta.clock.agora = candidato["valida_ate"] + timedelta(seconds=1)
    else:
        repo.revogar_sessao(conta.session_token)
    with pytest.raises(repo.AcessoLocalInvalido):
        _concluir(conta, candidato, **overrides)
    assert _estado_conta() == antes
    # Expirado e recusado antes do consumo; outras falhas consomem duravelmente.
    if falha != "prazo":
        assert _consumido(candidato["transacao"]) is not None


def test_candidato_abandonado_nao_impede_login_com_fator_atual(local, monkeypatch):
    conta = _criar(local, monkeypatch, legado=True)
    _autorizar(conta, _iniciar(conta))
    conta.clock.agora += timedelta(seconds=30)
    vinculo = gerar_token()
    login = repo.iniciar_login(SENHA, vinculo)
    sessao = repo.concluir_login(login["transacao"], vinculo,
                                codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None)
    assert repo.ler_credencial(sessao=sessao["session_token"], csrf=sessao["csrf_token"])["algoritmo"] == "SHA1"


def test_candidato_de_sessao_anterior_nao_pode_concluir(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    candidato = _autorizar(conta, _iniciar(conta))
    conta.clock.agora += timedelta(seconds=30)
    vinculo = gerar_token()
    login = repo.iniciar_login(SENHA, vinculo)
    sessao = repo.concluir_login(login["transacao"], vinculo,
                                codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None)
    antes = _estado_conta()
    with pytest.raises(repo.AcessoLocalInvalido):
        _concluir(conta, candidato, sessao=sessao["session_token"], csrf=sessao["csrf_token"])
    assert _estado_conta() == antes


def test_duas_confirmacoes_concorrentes_trocam_uma_vez(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    candidato = _autorizar(conta, _iniciar(conta))
    versao = _estado_conta()[2]

    def concluir(_):
        try:
            _concluir(conta, candidato)
            return True
        except repo.AcessoLocalInvalido:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(concluir, range(2))) == [False, True]
    assert _estado_conta()[2] == versao + 1


def test_resposta_perdida_depois_do_commit_exige_login_com_novo_fator(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    candidato = _autorizar(conta, _iniciar(conta))
    _concluir(conta, candidato)  # Resposta descartada: simula perda no transporte.
    with cursor() as cur:
        assert repo.obter_sessao_no_cursor(cur, conta.session_token) is None
    conta.clock.agora += timedelta(seconds=30)
    vinculo = gerar_token()
    login = repo.iniciar_login(SENHA, vinculo)
    sessao = repo.concluir_login(
        login["transacao"], vinculo,
        codigo_totp=_codigo(candidato["totp_segredo"], conta.clock, "SHA512"), credencial=None,
    )
    assert repo.ler_credencial(sessao=sessao["session_token"], csrf=sessao["csrf_token"])["algoritmo"] == "SHA512"


def test_vinculo_errado_ou_finalidade_errada_nao_avanca(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    inicio = _iniciar(conta)
    antes = _estado_conta()
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.autorizar_troca_mfa(inicio["transacao"], gerar_token(),
                                codigo_totp=_codigo(conta.segredo, conta.clock), **_sessao(conta))
    assert _consumido(inicio["transacao"]) is None
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.concluir_troca_mfa(inicio["transacao"], conta.vinculo, codigo_totp="123456",
                               confirmacao_perda=True, **_sessao(conta))
    assert _estado_conta() == antes
    assert _consumido(inicio["transacao"]) is None


def test_auditoria_e_metadados_nao_expoem_material(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    inicio = _iniciar(conta)
    candidato = _autorizar(conta, inicio)
    nova = _concluir(conta, candidato)
    metadados = repo.ler_credencial(sessao=nova["session_token"], csrf=nova["csrf_token"])
    with cursor() as cur:
        rows = cur.execute(
            "SELECT DadosAntes,DadosDepois FROM web.AuditoriaAcao "
            "WHERE Acao IN ('LOCAL_TROCA_MFA_INICIADA','LOCAL_TROCA_MFA_AUTORIZADA','LOCAL_TROCAR_MFA')",
        ).fetchall()
    publicado = str(metadados) + str([tuple(row) for row in rows])
    for segredo in (SENHA, conta.segredo, candidato["totp_segredo"], candidato["totp_uri"],
                    conta.session_token, conta.csrf_token, candidato["transacao"]):
        assert segredo not in publicado


def test_expirar_durante_prova_atual_preserva_contador_e_fator(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    inicio = _iniciar(conta)
    antes = _estado_conta()
    verificar = crypto.verificar_totp

    def verificar_e_expirar(*args, **kwargs):
        passo = verificar(*args, **kwargs)
        assert passo is not None
        conta.clock.agora = inicio["valida_ate"] + timedelta(seconds=1)
        return passo

    monkeypatch.setattr(crypto, "verificar_totp", verificar_e_expirar)
    with pytest.raises(repo.AcessoLocalInvalido):
        _autorizar(conta, inicio)
    assert _estado_conta() == antes
    assert _consumido(inicio["transacao"]) is not None


def test_troca_senha_invalida_candidato_anterior(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    candidato = _autorizar(conta, _iniciar(conta))
    conta.clock.agora += timedelta(seconds=30)
    vinculo = gerar_token()
    senha = repo.iniciar_login(SENHA, vinculo, nova_senha=SENHA + " Nova!", **_sessao(conta))
    nova = repo.concluir_login(
        senha["transacao"], vinculo, codigo_totp=_codigo(conta.segredo, conta.clock),
        credencial=None, alterar_senha=True, **_sessao(conta),
    )
    antes = _estado_conta()
    with pytest.raises(repo.AcessoLocalInvalido):
        _concluir(conta, candidato, sessao=nova["session_token"], csrf=nova["csrf_token"])
    assert _estado_conta() == antes


def test_fator_antigo_nao_autentica_depois_da_troca(local, monkeypatch):
    conta = _criar(local, monkeypatch)
    candidato = _autorizar(conta, _iniciar(conta))
    _concluir(conta, candidato)
    novo = pyotp.TOTP(candidato["totp_segredo"], digest=crypto.algoritmo_totp("SHA512"))
    # Evita uma coincidencia eventual entre codigos de seis digitos dos fatores.
    for _ in range(5):
        conta.clock.agora += timedelta(seconds=30)
        antigo = _codigo(conta.segredo, conta.clock)
        atuais = {novo.at(conta.clock.agora + timedelta(seconds=delta)) for delta in (-30, 0, 30)}
        if antigo not in atuais:
            break
    assert antigo not in atuais
    vinculo = gerar_token()
    login = repo.iniciar_login(SENHA, vinculo)
    with pytest.raises(repo.AcessoLocalInvalido):
        repo.concluir_login(login["transacao"], vinculo, codigo_totp=antigo, credencial=None)
    vinculo = gerar_token()
    login = repo.iniciar_login(SENHA, vinculo)
    assert repo.concluir_login(
        login["transacao"], vinculo, codigo_totp=novo.at(conta.clock.agora), credencial=None,
    )["session_token"]
