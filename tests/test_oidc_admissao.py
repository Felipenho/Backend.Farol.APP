"""AD07: admissao persistida em SQL descartavel; rede OIDC somente stub."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from urllib.parse import parse_qs, urlsplit

import conftest
import pytest
from starlette.requests import Request
from test_local_repositorio import local as local
from test_oidc_runtime import descoberta_falsa
from test_oidc_runtime import instalado as instalado

from govweb import oidc_admissao as gate
from govweb import oidc_fluxo
from govweb import oidc_repositorio as repo

pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")


def pedido(ip=None, **extras):
    headers = extras | ({"X-Farol-Client-IP": ip} if ip is not None else {})
    return Request({"type": "http", "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]})


def sql(texto, *args):
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor().execute(texto, *args)
        return cur.fetchall() if cur.description else []


def headers_publicos(i, ip=None):
    return {k: v for k, v in i.headers.items() if k in {"X-Farol-BFF-Key", "X-Farol-Origin"}} | (
        {"X-Farol-Client-IP": ip} if ip else {})


def inicio(i, ip=None):
    return i.client.post("/internal/oidc/iniciar", headers=headers_publicos(i, ip),
                         json={"finalidade": "LOGIN", "vinculo": repo.gerar_token()})


def test_dez_dos_dezesseis_inicios_anonimos_antes_de_discovery_e_transacao(instalado, monkeypatch):
    i = instalado
    chamadas = []
    def descoberta(*args, **kwargs):
        chamadas.append(1)
        return descoberta_falsa(*args, **kwargs)
    monkeypatch.setattr(oidc_fluxo, "descobrir", descoberta)
    antes = sql("SELECT (SELECT COUNT(*) FROM sso.Transacao),"
                "(SELECT COUNT(*) FROM sso.Sessao),(SELECT COUNT(*) FROM web.Pessoa)")[0]
    respostas = [inicio(i) for _ in range(16)]
    assert [r.status_code for r in respostas] == [200] * 10 + [429] * 6
    assert len(chamadas) == 10
    for r in respostas[10:]:
        assert 1 <= int(r.headers["retry-after"]) <= 60
        assert r.headers["cache-control"] == "no-store"
    depois = sql("SELECT (SELECT COUNT(*) FROM sso.Transacao),"
                 "(SELECT COUNT(*) FROM sso.Sessao),(SELECT COUNT(*) FROM web.Pessoa)")[0]
    assert depois[0] - antes[0] == 10 and tuple(depois[1:]) == tuple(antes[1:])
    assert sql("SELECT COUNT(*) FROM sso.AdmissaoInicio")[0][0] == 10
    params = parse_qs(urlsplit(respostas[0].json()["authorization_url"]).query)
    assert params["code_challenge_method"] == ["S256"] and params["state"] and params["nonce"]


def test_limite_global_independe_de_trocar_cliente_e_eventos_expiram(instalado):
    sql("UPDATE sso.PoliticaAdmissao SET LimiteGlobal=3,LimiteCliente=2 WHERE Id=1")
    for ip in ["192.0.2.1", "192.0.2.2", "192.0.2.3"]:
        with gate.admitir(pedido(ip)):
            pass
    with pytest.raises(gate.LimiteAdmissaoOidc) as erro:
        with gate.admitir(pedido("192.0.2.4")):
            pytest.fail("nao deve executar")
    assert 1 <= erro.value.retry_after <= 60
    # Relogio SQL controlado pela fixture, sem dormir e sem alterar o relogio real.
    sql("UPDATE sso.AdmissaoInicio SET AdmitidaEm=DATEADD(SECOND,-61,SYSUTCDATETIME())")
    with gate.admitir(pedido("192.0.2.4")):
        pass
    assert sql("SELECT COUNT(*) FROM sso.AdmissaoInicio WHERE AdmitidaEm>DATEADD(SECOND,-60,SYSUTCDATETIME())")[0][0] == 1
    assert sql("SELECT COUNT(*) FROM sso.AdmissaoInicio")[0][0] == 4
    sql("UPDATE sso.AdmissaoInicio SET AdmitidaEm=DATEADD(SECOND,-3601,SYSUTCDATETIME())")
    with gate.admitir(pedido("192.0.2.4")):
        pass
    assert sql("SELECT COUNT(*) FROM sso.AdmissaoInicio")[0][0] == 1


def test_aumentar_janela_preserva_admissoes_anteriores(instalado):
    sql("UPDATE sso.PoliticaAdmissao SET LimiteGlobal=2,LimiteCliente=2 WHERE Id=1")
    with gate.admitir(pedido("192.0.2.1")):
        pass
    sql("UPDATE sso.AdmissaoInicio SET AdmitidaEm=DATEADD(SECOND,-61,SYSUTCDATETIME())")
    with gate.admitir(pedido("192.0.2.2")):
        pass
    sql("UPDATE sso.PoliticaAdmissao SET JanelaSegundos=120 WHERE Id=1")
    with pytest.raises(gate.LimiteAdmissaoOidc) as erro:
        with gate.admitir(pedido("192.0.2.3")):
            pytest.fail("as duas admissoes anteriores ainda pertencem a janela maior")
    assert 1 <= erro.value.retry_after <= 60


def test_cliente_canonico_ipv4_mapeado_ipv6_64_e_headers_nao_confiaveis(instalado):
    assert gate.cliente_hash(pedido("192.0.2.1")) == gate.cliente_hash(pedido("::ffff:c000:201"))
    assert gate.cliente_hash(pedido("2001:db8:1:2::1")) == gate.cliente_hash(pedido("2001:db8:1:2:ffff::8"))
    assert gate.cliente_hash(pedido("2001:db8:1:2::1")) != gate.cliente_hash(pedido("2001:db8:1:3::1"))
    desconhecido = gate.cliente_hash(pedido())
    for ip in ["192.0.2.1, 192.0.2.2", "fe80::1%eth0", "nao-ip", " 192.0.2.1"]:
        assert gate.cliente_hash(pedido(ip)) == desconhecido
    assert gate.cliente_hash(pedido(**{"X-Forwarded-For": "192.0.2.123"})) == desconhecido


def test_concorrencia_global_entre_conexoes_e_sem_escrita_para_recusados(instalado, monkeypatch):
    liberacao = Event()
    entrou = [Event() for _ in range(4)]
    def iniciar_bloqueado(indice):
        with gate.admitir(pedido("192.0.2." + str(indice + 1))):
            entrou[indice].set()
            assert liberacao.wait(10)
    try:
        with ThreadPoolExecutor(max_workers=4) as executor:
            futuros = []
            try:
                for indice in range(4):
                    futuros.append(executor.submit(iniciar_bloqueado, indice))
                    assert entrou[indice].wait(5)
                with pytest.raises(gate.LimiteAdmissaoOidc):
                    with gate.admitir(pedido("192.0.2.99")):
                        pytest.fail("quinta operacao nao deve entrar")
                assert sql("SELECT COUNT(*) FROM sso.AdmissaoInicio")[0][0] == 4
            finally:
                liberacao.set()
            for futuro in futuros:
                futuro.result()
    finally:
        liberacao.set()
    with gate.admitir(pedido("192.0.2.99")):
        pass


def test_concorrencia_por_cliente_e_falha_liberam_slots_sem_reembolsar(instalado):
    with gate.admitir(pedido("192.0.2.1")):
        with pytest.raises(gate.LimiteAdmissaoOidc):
            with gate.admitir(pedido("::ffff:192.0.2.1")):
                pytest.fail("mesmo cliente em paralelo")
        with gate.admitir(pedido("192.0.2.2")):
            pass
    with pytest.raises(RuntimeError, match="provedor"):
        with gate.admitir(pedido("192.0.2.1")):
            raise RuntimeError("provedor")
    with gate.admitir(pedido("192.0.2.1")):
        pass
    assert sql("SELECT COUNT(*) FROM sso.AdmissaoInicio")[0][0] == 4


def test_falha_discovery_consumida_e_recusa_nao_chega_a_rede(instalado, monkeypatch):
    sql("UPDATE sso.PoliticaAdmissao SET LimiteCliente=1 WHERE Id=1")
    chamadas = []
    def falha(*args, **kwargs):
        chamadas.append(1)
        raise oidc_fluxo.FalhaOidc("falha simulada")
    monkeypatch.setattr(oidc_fluxo, "descobrir", falha)
    antes = sql("SELECT COUNT(*) FROM sso.Transacao")[0][0]
    assert inicio(instalado).status_code == 400
    assert inicio(instalado).status_code == 429
    assert len(chamadas) == 1 and sql("SELECT COUNT(*) FROM sso.Transacao")[0][0] == antes


def test_canal_origem_e_teste_administrativo_validam_antes_do_gate(instalado, monkeypatch):
    i = instalado
    def proibido(*args, **kwargs):
        pytest.fail("nao pode chegar a discovery")
    monkeypatch.setattr(oidc_fluxo, "descobrir", proibido)
    corpo = {"finalidade": "LOGIN", "vinculo": repo.gerar_token()}
    assert i.client.post("/internal/oidc/iniciar", headers={"X-Farol-Origin": i.headers["X-Farol-Origin"]},
                         json=corpo).status_code == 401
    assert i.client.post("/internal/oidc/iniciar", headers=headers_publicos(i) | {"X-Farol-Origin": "https://evil.invalid"},
                         json=corpo).status_code == 403
    assert i.client.post("/internal/oidc/iniciar", headers=headers_publicos(i),
                         json=corpo | {"finalidade": "TESTE"}).status_code == 401
    assert sql("SELECT COUNT(*) FROM sso.AdmissaoInicio")[0][0] == 0


def test_politica_nao_pode_ser_relaxada_pelo_runtime_e_ausencia_fecha(instalado, monkeypatch):
    import pyodbc

    from govweb.db import transacao
    with pytest.raises(pyodbc.Error):
        with transacao() as cur:
            cur.execute("UPDATE sso.PoliticaAdmissao SET LimiteGlobal=1000 WHERE Id=1")
    sql("DELETE FROM sso.PoliticaAdmissao WHERE Id=1")
    try:
        def proibido(*args, **kwargs):
            pytest.fail("sem gate nao pode descobrir")
        monkeypatch.setattr(oidc_fluxo, "descobrir", proibido)
        assert inicio(instalado).status_code == 503
    finally:
        sql("INSERT INTO sso.PoliticaAdmissao VALUES(1,60,60,10,4,1)")


def test_morte_do_worker_libera_gate_e_orcamento_sobrevive(instalado):
    import select
    import subprocess
    import sys
    import time
    sql("UPDATE sso.PoliticaAdmissao SET ConcorrenciaGlobal=1,ConcorrenciaCliente=1 WHERE Id=1")
    codigo = """
from starlette.requests import Request
from govweb.oidc_admissao import admitir
import sys
r = Request({"type":"http", "headers":[(b"x-farol-client-ip",b"192.0.2.81")]})
with admitir(r):
    print("ADMITIDO", flush=True)
    sys.stdin.read()
"""
    worker = subprocess.Popen([sys.executable, "-u", "-c", codigo],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert select.select([worker.stdout], [], [], 15)[0], "worker nao iniciou no prazo"
        assert worker.stdout.readline().strip() == b"ADMITIDO"
        with pytest.raises(gate.LimiteAdmissaoOidc):
            with gate.admitir(pedido("192.0.2.82")):
                pytest.fail("outra replica ultrapassou a vaga global")
        worker.kill()
        worker.communicate(timeout=5)
        # SQL detecta o encerramento do socket do processo; nao ha lease/timer
        # liberando uma vaga enquanto o trabalho antigo continua executando.
        prazo = time.monotonic() + 5
        while True:
            try:
                with gate.admitir(pedido("192.0.2.82")):
                    break
            except gate.LimiteAdmissaoOidc:
                assert time.monotonic() < prazo, "vaga nao liberada apos morte do worker"
                time.sleep(.05)
        assert sql("SELECT COUNT(*) FROM sso.AdmissaoInicio")[0][0] == 2
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.communicate(timeout=5)


def test_vagas_excedidas_na_api_nao_chegam_a_discovery_ou_transacao(instalado, monkeypatch):
    sql("UPDATE sso.PoliticaAdmissao SET ConcorrenciaGlobal=2 WHERE Id=1")
    liberacao = Event()
    entrou = [Event(), Event()]
    chamadas = []
    def descoberta(*args, **kwargs):
        indice = len(chamadas)
        chamadas.append(1)
        entrou[indice].set()
        assert liberacao.wait(10)
        return descoberta_falsa(*args, **kwargs)
    monkeypatch.setattr(oidc_fluxo, "descobrir", descoberta)
    antes = sql("SELECT COUNT(*) FROM sso.Transacao")[0][0]
    with ThreadPoolExecutor(max_workers=2) as executor:
        futuros = []
        try:
            for indice in range(2):
                futuros.append(executor.submit(inicio, instalado, "192.0.2." + str(indice + 1)))
                assert entrou[indice].wait(5)
            recusada = inicio(instalado, "192.0.2.99")
            assert recusada.status_code == 429 and recusada.headers["retry-after"] == "1"
            assert len(chamadas) == 2
            assert sql("SELECT COUNT(*) FROM sso.Transacao")[0][0] == antes
        finally:
            liberacao.set()
        assert [f.result().status_code for f in futuros] == [200, 200]
    assert sql("SELECT COUNT(*) FROM sso.Transacao")[0][0] == antes + 2
