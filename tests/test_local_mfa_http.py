"""Rotas MFA pelo app real, autorizacao OIDC e SQL descartavel sem mocks de repositorio."""
import pytest
from fastapi.testclient import TestClient
from test_local_mfa import _autorizar, _codigo, _consumido, _criar, _estado_conta, _iniciar
from test_local_repositorio import SENHA
from test_local_repositorio import local as local
from test_oidc_runtime import instalado as instalado

from govweb import config
from govweb.main import app
from govweb.oidc_repositorio import gerar_token

pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")
ROTAS = (("GET", "/credencial"), ("POST", "/mfa/iniciar"),
         ("POST", "/mfa/autorizar"), ("POST", "/mfa/concluir"))
BASE = "/internal/local"


def _headers(conta):
    return {"X-Farol-BFF-Key": config.get_settings().bff_key.get_secret_value(),
            "X-Farol-Session": conta.session_token, "X-Farol-CSRF": conta.csrf_token,
            "X-Farol-Origin": config.get_settings().public_origin}


def _requisitar(client, metodo, caminho, headers, corpo=None):
    args = {"headers": headers}
    if corpo is not None:
        args["json"] = corpo
    return client.request(metodo, BASE + caminho, **args)


def _corpo_valido(conta, caminho):
    if caminho == "/credencial":
        return None
    if caminho == "/mfa/iniciar":
        return {"senha": SENHA, "vinculo": conta.vinculo, "algoritmo": "SHA512"}
    inicio = _iniciar(conta)
    if caminho == "/mfa/autorizar":
        return {"transacao": inicio["transacao"], "vinculo": conta.vinculo,
                "codigo_totp": _codigo(conta.segredo, conta.clock)}
    candidato = _autorizar(conta, inicio)
    return {"transacao": candidato["transacao"], "vinculo": conta.vinculo,
            "codigo_totp": _codigo(candidato["totp_segredo"], conta.clock, "SHA512"),
            "confirmacao_perda": True}


@pytest.mark.parametrize("origem,destino,legado", [("SHA1", "SHA512", True), ("SHA512", "SHA1", False)])
def test_http_rotacao_completa_passando_pelo_manifesto_oidc(local, monkeypatch, origem, destino, legado):
    conta = _criar(local, monkeypatch, origem, legado=legado)
    client, headers = TestClient(app), _headers(conta)
    antes = _estado_conta()
    resposta = client.get(BASE + "/credencial", headers=headers)
    assert resposta.status_code == 200, resposta.text
    assert {k: v for k, v in resposta.json().items() if k != "fatores"} == {"metodo": "totp", "algoritmo": origem, "digitos": 6, "periodo": 30}
    assert len(resposta.json()["fatores"]) == 1
    assert resposta.headers["cache-control"] == "no-store"
    inicio = client.post(BASE + "/mfa/iniciar", headers=headers, json={
        "senha": SENHA, "vinculo": conta.vinculo, "algoritmo": destino,
    })
    assert inicio.status_code == 200, inicio.text
    assert set(inicio.json()) == {"metodo", "transacao", "valida_ate"}
    assert inicio.headers["cache-control"] == "no-store"
    assert _estado_conta() == antes
    candidato = client.post(BASE + "/mfa/autorizar", headers=headers, json={
        "transacao": inicio.json()["transacao"], "vinculo": conta.vinculo,
        "codigo_totp": _codigo(conta.segredo, conta.clock, origem),
    })
    assert candidato.status_code == 200, candidato.text
    dados = candidato.json()
    assert dados["algoritmo"] == destino and dados["totp_segredo"] != conta.segredo
    assert dados["digitos"] == 6 and dados["periodo"] == 30
    assert candidato.headers["cache-control"] == "no-store"
    assert _estado_conta()[0] == antes[0]
    fim = client.post(BASE + "/mfa/concluir", headers=headers, json={
        "transacao": dados["transacao"], "vinculo": conta.vinculo,
        "codigo_totp": _codigo(dados["totp_segredo"], conta.clock, destino),
        "confirmacao_perda": True,
    })
    assert fim.status_code == 200, fim.text
    assert fim.headers["cache-control"] == "no-store"
    assert _estado_conta()[2] == antes[2] + 1
    assert client.get(BASE + "/credencial", headers=headers).status_code == 401
    nova = fim.json()
    novos_headers = headers | {"X-Farol-Session": nova["session_token"], "X-Farol-CSRF": nova["csrf_token"]}
    resposta = client.get(BASE + "/credencial", headers=novos_headers)
    assert resposta.status_code == 200 and resposta.json()["algoritmo"] == destino
    for secreto in (SENHA, conta.segredo, dados["totp_segredo"], dados["totp_uri"],
                    nova["session_token"], nova["csrf_token"]):
        assert secreto not in resposta.text
    assert client.post(BASE + "/mfa/concluir", headers=novos_headers, json={
        "transacao": dados["transacao"], "vinculo": conta.vinculo,
        "codigo_totp": _codigo(dados["totp_segredo"], conta.clock, destino),
        "confirmacao_perda": True,
    }).status_code == 401


@pytest.mark.parametrize("metodo,caminho", ROTAS)
@pytest.mark.parametrize("falha", ["sem_sessao", "sessao_errada", "sem_csrf",
                                  "csrf_errado", "origem_errada", "sem_canal"])
def test_http_recusa_contexto_invalido_sem_consumir_desafio(local, monkeypatch, metodo, caminho, falha):
    conta = _criar(local, monkeypatch)
    corpo = _corpo_valido(conta, caminho)
    antes = _estado_conta()
    headers = _headers(conta)
    if falha == "sem_sessao":
        del headers["X-Farol-Session"]
    elif falha == "sessao_errada":
        headers["X-Farol-Session"] = gerar_token()
    elif falha == "sem_csrf":
        del headers["X-Farol-CSRF"]
    elif falha == "csrf_errado":
        headers["X-Farol-CSRF"] = gerar_token()
    elif falha == "origem_errada":
        headers["X-Farol-Origin"] = "https://origem-nao-autorizada.invalid"
    else:
        del headers["X-Farol-BFF-Key"]
    resposta = _requisitar(TestClient(app), metodo, caminho, headers, corpo)
    assert resposta.status_code == (403 if falha == "origem_errada" else 401), resposta.text
    assert _estado_conta() == antes
    if corpo and "transacao" in corpo:
        assert _consumido(corpo["transacao"]) is None


@pytest.mark.parametrize("metodo,caminho", ROTAS)
@pytest.mark.parametrize("papel", ["admin", "viewer"])
def test_http_role_corporativa_nao_substitui_a_propria_conta_local(instalado, metodo, caminho, papel):
    i = instalado
    corporativa = i.emitir(subject=papel, claims={"roles": [papel, "owner"]})
    headers = i.headers | {"X-Farol-Session": corporativa.token, "X-Farol-CSRF": corporativa.csrf}
    sessao = i.client.get("/internal/oidc/sessao", headers=headers)
    assert sessao.status_code == 200 and sessao.json()["autenticacao"] == "oidc"
    assert sessao.json()["user"]["papel"] == papel.upper()
    corpo = None
    if caminho == "/mfa/iniciar":
        corpo = {"senha": SENHA, "vinculo": gerar_token(), "algoritmo": "SHA512"}
    elif caminho != "/credencial":
        corpo = {"transacao": gerar_token(), "vinculo": gerar_token(), "codigo_totp": "123456"}
        if caminho == "/mfa/concluir":
            corpo["confirmacao_perda"] = True
    antes = _estado_conta()
    resposta = _requisitar(i.client, metodo, caminho, headers, corpo)
    assert resposta.status_code == 403, resposta.text
    assert _estado_conta() == antes
