"""Protocolo OIDC com assinaturas RSA reais e transporte em memoria; sem SQL/rede."""
import base64
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx2 as httpx
import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from govweb import oidc_fluxo as fluxo
from govweb.oidc_rede import RedeOidcRecusada
from govweb.oidc_repositorio import (
    ConfiguracaoOidc,
    ContextoConsumido,
    InicioOidc,
    MaterialLogin,
    gerar_token,
)

ORIGEM = "https://farol.exemplo.invalid"
CALLBACK = ORIGEM + "/auth/farol/callback"


@pytest.fixture(scope="module")
def rsa_chaves():
    privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    publica = pyjwt.algorithms.RSAAlgorithm.to_jwk(privada.public_key(), as_dict=True)
    return privada, {**publica, "kid": "rsa-teste", "use": "sig", "alg": "RS256"}


def _config(issuer="https://idp.exemplo.invalid/tenant"):
    return ConfiguracaoOidc("Provedor de teste", issuer, "farol-client")


def _metadata(config):
    return {"issuer": config.issuer,
            "authorization_endpoint": "https://idp.exemplo.invalid/authorize",
            "token_endpoint": "https://idp.exemplo.invalid/token",
            "jwks_uri": "https://idp.exemplo.invalid/jwks",
            "response_types_supported": ["code"], "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code"], "subject_types_supported": ["public"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"]}


def _guard(url):
    if urlsplit(url).hostname not in {"idp.exemplo.invalid", "login.microsoftonline.com"}:
        raise RedeOidcRecusada("Destino recusado")


class Cenario:
    def __init__(self, rsa_chaves, *, config=None, claims=None, metadata=None, token_extra=None):
        self.config = config or _config()
        self.material = MaterialLogin(7, self.config, "segredo-nao-publicavel")
        self.inicio = InicioOidc(str(uuid4()), 7, "LOGIN", datetime.now(UTC) + timedelta(minutes=10),
                                gerar_token(), gerar_token(), gerar_token() + gerar_token())
        self.contexto = ContextoConsumido(self.inicio.transacao_id, 7, "LOGIN", self.inicio.valida_ate,
                                         gerar_token(), self.inicio.nonce, self.inicio.code_verifier)
        self.metadata = metadata if metadata is not None else _metadata(self.config)
        agora = int(datetime.now(UTC).timestamp())
        self.claims = {"iss": self.config.issuer, "sub": "pessoa-oidc", "aud": self.config.client_id,
                       "iat": agora, "exp": agora + 600, "nonce": self.contexto.nonce}
        self.claims.update(claims or {})
        self.claims = {k: v for k, v in self.claims.items() if v is not None}
        privada, publica = rsa_chaves
        self.id_token = pyjwt.encode(self.claims, privada, algorithm="RS256", headers={"kid": "rsa-teste"})
        self.token = {"id_token": self.id_token, "access_token": "access-token-privado", "token_type": "Bearer"}
        self.token.update(token_extra or {})
        self.jwks = {"keys": [dict(publica)]}
        self.requests = []
        self.token_status = 200
        self.jwks_status = 200

    def tratar(self, request):
        self.requests.append(request)
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(200, json=self.metadata)
        if request.url.path == "/token":
            # Serializacao explicita inclui JSON null; json=None do HTTPX
            # significaria corpo ausente e nao exercitaria esse contrato.
            return httpx.Response(self.token_status, content=json.dumps(self.token).encode(),
                headers={"Content-Type": "application/json", "Location": "https://intruso.invalid"})
        if request.url.path == "/jwks":
            return httpx.Response(self.jwks_status, json=self.jwks)
        raise AssertionError("Endereco nao esperado pelo cenario")

    def fabrica(self):
        return httpx.MockTransport(self.tratar)

    def descobrir(self):
        return fluxo.descobrir(self.config, revisao_id=7, criar_transporte=self.fabrica, validar_url=_guard)

    def concluir(self, descoberta=None):
        return fluxo.concluir_login(self.material, self.contexto, descoberta or self.descobrir(),
            codigo="codigo-privado", redirect_uri=CALLBACK, origem_publica=ORIGEM,
            criar_transporte=self.fabrica, validar_url=_guard)


def test_url_do_login_preserva_state_nonce_pkce_e_nao_carrega_segredo(rsa_chaves):
    c = Cenario(rsa_chaves)
    descoberta = c.descobrir()
    url = fluxo.criar_url_login(c.material, c.inicio, descoberta, redirect_uri=CALLBACK,
                               origem_publica=ORIGEM, validar_url=_guard)
    params = parse_qs(urlsplit(url).query)
    assert params["response_type"] == ["code"] and params["response_mode"] == ["query"]
    assert params["state"] == [c.inicio.state] and params["nonce"] == [c.inicio.nonce]
    assert params["code_challenge_method"] == ["S256"]
    esperado = base64.urlsafe_b64encode(sha256(c.inicio.code_verifier.encode()).digest()).decode().rstrip("=")
    assert params["code_challenge"] == [esperado]
    assert params["redirect_uri"] == [CALLBACK]
    assert c.material.segredo not in url and c.inicio.code_verifier not in url
    assert len(c.requests) == 1


@pytest.mark.parametrize("metodo", ["client_secret_post", "client_secret_basic"])
def test_code_rsa_real_sem_email_produz_identidade_sem_tokens(rsa_chaves, metodo):
    c = Cenario(rsa_chaves, config=replace(_config(), metodo_autenticacao=metodo),
                claims={"roles": ["admin"], "groups": ["grupo"], "hasgroups": True,
                        "_claim_names": {"groups": "remoto"}, "_claim_sources": {"remoto": "https://intruso.invalid"}})
    identidade = c.concluir()
    assert identidade.subject == "pessoa-oidc" and identidade.rotulo is None
    assert identidade.issuer == c.config.issuer
    assert identidade.claims == {"roles": ["admin"], "groups": ["grupo"],
                                "hasgroups": True, "_claim_names": {"groups": "remoto"}}
    assert identidade.expira_em == datetime.fromtimestamp(c.claims["exp"], UTC)
    assert "token" not in identidade.__dict__ and "papel" not in identidade.__dict__
    assert c.id_token not in repr(identidade) and "access-token-privado" not in repr(identidade)
    token_request = c.requests[1]
    assert token_request.method == "POST" and not token_request.url.query
    corpo = parse_qs(token_request.content.decode())
    assert corpo["code"] == ["codigo-privado"] and corpo["code_verifier"] == [c.contexto.code_verifier]
    assert corpo["grant_type"] == ["authorization_code"]
    assert corpo["redirect_uri"] == [CALLBACK]
    if metodo == "client_secret_post":
        assert corpo["client_secret"] == [c.material.segredo]
    else:
        assert token_request.headers["authorization"].startswith("Basic ")
        assert "client_secret" not in corpo
    assert [r.url.path for r in c.requests] == ["/tenant/.well-known/openid-configuration", "/token", "/jwks"]


@pytest.mark.parametrize("alteracao", [
    {"issuer": "https://idp.exemplo.invalid/outro"}, {"response_types_supported": ["id_token"]},
    {"grant_types_supported": ["client_credentials"]}, {"response_modes_supported": ["form_post"]},
    {"token_endpoint_auth_methods_supported": ["private_key_jwt"]},
    {"code_challenge_methods_supported": ["plain"]}, {"code_challenge_methods_supported": None},
    {"id_token_signing_alg_values_supported": ["HS256"]},
    {"token_endpoint": "https://intruso.invalid/token"},
    {"jwks_uri": "http://idp.exemplo.invalid/jwks"},
    {"authorization_endpoint": "https://nome:senha@idp.exemplo.invalid/authorize"},
])
def test_discovery_incompativel_ou_endpoint_nao_autorizado_e_recusado(rsa_chaves, alteracao):
    c = Cenario(rsa_chaves)
    c.metadata.update(alteracao)
    with pytest.raises(fluxo.FalhaOidc):
        c.descobrir()
    assert len(c.requests) == 1


def test_userinfo_anunciado_fora_da_allowlist_nao_e_consultado_nem_retido(rsa_chaves):
    c = Cenario(rsa_chaves)
    c.metadata["userinfo_endpoint"] = "https://intruso.invalid/userinfo"
    descoberta = c.descobrir()
    assert not hasattr(descoberta, "userinfo_endpoint")
    assert c.concluir(descoberta).subject == "pessoa-oidc"
    assert [str(r.url) for r in c.requests] == [
        "https://idp.exemplo.invalid/tenant/.well-known/openid-configuration",
        "https://idp.exemplo.invalid/token",
        "https://idp.exemplo.invalid/jwks",
    ]


@pytest.mark.parametrize("metodo", ["client_secret_post", "client_secret_basic"])
def test_discovery_nao_exige_algoritmos_de_metodos_anunciados_nao_utilizados(rsa_chaves, metodo):
    c = Cenario(rsa_chaves, config=replace(_config(), metodo_autenticacao=metodo))
    c.metadata["token_endpoint_auth_methods_supported"] += [
        "private_key_jwt", "self_signed_tls_client_auth",
    ]
    # O documento real do Entra omite esta lista. Nosso cliente usa segredo;
    # nenhum requisito de autenticacao por chave privada e assumido.
    assert "token_endpoint_auth_signing_alg_values_supported" not in c.metadata
    assert c.concluir().subject == "pessoa-oidc"


def test_generic_sem_pkce_nao_herda_excecao_entra(rsa_chaves):
    for issuer in ("https://idp.exemplo.invalid/tenant", "https://login.microsoftonline.com/common",
                   "https://login.microsoftonline.com/organizations/v2.0"):
        c = Cenario(rsa_chaves, config=_config(issuer))
        c.metadata.pop("code_challenge_methods_supported")
        with pytest.raises(fluxo.FalhaOidc, match="S256"):
            c.descobrir()


def test_entra_tenant_exato_aceita_ausencia_mas_nao_negacao_de_pkce(rsa_chaves):
    config = _config("https://login.microsoftonline.com/12345678-1234-1234-1234-123456789abc/v2.0")
    c = Cenario(rsa_chaves, config=config)
    c.metadata.pop("code_challenge_methods_supported")
    c.metadata.pop("grant_types_supported")
    assert c.descobrir().pkce_origem == "perfil_entra"
    c.metadata["code_challenge_methods_supported"] = ["plain"]
    with pytest.raises(fluxo.FalhaOidc):
        c.descobrir()


@pytest.mark.parametrize("claims", [
    {"iss": None}, {"sub": None}, {"aud": None}, {"exp": None}, {"iat": None}, {"nonce": None},
    {"iss": "https://idp.exemplo.invalid/tenant/"}, {"sub": 123}, {"sub": ""},
    {"aud": "outro-client"}, {"aud": ["outro-client"]}, {"aud": ["farol-client", "outro-client"]},
    {"azp": "intruso"}, {"azp": ""}, {"nonce": "incorreto"},
    {"nonce": "incorreto", "nonce_supported": False}, {"exp": True}, {"iat": False},
    {"exp": 1}, {"iat": 9999999999}, {"nbf": 9999999999}, {"at_hash": "incorreto"},
])
def test_token_assinado_ainda_exige_claims_validos(rsa_chaves, claims):
    c = Cenario(rsa_chaves, claims=claims)
    with pytest.raises(fluxo.FalhaOidc) as exc:
        c.concluir()
    assert c.id_token not in str(exc.value)
    assert c.material.segredo not in str(exc.value)


def test_varias_audiencias_exigem_azp_cliente_e_at_hash_e_validado(rsa_chaves):
    at_hash = base64.urlsafe_b64encode(sha256(b"access-token-privado").digest()[:16]).decode().rstrip("=")
    c = Cenario(rsa_chaves, claims={"aud": ["farol-client", "outro-client"], "azp": "farol-client", "at_hash": at_hash})
    assert c.concluir().subject == "pessoa-oidc"


def test_assinatura_errada_e_algoritmo_diferente_nao_sao_aceitos(rsa_chaves):
    c = Cenario(rsa_chaves)
    outra = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for token in (pyjwt.encode(c.claims, outra, algorithm="RS256", headers={"kid": "rsa-teste"}),
                  pyjwt.encode(c.claims, "segredo-hmac-do-teste-com-mais-de-32-bytes", algorithm="HS256"),
                  pyjwt.encode(c.claims, None, algorithm="none")):
        c.token["id_token"] = token
        with pytest.raises(fluxo.FalhaOidc):
            c.concluir()


@pytest.mark.parametrize("status", [302, 400, 401, 500])
def test_status_http_nao_aceita_token_nem_segue_redirect(rsa_chaves, status):
    c = Cenario(rsa_chaves)
    c.token_status = status
    with pytest.raises(fluxo.FalhaOidc):
        c.concluir()
    assert [r.url.path for r in c.requests] == ["/tenant/.well-known/openid-configuration", "/token"]


@pytest.mark.parametrize("alteracao", [
    {"id_token": None}, {"access_token": None}, {"token_type": "MAC"}, {"token_type": 123},
    {"error": "invalid_grant", "error_description": "segredo-nao-publicavel codigo-privado"},
])
def test_erros_do_provedor_ou_token_incompleto_nao_vazam_diagnostico(rsa_chaves, alteracao):
    c = Cenario(rsa_chaves, token_extra=alteracao)
    with pytest.raises(fluxo.FalhaOidc) as exc:
        c.concluir()
    assert "segredo-nao-publicavel" not in str(exc.value) and "codigo-privado" not in str(exc.value)


def test_revisao_callback_e_contexto_invalido_falham_antes_da_troca(rsa_chaves):
    c = Cenario(rsa_chaves)
    descoberta = c.descobrir()
    for contexto, desc, callback in (
        (replace(c.contexto, revisao_id=8), descoberta, CALLBACK),
        (c.contexto, replace(descoberta, configuracao=replace(c.config, client_id="outro")), CALLBACK),
        (replace(c.contexto, valida_ate=datetime.now(UTC) - timedelta(seconds=1)), descoberta, CALLBACK),
        (c.contexto, descoberta, "https://intruso.invalid/auth/callback"),
        (c.inicio, descoberta, CALLBACK),
    ):
        with pytest.raises(fluxo.FalhaOidc):
            fluxo.concluir_login(c.material, contexto, desc, codigo="codigo-privado", redirect_uri=callback,
                origem_publica=ORIGEM, criar_transporte=c.fabrica, validar_url=_guard)
    assert len(c.requests) == 1


def test_jwks_adulterado_e_header_remoto_nao_provocam_fetch_adicional(rsa_chaves):
    c = Cenario(rsa_chaves)
    c.token["id_token"] = pyjwt.encode(c.claims, rsa_chaves[0], algorithm="RS256",
        headers={"kid": "desconhecido", "jku": "https://intruso.invalid/jwks"})
    with pytest.raises(fluxo.FalhaOidc):
        c.concluir()
    assert all(r.url.host == "idp.exemplo.invalid" for r in c.requests)
    assert len(c.requests) == 3


def test_transporte_falha_sem_expor_segredos(rsa_chaves):
    c = Cenario(rsa_chaves)
    descoberta = c.descobrir()

    def falhar(request):
        raise httpx.ConnectError("corpo com codigo-privado e segredo-nao-publicavel", request=request)

    with pytest.raises(fluxo.FalhaOidc) as exc:
        fluxo.concluir_login(c.material, c.contexto, descoberta, codigo="codigo-privado", redirect_uri=CALLBACK,
            origem_publica=ORIGEM, criar_transporte=lambda: httpx.MockTransport(falhar), validar_url=_guard)
    assert "codigo-privado" not in str(exc.value) and "segredo-nao-publicavel" not in str(exc.value)


def test_documentos_grandes_ou_html_sao_recusados(rsa_chaves):
    c = Cenario(rsa_chaves)
    for resposta in (httpx.Response(200, text="<html>erro</html>", headers={"Content-Type": "text/html"}),
                     httpx.Response(200, content=json.dumps({"x": "a" * (1024 * 1024)}).encode(),
                                    headers={"Content-Type": "application/json"})):
        with pytest.raises(fluxo.FalhaOidc):
            fluxo.descobrir(c.config, revisao_id=7,
                criar_transporte=lambda resposta=resposta: httpx.MockTransport(lambda _: resposta), validar_url=_guard)


@pytest.mark.parametrize("jwks", [{"keys": []}, {"keys": None}, {"keys": [None]},
                                  {"keys": ["nao-e-jwk"]}, {"keys": [{}]},
                                  {"keys": [{"kty": "RSA", "n": 123, "e": "AQAB"}]}])
def test_jwks_malformado_nao_escapa_do_diagnostico_sanitizado(rsa_chaves, jwks):
    c = Cenario(rsa_chaves)
    c.jwks = jwks
    with pytest.raises(fluxo.FalhaOidc):
        c.concluir()


@pytest.mark.filterwarnings("ignore:The RSA key is 1024 bits long:jwt.warnings.InsecureKeyLengthWarning")
def test_rsa_menor_que_2048_bits_e_recusado(rsa_chaves):
    c = Cenario(rsa_chaves)
    privada = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    publica = pyjwt.algorithms.RSAAlgorithm.to_jwk(privada.public_key(), as_dict=True)
    c.jwks = {"keys": [{**publica, "kid": "rsa-teste"}]}
    c.token["id_token"] = pyjwt.encode(c.claims, privada, algorithm="RS256", headers={"kid": "rsa-teste"})
    with pytest.raises(fluxo.FalhaOidc):
        c.concluir()


@pytest.mark.parametrize("alteracao", [
    {"n": "A" * 1367}, {"e": "A" * 9}, {"e": "AQAAAAE"},  # 33 bits
    {"e": "AQ"}, {"e": "Ag"}, {"e": "AAE"}, {"n": "invalid="},
    {"d": "A" * 100000}, {"p": "AQAB"}, {"oth": []},
])
def test_parametros_rsa_invalidos_sao_recusados_antes_de_importar(rsa_chaves, monkeypatch, alteracao):
    c = Cenario(rsa_chaves)
    c.jwks["keys"][0].update(alteracao)

    def nao_importar(*args, **kwargs):
        raise AssertionError("O documento deve ser recusado antes de construir qualquer chave")

    monkeypatch.setattr(fluxo.KeySet, "import_key_set", nao_importar)
    with pytest.raises(fluxo.FalhaOidc):
        c.concluir()


def test_limite_rsa_8192_e_expoente_32_bits_aceita_parametros_publicos():
    # Somente numeros publicos sinteticos: nao gera primos nem uma chave privada.
    modulo = (1 << 8191) | 1
    n = base64.urlsafe_b64encode(modulo.to_bytes(1024, "big")).decode().rstrip("=")
    e = base64.urlsafe_b64encode((0xFFFFFFFF).to_bytes(4, "big")).decode().rstrip("=")
    chaves = fluxo._importar_chaves_publicas({"keys": [{"kty": "RSA", "n": n, "e": e}]})
    publica = chaves.keys[0].public_key
    assert publica.key_size == 8192 and publica.public_numbers().e == 0xFFFFFFFF


@pytest.mark.parametrize("corpo", [[], ["error"], None, "error", 123, True])
def test_token_endpoint_exige_objeto_json_antes_do_parser_authlib(rsa_chaves, corpo):
    c = Cenario(rsa_chaves)
    c.token = corpo
    with pytest.raises(fluxo.FalhaOidc) as exc:
        c.concluir()
    assert "codigo-privado" not in str(exc.value) and "segredo-nao-publicavel" not in str(exc.value)
    assert [r.url.path for r in c.requests] == ["/tenant/.well-known/openid-configuration", "/token"]


@pytest.mark.parametrize("campo", ["error", "token_type"])
@pytest.mark.parametrize("valor", [None, 123, True, [], {}])
def test_campo_de_erro_ou_tipo_nao_string_e_recusado_antes_do_parser(rsa_chaves, campo, valor):
    c = Cenario(rsa_chaves, token_extra={campo: valor, "error_description": {"interno": "codigo-privado"}})
    with pytest.raises(fluxo.FalhaOidc) as exc:
        c.concluir()
    assert "codigo-privado" not in str(exc.value) and "segredo-nao-publicavel" not in str(exc.value)
    assert [r.url.path for r in c.requests] == ["/tenant/.well-known/openid-configuration", "/token"]
