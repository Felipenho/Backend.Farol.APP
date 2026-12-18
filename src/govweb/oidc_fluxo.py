"""Cliente OIDC mantido, sem persistencia, rotas ou sessao de negocio (ADR-0045).

O repositorio consome state/vinculo ANTES de concluir_login. Este modulo troca
somente o codigo desse contexto e devolve identidade verificada, nunca tokens.
O transporte injetado aplica DNS/egress/TLS; URLs consultadas passam pelo validador.
JWKS aceita RSA publico de 2048 a 8192 bits, expoente impar de ate 32 bits.
"""
from __future__ import annotations

import math
import re
from base64 import b64decode, urlsafe_b64encode
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hmac import compare_digest
from urllib.parse import urlsplit

import httpx2 as httpx
from authlib.integrations.base_client import OAuthError
from authlib.integrations.httpx_client import OAuth2Client
from authlib.oauth2.client import OAuth2Client as ClienteProtocolo
from authlib.oidc.core import CodeIDToken
from authlib.oidc.discovery import OpenIDProviderMetadata
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from joserfc.jws import JWSRegistry

from .identidade_repositorio import texto_exato
from .oidc_rede import RedeOidcRecusada
from .oidc_repositorio import ConfiguracaoOidc, ContextoConsumido, InicioOidc, MaterialLogin

FabricaTransporte = Callable[[], httpx.BaseTransport]
ValidadorUrl = Callable[[str], object]
_LIMITE_JSON = 1024 * 1024
_ERROS = (ValueError, TypeError, KeyError, OverflowError, UnicodeError, OSError,
          httpx.HTTPError, OAuthError, JoseError, RedeOidcRecusada)


class FalhaOidc(RuntimeError):
    """Diagnostico estavel e sanitizado: sem corpo remoto, codigo ou credenciais."""


@dataclass(frozen=True)
class DescobertaOidc:
    revisao_id: int
    configuracao: ConfiguracaoOidc
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    pkce_origem: str


@dataclass(frozen=True)
class IdentidadeOidcVerificada:
    issuer: str
    subject: str
    rotulo: str | None
    expira_em: datetime
    claims: dict = field(repr=False)


def _https_limpo(valor: str):
    if (not isinstance(valor, str) or not valor or len(valor) > 4096
            or re.search(r"[\x00-\x20\x7f\\]", valor)):
        raise ValueError("URL invalida")
    partes = urlsplit(valor)
    if (partes.scheme != "https" or not partes.hostname or partes.username is not None
            or partes.password is not None or partes.query or partes.fragment or "#" in valor or "?" in valor
            or partes.port == 0):
        raise ValueError("URL HTTPS invalida")
    return partes


def _validar_endpoint(valor: str, validar_url: ValidadorUrl) -> None:
    _https_limpo(valor)
    validar_url(valor)


def _validar_callback(redirect_uri: str, origem_publica: str) -> None:
    origem, retorno = _https_limpo(origem_publica), _https_limpo(redirect_uri)
    if origem.path not in {"", "/"}:
        raise ValueError("Origem publica deve conter somente esquema, host e porta")
    if (origem.scheme, origem.hostname, origem.port or 443) != (
            retorno.scheme, retorno.hostname, retorno.port or 443):
        raise ValueError("Callback fora da origem publica confiavel")


def _resposta_json(response: httpx.Response) -> None:
    # Authlib parse_response_token nao rejeita todo status <500. Aplicar o
    # contrato HTTP antes de seu parser impede aceitar um ID token num 3xx/4xx.
    if response.status_code != 200:
        raise FalhaOidc("O provedor nao concluiu a requisicao OIDC")
    response.read()
    media = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if (len(response.content) > _LIMITE_JSON or not (media == "application/json" or media.endswith("+json"))):
        raise FalhaOidc("Resposta OIDC fora do formato ou limite aceito")
    dados = response.json()
    if (not isinstance(dados, dict)
            or ("token_type" in dados and not isinstance(dados["token_type"], str))):
        raise FalhaOidc("Documento OIDC fora do formato aceito")
    # Nao repassar diagnosticos remotos (nem valores inesperados) ao parser de
    # erros da biblioteca. Token e discovery exigem um objeto JSON de sucesso.
    if "error" in dados:
        raise FalhaOidc("O provedor nao concluiu a requisicao OIDC")


def _http_kwargs(criar_transporte: FabricaTransporte, validar_url: ValidadorUrl) -> dict:
    def validar_request(request):
        _validar_endpoint(str(request.url), validar_url)

    return {"transport": criar_transporte(), "trust_env": False, "follow_redirects": False,
            "timeout": httpx.Timeout(10, connect=5),
            "headers": {"Accept": "application/json", "Accept-Encoding": "identity"},
            "event_hooks": {"request": [validar_request], "response": [_resposta_json]}}


def _obter_json(url: str, criar_transporte: FabricaTransporte, validar_url: ValidadorUrl) -> dict:
    _validar_endpoint(url, validar_url)
    with httpx.Client(**_http_kwargs(criar_transporte, validar_url)) as client:
        dados = client.get(url).json()
    if not isinstance(dados, dict):
        raise ValueError("Documento OIDC deve ser um objeto")
    return dados


def _lista(metadata: dict, nome: str, padrao: tuple[str, ...] = ()) -> list[str]:
    valor = metadata.get(nome, list(padrao))
    if not isinstance(valor, list) or not all(isinstance(v, str) for v in valor):
        raise ValueError("Lista de capacidades OIDC invalida")
    return valor


def _entra_tenant_exato(issuer: str) -> bool:
    # O discovery Entra nao anuncia PKCE; o contrato oficial documenta S256.
    # Excecao restrita ao tenant UUID no endpoint v2.0 da nuvem publica.
    # https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow
    return bool(re.fullmatch(
        r"https://login\.microsoftonline\.com/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/v2\.0", issuer,
    ))


def descobrir(
    configuracao: ConfiguracaoOidc, *, revisao_id: int,
    criar_transporte: FabricaTransporte, validar_url: ValidadorUrl,
) -> DescobertaOidc:
    """Valida metadados e associa o resultado a configuracao/revisao imutaveis."""
    try:
        if type(revisao_id) is not int or revisao_id <= 0:
            raise ValueError("Revisao invalida")
        url = configuracao.issuer.rstrip("/") + "/.well-known/openid-configuration"
        metadata = _obter_json(url, criar_transporte, validar_url)
        if metadata.get("issuer") != configuracao.issuer:
            raise ValueError("Issuer de discovery divergente")
        if "code" not in _lista(metadata, "response_types_supported"):
            raise ValueError("Authorization Code nao suportado")
        if "authorization_code" not in _lista(metadata, "grant_types_supported", ("authorization_code", "implicit")):
            raise ValueError("Authorization Code nao suportado")
        if "query" not in _lista(metadata, "response_modes_supported", ("query", "fragment")):
            raise ValueError("Callback query nao suportado")
        if configuracao.metodo_autenticacao not in _lista(
                metadata, "token_endpoint_auth_methods_supported", ("client_secret_basic",)):
            raise ValueError("Metodo de autenticacao do cliente nao suportado")
        # Validar o perfil que efetivamente usamos, sem impor requisitos de
        # private_key_jwt/TLS-client-auth apenas anunciados pelo provedor.
        # Entra anuncia private_key_jwt sem a lista de algoritmos correspondente;
        # isso nao torna client_secret_post/basic incompatíveis. A capacidade
        # configurada foi conferida no documento original imediatamente acima.
        perfil_metadata = dict(metadata)
        perfil_metadata["token_endpoint_auth_methods_supported"] = [configuracao.metodo_autenticacao]
        OpenIDProviderMetadata(perfil_metadata).validate()
        if "RS256" not in _lista(metadata, "id_token_signing_alg_values_supported"):
            raise ValueError("RS256 nao suportado")
        if "code_challenge_methods_supported" in metadata:
            if "S256" not in _lista(metadata, "code_challenge_methods_supported"):
                raise ValueError("PKCE S256 nao suportado")
            pkce_origem = "discovery"
        elif _entra_tenant_exato(configuracao.issuer):
            pkce_origem = "perfil_entra"
        else:
            raise FalhaOidc("O provedor precisa anunciar suporte a PKCE S256 no discovery")
        endpoints = {}
        for nome in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            endpoint = metadata[nome]
            _validar_endpoint(endpoint, validar_url)
            endpoints[nome] = endpoint
        # Este perfil extrai identidade somente do ID token validado. UserInfo
        # anunciado nao e consultado nem retido como destino aprovado. Exigi-lo
        # na allowlist bloquearia, por exemplo, Entra com UserInfo no Graph sem
        # haver chamada a esse servico. Qualquer suporte futuro exige validar o
        # endpoint no proprio fluxo antes de abrir conexao.
        return DescobertaOidc(revisao_id, configuracao, **endpoints, pkce_origem=pkce_origem)
    except _ERROS:
        raise FalhaOidc("Configuracao ou descoberta OIDC incompativel") from None


def _coerencia(material: MaterialLogin, contexto: InicioOidc | ContextoConsumido, descoberta: DescobertaOidc):
    if (material.revisao_id != contexto.revisao_id or material.revisao_id != descoberta.revisao_id
            or material.configuracao != descoberta.configuracao):
        raise ValueError("Revisao de login divergente")
    if (contexto.finalidade not in {"LOGIN", "TESTE"} or contexto.valida_ate.tzinfo is None
            or contexto.valida_ate <= datetime.now(UTC)):
        raise ValueError("Contexto de login vencido")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", contexto.nonce):
        raise ValueError("Nonce invalido")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", contexto.code_verifier):
        raise ValueError("Verificador PKCE invalido")


def criar_url_login(
    material: MaterialLogin, inicio: InicioOidc, descoberta: DescobertaOidc, *,
    redirect_uri: str, origem_publica: str, validar_url: ValidadorUrl,
) -> str:
    try:
        _coerencia(material, inicio, descoberta)
        _validar_callback(redirect_uri, origem_publica)
        _validar_endpoint(descoberta.authorization_endpoint, validar_url)
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", inicio.state):
            raise ValueError("State invalido")
        # Cliente puramente de protocolo: gerar a URL nao abre conexao HTTP.
        client = ClienteProtocolo(None, client_id=material.configuracao.client_id,
                                  scope=" ".join(material.configuracao.scopes),
                                  redirect_uri=redirect_uri, code_challenge_method="S256")
        url, state = client.create_authorization_url(descoberta.authorization_endpoint,
            state=inicio.state, code_verifier=inicio.code_verifier, nonce=inicio.nonce,
            response_type="code", response_mode="query")
        if state != inicio.state:
            raise ValueError("State do protocolo divergente")
        return url
    except _ERROS:
        raise FalhaOidc("Nao foi possivel iniciar o login OIDC") from None


def _numeric_date(claims: dict, nome: str) -> float:
    valor = claims.get(nome)
    if type(valor) not in {int, float} or not math.isfinite(valor):
        raise ValueError("Prazo do ID token invalido")
    return valor


def _inteiro_jwk(valor: str, limite_caracteres: int) -> int:
    # Base64urlUInt usa representacao minima, sem padding ou octeto zero inicial.
    # Limitar antes de decodificar/importar impede trabalho criptografico enorme.
    if (not isinstance(valor, str) or not 1 <= len(valor) <= limite_caracteres
            or not re.fullmatch(r"[A-Za-z0-9_-]+", valor)):
        raise ValueError("Inteiro JWK fora do perfil")
    dados = b64decode(valor + "=" * (-len(valor) % 4), altchars=b"-_", validate=True)
    if (not dados or dados[0] == 0
            or urlsafe_b64encode(dados).decode("ascii").rstrip("=") != valor):
        raise ValueError("Inteiro JWK nao canonico")
    return int.from_bytes(dados, "big")


def _importar_chaves_publicas(jwks: dict) -> KeySet:
    if (not isinstance(jwks.get("keys"), list) or not 1 <= len(jwks["keys"]) <= 100
            or not all(isinstance(chave, dict) for chave in jwks["keys"])):
        raise ValueError("JWKS fora do perfil")
    for chave in jwks["keys"]:
        if chave.get("kty") != "RSA":
            continue
        if {"d", "p", "q", "dp", "dq", "qi", "oth"}.intersection(chave):
            raise ValueError("JWKS exige somente parametros RSA publicos")
        modulo = _inteiro_jwk(chave.get("n"), 1366)
        expoente = _inteiro_jwk(chave.get("e"), 8)
        if not 2048 <= modulo.bit_length() <= 8192 or not 3 <= expoente <= 0xFFFFFFFF or expoente % 2 == 0:
            raise ValueError("Parametros RSA fora do perfil")
    return KeySet.import_key_set(jwks)


def _identidade_validada(
    token: dict, jwks: dict, material: MaterialLogin, contexto: ContextoConsumido,
) -> IdentidadeOidcVerificada:
    id_token = token.get("id_token")
    access_token = token.get("access_token")
    tipo_token = token.get("token_type")
    if (not isinstance(id_token, str) or not id_token or len(id_token) > 131072
            or not isinstance(access_token, str) or not access_token or len(access_token) > 262144
            or not isinstance(tipo_token, str) or tipo_token.lower() != "bearer"):
        raise ValueError("Resposta de Authorization Code incompleta")
    chaves = _importar_chaves_publicas(jwks)
    verificado = jwt.decode(id_token, chaves, registry=JWSRegistry(algorithms=["RS256"]))
    claims = verificado.claims
    agora = datetime.now(UTC).timestamp()
    expira, emitido = _numeric_date(claims, "exp"), _numeric_date(claims, "iat")
    if expira <= agora or emitido > agora + 60 or expira <= emitido:
        raise ValueError("ID token fora do prazo")
    issuer = texto_exato(claims.get("iss"), 2048, "issuer")
    subject = texto_exato(claims.get("sub"), 255, "subject")
    nonce = claims.get("nonce")
    if (issuer != material.configuracao.issuer or not isinstance(nonce, str)
            or not compare_digest(nonce, contexto.nonce)):
        raise ValueError("Issuer ou nonce divergente")
    # CodeIDToken valida aud/azp, nonce, tempos, amr e at_hash quando presente.
    # O prazo exp acima nao admite a tolerancia usada somente para clock skew.
    validador = CodeIDToken(claims, verificado.header,
        {"iss": {"essential": True, "value": material.configuracao.issuer},
         "aud": {"essential": True, "value": material.configuracao.client_id}},
        {"client_id": material.configuracao.client_id, "nonce": contexto.nonce, "access_token": access_token})
    validador.validate(now=agora, leeway=60)
    audiencia = claims.get("aud")
    if isinstance(audiencia, list):
        if (not audiencia or not all(isinstance(a, str) for a in audiencia)
                or material.configuracao.client_id not in audiencia):
            raise ValueError("Audience invalido")
        if len(audiencia) > 1 and claims.get("azp") != material.configuracao.client_id:
            raise ValueError("Authorized party invalida")
    elif audiencia != material.configuracao.client_id:
        raise ValueError("Audience invalido")
    if "azp" in claims and claims["azp"] != material.configuracao.client_id:
        raise ValueError("Authorized party invalida")
    rotulo = None
    for campo in ("name", "preferred_username", "email"):
        valor = claims.get(campo)
        if isinstance(valor, str) and valor.strip():
            try:
                rotulo = texto_exato(valor.strip(), 256, "rotulo")
                break
            except ValueError:
                continue
    # Preservar os marcadores, sem URLs de _claim_sources. A persistencia retira
    # grupos incompletos; removendo so o marcador criariamos direitos indevidos.
    relevantes = {k: claims[k] for k in ("groups", "roles", "hasgroups", "_claim_names", "tid", "oid") if k in claims}
    return IdentidadeOidcVerificada(issuer, subject, rotulo, datetime.fromtimestamp(expira, UTC), relevantes)


def concluir_login(
    material: MaterialLogin, contexto: ContextoConsumido, descoberta: DescobertaOidc, *,
    codigo: str, redirect_uri: str, origem_publica: str,
    criar_transporte: FabricaTransporte, validar_url: ValidadorUrl,
) -> IdentidadeOidcVerificada:
    """Troca POST unica; nunca reenvia codigo automaticamente nem segue redirects."""
    try:
        if not isinstance(contexto, ContextoConsumido):
            raise ValueError("Contexto consumido obrigatorio")
        _coerencia(material, contexto, descoberta)
        _validar_callback(redirect_uri, origem_publica)
        if not isinstance(codigo, str) or not codigo or len(codigo) > 16384 or any(ord(c) < 32 for c in codigo):
            raise ValueError("Codigo de autorizacao invalido")
        _validar_endpoint(descoberta.token_endpoint, validar_url)
        with OAuth2Client(client_id=material.configuracao.client_id, client_secret=material.segredo,
                token_endpoint_auth_method=material.configuracao.metodo_autenticacao,
                redirect_uri=redirect_uri, code_challenge_method="S256",
                **_http_kwargs(criar_transporte, validar_url)) as client:
            token = client.fetch_token(descoberta.token_endpoint, grant_type="authorization_code", method="POST",
                                       code=codigo, code_verifier=contexto.code_verifier)
        jwks = _obter_json(descoberta.jwks_uri, criar_transporte, validar_url)
        return _identidade_validada(token, jwks, material, contexto)
    except _ERROS:
        raise FalhaOidc("Nao foi possivel validar o login OIDC") from None
