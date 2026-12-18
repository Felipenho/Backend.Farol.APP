"""Behavioral cryptography tests; no metastore or source connection is needed."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import cbor2
import pyotp
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from govweb.local_crypto import (
    criar_totp,
    gerar_autenticacao,
    gerar_registro,
    hash_senha,
    uri_totp,
    validar_senha,
    verificar_autenticacao,
    verificar_registro,
    verificar_senha,
    verificar_totp,
)

_ORIGIN = "https://farol.example"
_RP = "farol.example"
_SENHA = "guardar esta frase fora da conta corporativa"


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _client(kind: str, challenge: bytes, origin: str = _ORIGIN, **extras) -> bytes:
    return json.dumps({
        "type": kind, "challenge": _b64(challenge), "origin": origin,
        "crossOrigin": False, **extras,
    }, separators=(",", ":")).encode()


def _cose(private_key) -> bytes:
    numbers = private_key.public_key().public_numbers()
    return cbor2.dumps({
        1: 2, 3: -7, -1: 1,
        -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big"),
    })


def _registration(
    private_key, credential_id: bytes, challenge: bytes, *, flags: int = 0x45,
    rp: str = _RP, origin: str = _ORIGIN,
) -> dict:
    data = (
        hashlib.sha256(rp.encode()).digest() + bytes([flags]) + (0).to_bytes(4, "big")
        + bytes(16) + len(credential_id).to_bytes(2, "big") + credential_id + _cose(private_key)
    )
    return {
        "id": _b64(credential_id), "rawId": _b64(credential_id), "type": "public-key",
        "authenticatorAttachment": "cross-platform",
        "response": {
            "clientDataJSON": _b64(_client("webauthn.create", challenge, origin)),
            "attestationObject": _b64(cbor2.dumps({"fmt": "none", "authData": data, "attStmt": {}})),
            "transports": ["usb"],
        },
        "clientExtensionResults": {},
    }


def _authentication(
    private_key, credential_id: bytes, challenge: bytes, *, count: int = 1,
    flags: int = 0x05, rp: str = _RP, origin: str = _ORIGIN,
    kind: str = "webauthn.get", cross_origin: bool = False,
) -> dict:
    client = _client(kind, challenge, origin, crossOrigin=cross_origin)
    data = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + count.to_bytes(4, "big")
    signature = private_key.sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
    return {
        "id": _b64(credential_id), "rawId": _b64(credential_id), "type": "public-key",
        "authenticatorAttachment": "cross-platform",
        "response": {
            "clientDataJSON": _b64(client), "authenticatorData": _b64(data),
            "signature": _b64(signature),
        },
        "clientExtensionResults": {},
    }


@pytest.fixture
def chave_registrada():
    key = ec.generate_private_key(ec.SECP256R1())
    credential_id = secrets.token_bytes(32)
    challenge = secrets.token_bytes(32)
    registration = _registration(key, credential_id, challenge)
    credential = verificar_registro(_ORIGIN, challenge, registration)
    return key, credential_id, credential


def test_senha_argon2id_pepper_aleatoriedade_e_senha_errada():
    pepper = Fernet.generate_key().decode()
    first = hash_senha(_SENHA, pepper)
    second = hash_senha(_SENHA, pepper)
    assert first != second
    assert first.startswith("$argon2id$v=19$m=65536,t=3,p=1$")
    assert verificar_senha(first, _SENHA, pepper)
    assert not verificar_senha(first, _SENHA + "x", pepper)
    assert not verificar_senha(first, _SENHA, Fernet.generate_key().decode())
    assert not verificar_senha(first, _SENHA, "chave inadequada")
    assert not verificar_senha("malformado", _SENHA, pepper)
    assert not verificar_senha(first.replace("m=65536", "m=1048576"), _SENHA, pepper)


@pytest.mark.parametrize("senha", ["", "curta", "a" * 20, "abc" * 10, "12345678901234567890", " " * 25, "x" * 129])
def test_senhas_obvias_e_limites(senha):
    with pytest.raises(ValueError):
        validar_senha(senha)


def test_senha_frase_sem_classes_preserva_espacos_unicode_e_final():
    pepper = Fernet.generate_key().decode()
    senha = "  três barcos encontram água no cais  "
    stored = hash_senha(senha, pepper)
    assert verificar_senha(stored, senha, pepper)
    assert not verificar_senha(stored, senha.strip(), pepper)
    assert not verificar_senha(stored, senha.replace("três", "tre\u0302s"), pepper)
    max_length = ("frase longa para este teste " * 4) + "a" * 16
    assert len(max_length) == 128
    stored = hash_senha(max_length, pepper)
    assert verificar_senha(stored, max_length, pepper)
    assert not verificar_senha(stored, max_length[:-1] + "b", pepper)
    assert not verificar_senha(stored, max_length + "b", pepper)


def test_chave_invalida_nao_produz_hash():
    with pytest.raises(ValueError):
        hash_senha(_SENHA, "chave inadequada")


def test_totp_secret_uri_e_codigo_real():
    secret = criar_totp()
    assert len(secret) == 32 and secret != criar_totp()
    uri = urlsplit(uri_totp(secret))
    assert uri.scheme == "otpauth" and uri.netloc == "totp"
    query = parse_qs(uri.query)
    assert query["secret"] == [secret] and query["issuer"] == ["Farol"]
    now = datetime(2026, 9, 13, 12, 0, 15, tzinfo=UTC)
    code = pyotp.TOTP(secret).at(now)
    step = verificar_totp(secret, code, agora=now, ultimo_passo=None)
    assert step == int(now.timestamp()) // 30
    assert verificar_totp(secret, code, agora=now, ultimo_passo=step) is None
    assert verificar_totp(secret, code, agora=now + timedelta(seconds=30), ultimo_passo=step) is None


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_totp_janela_limitada(offset):
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    now = datetime(2026, 9, 13, 12, 0, 15, tzinfo=UTC)
    code = pyotp.TOTP(secret).at(now + timedelta(seconds=30 * offset))
    assert verificar_totp(secret, code, agora=now, ultimo_passo=None) == int(now.timestamp()) // 30 + offset


@pytest.mark.parametrize("code", ["12345", "1234567", " 123456", "１２３４５６", "", "abcdef"])
def test_totp_formato_exato(code):
    assert verificar_totp(criar_totp(), code, agora=datetime.now(UTC), ultimo_passo=None) is None


def test_totp_fora_janela_e_timezone_obrigatorio():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    now = datetime(2026, 9, 13, 12, 0, 15, tzinfo=UTC)
    code = pyotp.TOTP(secret).at(now - timedelta(seconds=60))
    assert verificar_totp(secret, code, agora=now, ultimo_passo=None) is None
    assert verificar_totp("nao e base32!", "123456", agora=now, ultimo_passo=None) is None
    with pytest.raises(ValueError):
        verificar_totp(secret, code, agora=now.replace(tzinfo=None), ultimo_passo=None)


def test_webauthn_opcoes_exigem_uv_chave_externa_e_rp(chave_registrada):
    _, credential_id, credential = chave_registrada
    challenge = secrets.token_bytes(32)
    opts = gerar_registro(_ORIGIN, "pessoa-local", _b64(challenge))
    assert opts["rp"]["id"] == _RP and opts["challenge"] == _b64(challenge)
    assert opts["authenticatorSelection"]["userVerification"] == "required"
    assert opts["authenticatorSelection"]["authenticatorAttachment"] == "cross-platform"
    assert opts["attestation"] == "none"
    opts = gerar_autenticacao(_ORIGIN, credential, challenge)
    assert opts["userVerification"] == "required"
    assert opts["allowCredentials"][0]["id"] == _b64(credential_id)


@pytest.mark.parametrize("origin", ["http://localhost", "https://farol.example/", "https://user@farol.example", "https://farol.example?q=1", "https://farol.example#x", "https://farol.example:0", "https://farol.example:wrong"])
def test_webauthn_origem_exige_https_canonica(origin):
    with pytest.raises(ValueError):
        gerar_registro(origin, "pessoa-local", secrets.token_bytes(32))


def test_webauthn_challenge_curto_rejeitado():
    with pytest.raises(ValueError):
        gerar_registro(_ORIGIN, "pessoa-local", b"curto")


def test_webauthn_assinatura_real_e_contador_anti_replay(chave_registrada):
    key, credential_id, credential = chave_registrada
    challenge = secrets.token_bytes(32)
    response = _authentication(key, credential_id, challenge)
    updated = verificar_autenticacao(_ORIGIN, credential, challenge, response)
    assert updated["sign_count"] == 1
    assert updated["device_type"] == "single_device" and updated["backed_up"] is False
    assert credential["sign_count"] == 0
    with pytest.raises(ValueError):
        verificar_autenticacao(_ORIGIN, updated, challenge, response)


@pytest.mark.parametrize("change", ["challenge", "origin", "rp", "signature", "id", "rawId", "uv", "up", "backup", "synced", "type", "crossOrigin"])
def test_webauthn_recusa_prova_adulterada(chave_registrada, change):
    key, credential_id, credential = chave_registrada
    challenge = secrets.token_bytes(32)
    kwargs = {
        "origin": {"origin": "https://evil.example"},
        "rp": {"rp": "evil.example"},
        "uv": {"flags": 0x01},
        "up": {"flags": 0x04},
        "backup": {"flags": 0x0D},
        "synced": {"flags": 0x1D},
        "type": {"kind": "webauthn.create"},
        "crossOrigin": {"cross_origin": True},
    }.get(change, {})
    response = _authentication(key, credential_id, challenge, **kwargs)
    if change == "challenge":
        challenge = secrets.token_bytes(32)
    if change == "signature":
        response["response"]["signature"] = _b64(secrets.token_bytes(64))
    if change in {"id", "rawId"}:
        response[change] = _b64(secrets.token_bytes(32))
    with pytest.raises(ValueError):
        verificar_autenticacao(_ORIGIN, credential, challenge, response)


@pytest.mark.parametrize("change", ["challenge", "origin", "rp", "uv", "up", "backup", "synced"])
def test_webauthn_registro_recusa_contexto_invalido(change):
    key = ec.generate_private_key(ec.SECP256R1())
    credential_id = secrets.token_bytes(32)
    challenge = secrets.token_bytes(32)
    kwargs = {
        "origin": {"origin": "https://evil.example"},
        "rp": {"rp": "evil.example"},
        "uv": {"flags": 0x41},
        "up": {"flags": 0x44},
        "backup": {"flags": 0x4D},
        "synced": {"flags": 0x5D},
    }.get(change, {})
    response = _registration(key, credential_id, challenge, **kwargs)
    if change == "challenge":
        challenge = secrets.token_bytes(32)
    with pytest.raises(ValueError):
        verificar_registro(_ORIGIN, challenge, response)


def test_webauthn_sem_contador_requer_challenge_consumido_pela_rota(chave_registrada):
    key, credential_id, credential = chave_registrada
    challenge = secrets.token_bytes(32)
    response = _authentication(key, credential_id, challenge, count=0)
    # Chaves podem nao implementar contador. O challenge de uso unico continua
    # obrigatorio no chamador mesmo quando a biblioteca valida esta assinatura.
    assert verificar_autenticacao(_ORIGIN, credential, challenge, response)["sign_count"] == 0


def test_webauthn_malformado_erro_controlado(chave_registrada):
    _, _, credential = chave_registrada
    challenge = secrets.token_bytes(32)
    with pytest.raises(ValueError):
        verificar_registro(_ORIGIN, challenge, {})
    with pytest.raises(ValueError):
        verificar_autenticacao(_ORIGIN, credential, challenge, {})
    broken = copy.deepcopy(credential)
    broken["public_key"] = "?"
    with pytest.raises(ValueError):
        verificar_autenticacao(_ORIGIN, broken, challenge, {"id": broken["credential_id"]})
