"""Cryptography for local emergency access; routes own transactions and attempts.

The caller consumes WebAuthn challenges once and persists TOTP steps/key counters
atomically with authentication. Pure verification cannot replace these controls.

Cross-platform requests and rejecting backup-eligible credentials favor external
keys. Without trusted attestation this does not certify hardware or manufacturer.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime
from urllib.parse import urlsplit

import pyotp
from argon2 import PasswordHasher, extract_parameters
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, type=Type.ID)
_PEPPER_NAMESPACE = b"farol/local/password-pepper/v1"
_OBVIAS = frozenset({
    "12345678901234567890", "01234567890123456789", "qwertyuiopasdfghjklzxcvbnm",
    "administradorlocalfarol", "senhadoadministradorlocal", "faroladministradorlocal",
})


def validar_senha(senha: str) -> None:
    """Frase longa, sem truncar, normalizar ou exigir classes artificiais.

    Exemplos e repeticoes constituem um bloqueio minimo, nao um inventario de
    senhas comprometidas. Nenhuma senha e enviada a servicos externos.
    """
    if not isinstance(senha, str) or not 20 <= len(senha) <= 128:
        raise ValueError("Use uma senha entre 20 e 128 caracteres.")
    simples = "".join(senha.casefold().split())
    repetida = not simples or any(
        simples == (simples[:n] * ((len(simples) // n) + 1))[:len(simples)]
        for n in range(1, min(8, len(simples) // 2) + 1)
    )
    if simples in _OBVIAS or repetida:
        raise ValueError("Escolha uma frase longa que nao seja obvia ou repetitiva.")


def _pepper(chave: str) -> bytes:
    # Raiz Fernet independente de OIDC/credenciais; namespace separa o pepper
    # do uso de cifra com a mesma raiz de acesso local.
    try:
        if not isinstance(chave, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}=", chave):
            raise ValueError
        raiz = base64.b64decode(chave, altchars=b"-_", validate=True)
        if len(raiz) != 32:
            raise ValueError
    except (ValueError, TypeError) as exc:
        raise ValueError("Chave do acesso local invalida.") from exc
    return hmac.digest(raiz, _PEPPER_NAMESPACE, "sha256")


def _senha_com_pepper(senha: str, chave: str) -> bytes:
    return hmac.digest(_pepper(chave), senha.encode("utf-8"), "sha256")


def hash_senha(senha: str, chave: str) -> str:
    validar_senha(senha)
    return _HASHER.hash(_senha_com_pepper(senha, chave))


def verificar_senha(hash: str, senha: str, chave: str) -> bool:
    if not isinstance(senha, str) or not 20 <= len(senha) <= 128:
        return False
    try:
        # Recusa parametros inesperados antes da alocacao de memoria Argon2.
        p = extract_parameters(hash)
        if (
            p.type != Type.ID or p.version != 19 or p.memory_cost != 65536
            or p.time_cost != 3 or p.parallelism != 1 or p.hash_len != 32 or p.salt_len != 16
        ):
            return False
        return _HASHER.verify(hash, _senha_com_pepper(senha, chave))
    except (InvalidHashError, VerificationError, TypeError, ValueError):
        return False


def algoritmo_totp(algoritmo: str):
    """Allowlist fechada: nao resolver nomes de hash vindos do cliente."""
    if algoritmo == "SHA1":
        return hashlib.sha1
    if algoritmo == "SHA512":
        return hashlib.sha512
    raise ValueError("Algoritmo do autenticador invalido.")


def criar_totp(algoritmo: str = "SHA1") -> str:
    digest = algoritmo_totp(algoritmo)
    return base64.b32encode(secrets.token_bytes(digest().digest_size)).decode("ascii").rstrip("=")


def material_totp(material: dict) -> dict:
    """Le somente o formato legado exato ou o perfil versionado completo.

    Metadados presentes e invalidos nunca significam fallback para SHA1.
    O segredo permanece no envelope cifrado de conta/desafio.
    """
    if not isinstance(material, dict):
        raise ValueError("Credencial do autenticador invalida.")
    if set(material) == {"segredo"}:
        perfil = {"versao": 1, "algoritmo": "SHA1", "digitos": 6, "periodo": 30, **material}
    elif set(material) == {"versao", "segredo", "algoritmo", "digitos", "periodo"}:
        perfil = dict(material)
        if (type(perfil["versao"]) is not int or perfil["versao"] != 1
                or type(perfil["digitos"]) is not int or perfil["digitos"] != 6
                or type(perfil["periodo"]) is not int or perfil["periodo"] != 30):
            raise ValueError("Perfil do autenticador invalido.")
    else:
        raise ValueError("Perfil do autenticador invalido.")
    digest = algoritmo_totp(perfil["algoritmo"])
    segredo = perfil["segredo"]
    if not isinstance(segredo, str) or not re.fullmatch(r"[A-Z2-7]{32,103}", segredo):
        raise ValueError("Segredo do autenticador invalido.")
    try:
        raw = base64.b32decode(segredo + "=" * (-len(segredo) % 8))
    except ValueError:
        raise ValueError("Segredo do autenticador invalido.") from None
    if (len(raw) != digest().digest_size
            or base64.b32encode(raw).decode("ascii").rstrip("=") != segredo):
        raise ValueError("Segredo do autenticador invalido.")
    return perfil


def novo_material_totp(algoritmo: str = "SHA1") -> dict:
    return material_totp({"versao": 1, "segredo": criar_totp(algoritmo),
                          "algoritmo": algoritmo, "digitos": 6, "periodo": 30})


def parametros_totp(material: dict) -> dict:
    perfil = material_totp(material)
    return {nome: perfil[nome] for nome in ("algoritmo", "digitos", "periodo")}


def uri_totp(secret: str, rotulo: str = "Administrador local", *, algoritmo: str = "SHA1") -> str:
    return pyotp.TOTP(secret, digits=6, interval=30, digest=algoritmo_totp(algoritmo)).provisioning_uri(
        name=rotulo, issuer_name="Farol",
    )


def verificar_totp(
    secret: str, codigo: str, *, agora: datetime, ultimo_passo: int | None,
    algoritmo: str = "SHA1",
) -> int | None:
    """Retorna o passo para compare-and-swap persistente, nunca o codigo."""
    digest = algoritmo_totp(algoritmo)
    if agora.tzinfo is None or agora.utcoffset() is None:
        raise ValueError("A verificacao TOTP exige horario com fuso explicito.")
    if not isinstance(codigo, str) or not re.fullmatch(r"[0-9]{6}", codigo):
        return None
    passo = int(agora.timestamp()) // 30
    totp = pyotp.TOTP(secret, digits=6, interval=30, digest=digest)
    try:
        if ultimo_passo is not None and hmac.compare_digest(totp.at(ultimo_passo * 30), codigo):
            return None
        # Maior passo primeiro reduz reuso em uma colisao entre janelas aceitas.
        for candidato in range(passo + 1, max(passo - 2, -1), -1):
            if ultimo_passo is not None and candidato <= ultimo_passo:
                continue
            if hmac.compare_digest(totp.at(candidato * 30), codigo):
                return candidato
    except (ValueError, TypeError):
        return None
    return None


def _b64(valor: bytes) -> str:
    return base64.urlsafe_b64encode(valor).rstrip(b"=").decode("ascii")


def _bytes(valor: str | bytes) -> bytes:
    if isinstance(valor, bytes):
        return valor
    if not isinstance(valor, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", valor):
        raise ValueError("Valor WebAuthn invalido.")
    return base64.b64decode(valor + "=" * (-len(valor) % 4), altchars=b"-_", validate=True)


def _challenge(challenge: str | bytes) -> bytes:
    valor = _bytes(challenge)
    if not 32 <= len(valor) <= 128:
        raise ValueError("Challenge WebAuthn invalido.")
    return valor


def _rp(origin: str) -> str:
    try:
        partes = urlsplit(origin)
        if (
            partes.scheme != "https" or not partes.hostname or partes.username or partes.password
            or partes.path or partes.query or partes.fragment or partes.port == 0
            or origin != f"https://{partes.netloc}" or partes.netloc != partes.netloc.lower()
            or any(c.isspace() for c in origin)
        ):
            raise ValueError
    except (TypeError, ValueError) as exc:
        raise ValueError("WebAuthn exige uma origem HTTPS canonica, sem caminho.") from exc
    return partes.hostname


def gerar_registro(origin: str, pessoa_id: str, challenge: str | bytes) -> dict:
    usuario = pessoa_id.encode("utf-8")
    if not 1 <= len(usuario) <= 64:
        raise ValueError("Identificador local invalido.")
    return json.loads(options_to_json(generate_registration_options(
        rp_id=_rp(origin), rp_name="Farol", user_id=usuario,
        user_name="administrador-local", user_display_name="Administrador local",
        challenge=_challenge(challenge), timeout=120000,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM,
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )))


def _dispositivo(device_type: CredentialDeviceType, backed_up: bool) -> None:
    if device_type != CredentialDeviceType.SINGLE_DEVICE or backed_up:
        raise ValueError("Use uma credencial de dispositivo unico, sem sincronizacao ou backup.")


def _cliente_mesma_origem(credential: dict) -> None:
    # A biblioteca verifica origin/challenge/assinatura, mas permite crossOrigin.
    # O acesso administrativo local nao participa de cerimonias em iframes.
    client = json.loads(_bytes(credential["response"]["clientDataJSON"]))
    if (
        not isinstance(client, dict) or client.get("crossOrigin", False) is not False
        or "topOrigin" in client
    ):
        raise ValueError("Cerimonia WebAuthn deve ocorrer na propria origem.")


def verificar_registro(origin: str, challenge: str | bytes, credential: dict) -> dict:
    try:
        _cliente_mesma_origem(credential)
        resultado = verify_registration_response(
            credential=credential, expected_challenge=_challenge(challenge),
            expected_rp_id=_rp(origin), expected_origin=origin,
            require_user_verification=True,
        )
    except (WebAuthnException, TypeError, ValueError, KeyError) as exc:
        raise ValueError("Nao foi possivel validar o registro da chave.") from exc
    _dispositivo(resultado.credential_device_type, resultado.credential_backed_up)
    return {
        "credential_id": _b64(resultado.credential_id),
        "public_key": _b64(resultado.credential_public_key),
        "sign_count": resultado.sign_count,
        "device_type": resultado.credential_device_type.value,
        "backed_up": False,
    }


def gerar_autenticacao(origin: str, credencial: dict, challenge: str | bytes) -> dict:
    return json.loads(options_to_json(generate_authentication_options(
        rp_id=_rp(origin), challenge=_challenge(challenge), timeout=120000,
        allow_credentials=[PublicKeyCredentialDescriptor(id=_bytes(credencial["credential_id"]))],
        user_verification=UserVerificationRequirement.REQUIRED,
    )))


def verificar_autenticacao(
    origin: str, credencial: dict, challenge: str | bytes, response: dict,
) -> dict:
    try:
        _cliente_mesma_origem(response)
        esperado = _bytes(credencial["credential_id"])
        if not hmac.compare_digest(_bytes(response["id"]), esperado):
            raise ValueError
        resultado = verify_authentication_response(
            credential=response, expected_challenge=_challenge(challenge),
            expected_rp_id=_rp(origin), expected_origin=origin,
            credential_public_key=_bytes(credencial["public_key"]),
            credential_current_sign_count=int(credencial["sign_count"]),
            require_user_verification=True,
        )
    except (WebAuthnException, TypeError, ValueError, KeyError) as exc:
        raise ValueError("Nao foi possivel validar a autenticacao da chave.") from exc
    _dispositivo(resultado.credential_device_type, resultado.credential_backed_up)
    return {
        **credencial, "sign_count": resultado.new_sign_count,
        "device_type": resultado.credential_device_type.value, "backed_up": False,
    }
