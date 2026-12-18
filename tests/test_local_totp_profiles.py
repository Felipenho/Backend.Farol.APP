"""Perfis TOTP: vetores publicados independentes e compatibilidade do material."""
from __future__ import annotations

import base64
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest

from govweb import local_crypto as crypto

# RFC 6238 Appendix B: os seis digitos inferiores do vetor de oito digitos
# usam exatamente a mesma truncagem dinamica; apenas o modulo e diferente.
_VETORES = [
    (59, "94287082", "90693936"),
    (1111111109, "07081804", "25091201"),
    (1111111111, "14050471", "99943326"),
    (1234567890, "89005924", "93441116"),
    (2000000000, "69279037", "38618901"),
    (20000000000, "65353130", "47863826"),
]


@pytest.mark.parametrize("timestamp,sha1,sha512", _VETORES)
@pytest.mark.parametrize("algoritmo", ["SHA1", "SHA512"])
def test_vetores_rfc6238_e_replay(timestamp, sha1, sha512, algoritmo):
    raw = b"12345678901234567890" if algoritmo == "SHA1" else b"1234567890123456789012345678901234567890123456789012345678901234"
    secret = base64.b32encode(raw).decode().rstrip("=")
    expected = (sha1 if algoritmo == "SHA1" else sha512)[-6:]
    agora = datetime.fromtimestamp(timestamp, UTC)
    passo = crypto.verificar_totp(secret, expected, agora=agora, ultimo_passo=None, algoritmo=algoritmo)
    assert passo == timestamp // 30
    assert crypto.verificar_totp(secret, expected, agora=agora, ultimo_passo=passo, algoritmo=algoritmo) is None


@pytest.mark.parametrize("algoritmo,tamanho", [("SHA1", 20), ("SHA512", 64)])
def test_perfil_e_uri_preservam_parametros_e_entropia(algoritmo, tamanho):
    material = crypto.novo_material_totp(algoritmo)
    assert material["segredo"] != crypto.novo_material_totp(algoritmo)["segredo"]
    secret = material["segredo"]
    assert len(base64.b32decode(secret + "=" * (-len(secret) % 8))) == tamanho
    assert crypto.material_totp(material) == material
    assert crypto.parametros_totp(material) == {"algoritmo": algoritmo, "digitos": 6, "periodo": 30}
    uri = urlsplit(crypto.uri_totp(secret, algoritmo=algoritmo))
    assert uri.scheme == "otpauth" and uri.netloc == "totp"
    params = parse_qs(uri.query)
    assert params["secret"] == [secret]
    assert params.get("algorithm", ["SHA1"]) == [algoritmo]
    assert params.get("digits", ["6"]) == ["6"]
    assert params.get("period", ["30"]) == ["30"]


def test_legado_exato_continua_sha1_sem_reescrever_material():
    legado = {"segredo": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}
    assert crypto.parametros_totp(legado) == {"algoritmo": "SHA1", "digitos": 6, "periodo": 30}
    assert set(legado) == {"segredo"}
    assert crypto.novo_material_totp()["algoritmo"] == "SHA1"


@pytest.mark.parametrize("modificacao", [
    {"versao": 2}, {"versao": True}, {"versao": "1"}, {"algoritmo": "SHA256"},
    {"algoritmo": "sha512"}, {"algoritmo": None}, {"digitos": 8}, {"digitos": "6"},
    {"periodo": 60}, {"periodo": "30"}, {"extra": "nao permitido"},
    {"segredo": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"},
])
def test_perfil_invalido_nao_tenta_sha1(modificacao):
    material = crypto.novo_material_totp("SHA512")
    with pytest.raises(ValueError):
        crypto.material_totp(material | modificacao)


@pytest.mark.parametrize("material", [
    None, [], {}, {"segredo": "JBSWY3DPEHPK3PXP"},
    {"segredo": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "algoritmo": "SHA1"},
    {"segredo": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "versao": 1},
])
def test_legado_incompleto_ou_metadados_parciais_recusados(material):
    with pytest.raises(ValueError):
        crypto.material_totp(material)


def test_sha512_recusa_bits_nao_canonicos_no_ultimo_caractere():
    material = crypto.novo_material_totp("SHA512")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    secret = material["segredo"]
    # 103 simbolos representam 515 bits; os tres bits restantes devem ser zero.
    last = alphabet[alphabet.index(secret[-1]) | 1]
    with pytest.raises(ValueError):
        crypto.material_totp(material | {"segredo": secret[:-1] + last})


@pytest.mark.parametrize("algoritmo", ["SHA256", "md5", "sha1", "", None, 512])
def test_algoritmo_nao_suportado_recusado(algoritmo):
    with pytest.raises(ValueError):
        crypto.criar_totp(algoritmo)
