"""Chaves independentes durante a rotacao de credenciais; sem acesso ao banco."""
import secrets

import pytest
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from pydantic import ValidationError

from govweb import crypto, local_repositorio
from govweb.config import Settings


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Contratos criptograficos/configuracao sem SQL."""
    yield


def _config(rotacao):
    return dict(
        auth_mode="oidc", public_origin="https://farol.exemplo.invalid",
        cred_key=rotacao, sso_key=Fernet.generate_key().decode(),
        local_auth_key=Fernet.generate_key().decode(), bff_key=secrets.token_urlsafe(48),
        sso_allowed_hosts=("idp.exemplo.invalid",),
    )


@pytest.mark.parametrize("campo", ["sso_key", "bff_key"])
@pytest.mark.parametrize("posicao", [0, 1])
@pytest.mark.parametrize("espacos", [False, True])
def test_sso_bff_nao_reutilizam_nenhum_membro_da_rotacao(campo, posicao, espacos):
    chaves = [Fernet.generate_key().decode() for _ in range(2)]
    rotacao = (" , " if espacos else ",").join(chaves)
    config = _config(rotacao)
    config[campo] = chaves[posicao]
    with pytest.raises(ValidationError) as erro:
        Settings(**config)
    for chave in chaves:
        assert chave not in str(erro.value)


@pytest.mark.parametrize("posicao", [0, 1])
@pytest.mark.parametrize("espacos", [False, True])
def test_reuso_local_em_keyring_desabilita_so_local(monkeypatch, posicao, espacos):
    chaves = [Fernet.generate_key().decode() for _ in range(2)]
    config = _config((" , " if espacos else ",").join(chaves))
    config["local_auth_key"] = chaves[posicao]
    settings = Settings(**config)
    assert settings.auth_mode == "oidc"
    monkeypatch.setattr(local_repositorio, "get_settings", lambda: settings)
    monkeypatch.setattr(local_repositorio, "cursor", lambda: pytest.fail("Gate deve recusar antes do SQL"))
    with pytest.raises(local_repositorio.AcessoLocalInvalido, match="exclusiva"):
        local_repositorio.chave_local()
    assert local_repositorio.estado() == {"disponivel": False, "configurado": False, "sso_ativo": False, "provedor": "oidc"}


def test_rotacao_normal_preserva_chaves_de_autenticacao_e_cifra_na_primeira(monkeypatch):
    nova, antiga = [Fernet.generate_key() for _ in range(2)]
    config = _config(nova.decode() + " , " + antiga.decode())
    settings = Settings(**config)
    monkeypatch.setattr(local_repositorio, "get_settings", lambda: settings)
    monkeypatch.setattr(crypto, "get_settings", lambda: settings)
    assert local_repositorio.chave_local() == config["local_auth_key"]
    assert settings.sso_key.get_secret_value() == config["sso_key"]
    anterior = Fernet(antiga).encrypt(b"credencial-anterior-sintetica")
    atual = crypto.cifrar_segredo("credencial-nova-sintetica")
    assert Fernet(nova).decrypt(atual) == b"credencial-nova-sintetica"
    with pytest.raises(InvalidToken):
        Fernet(antiga).decrypt(atual)
    assert MultiFernet([Fernet(nova), Fernet(antiga)]).decrypt(anterior) == b"credencial-anterior-sintetica"
