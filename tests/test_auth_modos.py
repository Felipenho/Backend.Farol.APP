"""Modos de autenticacao explicitos; nenhum retorno ao login Entra legado."""
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from pydantic import ValidationError
from starlette.requests import Request

from govweb import acesso_repositorio, oidc_runtime, seguranca
from govweb.config import Settings
from govweb.identidade import Usuario, sujeito_dev


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Esta regressao nao consulta SQL nem cria o banco global da suite."""
    yield


def _request(headers):
    return Request({"type": "http", "method": "GET", "path": "/api/admin/usuarios",
                    "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]})


@pytest.mark.parametrize("modo", ["entra", "desconhecido", "", "OIDC", None])
def test_settings_recusam_modo_legado_ou_desconhecido(modo):
    with pytest.raises(ValidationError):
        Settings(auth_mode=modo)


def test_auth_mode_nao_tem_default_de_laboratorio(monkeypatch):
    monkeypatch.delenv("GOVWEB_AUTH_MODE", raising=False)
    with pytest.raises(ValidationError):
        Settings()
    assert Settings(auth_mode="dev").auth_mode == "dev"


@pytest.mark.parametrize("modo", ["entra", "desconhecido", "", None])
def test_objeto_sem_validacao_tambem_falha_fechado(monkeypatch, modo):
    monkeypatch.setattr(seguranca, "get_settings", lambda: SimpleNamespace(auth_mode=modo))
    monkeypatch.setattr(seguranca, "_jit_usuario", lambda _: pytest.fail("Nao pode haver JIT"))
    req = _request({"Authorization": "Bearer antigo", "X-Dev-Email": "admin@lab", "X-Dev-Papel": "ADMIN"})
    with pytest.raises(HTTPException) as erro:
        seguranca.obter_usuario_atual(req)
    assert erro.value.status_code == 503


@pytest.mark.parametrize("headers", [
    {"Authorization": "Bearer antigo"},
    {"X-Dev-Email": "admin@lab", "X-Dev-Papel": "ADMIN"},
    {"Authorization": "Bearer antigo", "X-Dev-Email": "admin@lab",
     "X-Dev-Papel": "ADMIN", "X-Farol-BFF-Key": "canal-sintetico-" + "x" * 43},
])
def test_oidc_nao_autentica_bearer_nem_headers_dev(monkeypatch, headers):
    settings = Settings(auth_mode="oidc", public_origin="https://farol.exemplo.invalid",
                        sso_key=Fernet.generate_key().decode(),
                        bff_key="canal-sintetico-" + "x" * 43,
                        sso_allowed_hosts=("idp.exemplo.invalid",))
    monkeypatch.setattr(seguranca, "get_settings", lambda: settings)
    monkeypatch.setattr(oidc_runtime, "get_settings", lambda: settings)
    monkeypatch.setattr(oidc_runtime, "leitura_snapshot", lambda: pytest.fail("Sessao ausente nao consulta SQL"))
    with pytest.raises(HTTPException) as erro:
        seguranca.obter_usuario_atual(_request(headers))
    assert erro.value.status_code == 401


def test_dev_explicito_exige_headers_e_nao_usa_bearer(monkeypatch):
    monkeypatch.setattr(seguranca, "get_settings", lambda: Settings(auth_mode="dev"))
    espelhados = []
    monkeypatch.setattr(seguranca, "_jit_usuario", espelhados.append)
    with pytest.raises(HTTPException) as erro:
        seguranca.obter_usuario_atual(_request({"Authorization": "Bearer antigo"}))
    assert erro.value.status_code == 401 and espelhados == []
    user = seguranca.obter_usuario_atual(_request({"X-Dev-Email": "viewer@lab"}))
    assert user.papel == "VIEWER" and user.sujeito_id == sujeito_dev("viewer@lab")
    assert espelhados == [user]


@pytest.mark.parametrize("modo", ["oidc", "entra", "desconhecido", "", None])
def test_mutacao_sem_politica_so_pode_usar_contrato_dev(monkeypatch, modo):
    monkeypatch.setattr("govweb.config.get_settings", lambda: SimpleNamespace(auth_mode=modo))
    usuario = Usuario("admin@lab", "ADMIN", sujeito_dev("admin@lab"))
    with pytest.raises(PermissionError, match="Identidade local"):
        acesso_repositorio.politica_ator_no_cursor(None, usuario)
