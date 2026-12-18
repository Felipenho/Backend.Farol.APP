"""A marca publica e informativa: nao divulga nem seleciona configuracao OIDC."""
import json
from contextlib import contextmanager
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from govweb import local_repositorio as repo
from govweb.oidc_repositorio import ConfiguracaoOidc


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Projecao publica sem SQL; todos os dados desta suite sao sinteticos."""
    yield


def _config(issuer):
    return json.dumps(asdict(ConfiguracaoOidc("Provedor interno", issuer, "client-privado")))


@pytest.mark.parametrize("host", ["login.microsoftonline.com", "login.microsoftonline.us", "login.chinacloudapi.cn"])
def test_marca_microsoft_apenas_em_hosts_oficiais_https(host):
    assert repo._provedor_publico(_config(f"https://{host}/tenant/v2.0")) == "microsoft"


@pytest.mark.parametrize("issuer", [
    "https://sso.example/realms/farol", "https://login.microsoftonline.com.example/tenant/v2.0",
    "https://sub.login.microsoftonline.com/tenant/v2.0", "https://login.microsoftonline.com:444/tenant/v2.0",
    "http://login.microsoftonline.com/tenant/v2.0", "https://user@login.microsoftonline.com/tenant/v2.0",
    "https://login.microsoftonline.com/tenant/v2.0?extra=1", "https://login.microsoftonline.com/tenant/v2.0#extra",
])
def test_marca_generica_na_ausencia_de_issuer_microsoft_valido(issuer):
    config = json.loads(_config("https://sso.example/realms/farol"))
    config["issuer"] = issuer
    assert repo._provedor_publico(json.dumps(config)) == "oidc"


@pytest.mark.parametrize("valor", [None, "", "{", "null", "[]", "{}", '{"issuer": "https://login.microsoftonline.com/tenant/v2.0"}'])
def test_configuracao_ausente_ou_invalida_nao_impede_apresentacao_generica(valor):
    assert repo._provedor_publico(valor) == "oidc"


@pytest.mark.parametrize("ativo", [False, True])
def test_estado_so_devolve_flags_e_marca_da_revisao_ativa(monkeypatch, ativo):
    class Cursor:
        def execute(self, sql):
            if "authlocal.Instalacao" in sql:
                self.row = SimpleNamespace(ProvisionadaEm="data")
            else:
                assert "SegredoCifrado" not in sql
                assert "RevisaoCandidataId" not in sql
                self.row = SimpleNamespace(RevisaoAtivaId=1 if ativo else None,
                    ConfiguracaoJson=_config("https://login.microsoftonline.com/tenant/v2.0") if ativo else None)
            return self

        def fetchone(self):
            return self.row

    @contextmanager
    def cursor():
        yield Cursor()

    monkeypatch.setattr(repo, "get_settings", lambda: SimpleNamespace(local_auth_key=SimpleNamespace(get_secret_value=lambda: "presente")))
    monkeypatch.setattr(repo, "chave_local", lambda: "presente")
    monkeypatch.setattr(repo, "cursor", cursor)
    assert repo.estado() == {"disponivel": True, "configurado": True, "sso_ativo": ativo,
                             "provedor": "microsoft" if ativo else "oidc"}


def test_canal_local_indisponivel_nao_consulta_configuracao(monkeypatch):
    monkeypatch.setattr(repo, "get_settings", lambda: SimpleNamespace(local_auth_key=SimpleNamespace(get_secret_value=lambda: "")))
    assert repo.estado() == {"disponivel": False, "configurado": False, "sso_ativo": False, "provedor": "oidc"}
