"""Homologacao opt-in contra Keycloak HTTPS real, sem mock de OIDC/rede/TLS."""
from __future__ import annotations

import json
import logging
import os
import ssl
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import conftest
import httpx2 as httpx
import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from test_local_repositorio import SENHA
from test_local_repositorio import local as local

from govweb import acesso_operacional, config
from govweb import oidc_repositorio as repo
from govweb.db import cursor
from govweb.identidade import Usuario
from govweb.main import app

pytestmark = pytest.mark.skipif(not os.environ.get("GOVWEB_TEST_KEYCLOAK_CONFIG"),
                                reason="requer IdP HTTPS real descartavel explicito")


class Formulario(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("id") == "kc-form-login":
            self.action = attrs.get("action")


def autenticar_no_idp(url, dados, conta, ca, *, bruto=False):
    # Esta parte representa o navegador, inclusive cookies do IdP.
    contexto = ssl.create_default_context(cafile=ca)
    with httpx.Client(verify=contexto, follow_redirects=False, trust_env=False, timeout=30) as browser:
        pagina = browser.get(url)
        assert pagina.status_code == 200, "IdP nao apresentou formulario"
        parser = Formulario()
        parser.feed(pagina.text)
        assert parser.action and parser.action.startswith(dados["issuer"]), "Formulario fora do IdP"
        resultado = browser.post(parser.action, data={"username": conta, "password": dados["password"]})
        assert resultado.status_code in {302, 303}, "Login do IdP nao concluiu"
        retorno = resultado.headers["location"]
        assert retorno.startswith(dados["origin"] + "/auth/oidc/")
        params = parse_qs(urlsplit(retorno).query)
        assert len(params.get("code", [])) == 1 and len(params.get("state", [])) == 1
        return retorno if bruto else (params["code"][0], params["state"][0])


def _acl():
    with conftest._connect(conftest.TEST_DB) as conn:
        return int(conn.cursor().execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())


@pytest.mark.usefixtures("admissao_oidc_isolada")
def test_keycloak_real_login_politica_teste_ativacao_e_logout(monkeypatch, local):
    # A infraestrutura usa SA somente para criar o banco/fixtures. Toda a
    # jornada operacional abaixo deve usar o principal restrito do produto.
    with cursor() as cur:
        principal = cur.execute(
            "SELECT ORIGINAL_LOGIN(),IS_SRVROLEMEMBER('sysadmin'),IS_ROLEMEMBER('db_owner'),"
            "HAS_PERMS_BY_NAME('ctrl.ExecucaoColeta','OBJECT','SELECT')",
        ).fetchone()
        assert principal[0] == conftest.GOVWEB_LOGIN
        assert principal[1] == principal[2] == principal[3] == 0
    for nome in ("httpx", "httpx2", "httpcore", "httpcore2"):
        logging.getLogger(nome).setLevel(logging.WARNING)
    dados = json.loads(Path(os.environ["GOVWEB_TEST_KEYCLOAK_CONFIG"]).read_text())
    ca = os.environ["GOVWEB_TEST_KEYCLOAK_CA"]
    chave = Fernet.generate_key().decode()
    canal = repo.gerar_token()
    valores = {"GOVWEB_AUTH_MODE": "oidc", "GOVWEB_SSO_KEY": chave, "GOVWEB_BFF_KEY": canal,
               "GOVWEB_PUBLIC_ORIGIN": dados["origin"],
               "GOVWEB_SSO_ALLOWED_HOSTS": '["farol-oidc-idp"]', "GOVWEB_SSO_ALLOWED_PORTS": "[8443]",
               "GOVWEB_SSO_PRIVATE_NETWORKS": os.environ["GOVWEB_TEST_KEYCLOAK_NETWORKS"],
               "GOVWEB_SSO_CA_FILE": ca}
    for nome, valor in valores.items():
        monkeypatch.setenv(nome, valor)
    config.get_settings.cache_clear()
    try:
        client = TestClient(app)
        base_headers = {"X-Farol-BFF-Key": canal, "X-Farol-Origin": dados["origin"]}
        # Proprietario sintetico pela mesma jornada HTTP de instalacao: senha,
        # codigo do operador e TOTP. Nenhuma autorizacao e substituida por mock.
        vinculo_local = repo.gerar_token()
        r = client.post("/internal/local/instalacao/iniciar", headers=base_headers, json={
            "codigo_instalacao": local.codigo, "senha": SENHA, "metodo": "totp", "vinculo": vinculo_local,
        })
        assert r.status_code == 200, r.json().get("detail")
        inicio_local = r.json()
        r = client.post("/internal/local/instalacao/concluir", headers=base_headers, json={
            "transacao": inicio_local["transacao"], "vinculo": vinculo_local,
            "codigo_totp": pyotp.TOTP(inicio_local["totp_segredo"]).now(), "confirmacao_perda": True,
        })
        assert r.status_code == 200, r.json().get("detail")
        proprietario = base_headers | {"X-Farol-Session": r.json()["session_token"],
                                      "X-Farol-CSRF": r.json()["csrf_token"]}
        cfg = repo.ConfiguracaoOidc("Keycloak real", dados["issuer"], "farol")
        autor = Usuario("Operador de homologacao", "ADMIN", "operacional:" + uuid4().hex)
        revisao = repo.criar_revisao(cfg, dados["client_secret"], chave=chave,
                                    autor=autor, versao_esperada=repo.ler_configuracao()["versao"])
        urls = []
        args = SimpleNamespace(revisao=revisao["revisao_id"], versao_esperada=revisao["versao"],
                               operador="Operador homologacao", motivo="Teste controlado com IdP real",
                               conceder_admin=True)
        resultado = acesso_operacional.testar_e_ativar(
            args, apresentar=lambda mensagem: urls.append(mensagem) if mensagem.startswith("https://") else None,
            receber_retorno=lambda: autenticar_no_idp(urls[-1], dados, "administrador", ca, bruto=True),
        )
        pessoa = resultado["pessoa_id"]
        assert resultado["autorizacao_execucao"] == "OBRIGATORIA"
        with conftest._connect(conftest.TEST_DB) as conn:
            assert conn.cursor().execute(
                "SELECT COUNT(*) FROM web.AtribuicaoAcesso a "
                "JOIN web.Pessoa p ON p.PessoaId=a.PessoaId "
                "WHERE a.PessoaId=? AND p.Ativa=1 AND a.GrupoId IS NULL "
                "AND a.Perfil='ADMINISTRADOR' AND a.TipoEscopo='GLOBAL' "
                "AND a.RevogadaEm IS NULL AND a.ValidaAte IS NULL "
                "AND EXISTS(SELECT 1 FROM web.IdentidadeExterna i "
                "WHERE i.PessoaId=p.PessoaId AND i.Issuer=?)", pessoa, dados["issuer"],
            ).fetchval() == 1
        def login(conta, finalidade="LOGIN", headers=None):
            binding = repo.gerar_token()
            h = headers or base_headers
            r = client.post("/internal/oidc/iniciar", headers=h,
                            json={"vinculo": binding, "finalidade": finalidade})
            assert r.status_code == 200, r.json().get("detail")
            codigo, state = autenticar_no_idp(r.json()["authorization_url"], dados, conta, ca)
            corpo = {"vinculo": binding, "finalidade": finalidade, "code": codigo, "state": state}
            r = client.post("/internal/oidc/callback", headers=base_headers, json=corpo)
            assert r.status_code == 200, r.json().get("detail")
            assert client.post("/internal/oidc/callback", headers=base_headers, json=corpo).status_code == 400
            if finalidade == "TESTE":
                assert r.json() == {"finalidade": "TESTE", "concluido": True}
                return None
            return base_headers | {"X-Farol-Session": r.json()["session_token"], "X-Farol-CSRF": r.json()["csrf_token"]}

        admin = login("administrador")
        sessao_admin = client.get("/internal/oidc/sessao", headers=admin)
        assert sessao_admin.status_code == 200 and "admin.sso" in sessao_admin.json()["capacidades"]
        leitor = login("leitor")
        sessao_leitor = client.get("/internal/oidc/sessao", headers=leitor)
        assert sessao_leitor.status_code == 200 and sessao_leitor.json()["capacidades"] == []
        assert client.get("/api/admin/permissoes/pessoas", headers=leitor).status_code == 403
        # Concessao real pela API; aparece na proxima requisicao, sem novo login.
        r = client.post("/api/admin/permissoes/atribuicoes", headers=admin, json={
            "revisao_esperada": _acl(), "pessoa_id": sessao_leitor.json()["user"]["pessoaId"],
            "perfil": "LEITOR_CATALOGO", "tipo_escopo": "AMBIENTE", "ambiente_sigla": "HMG",
        })
        assert r.status_code == 201, r.json().get("detail")
        assert client.get("/internal/oidc/sessao", headers=leitor).json()["capacidades"] == ["catalogo.ler"]
        # Preparar/testar novo rascunho nao interrompe as sessoes ativas.
        r = client.post("/api/admin/sso/revisoes", headers=admin, json={
            "versao_esperada": repo.ler_configuracao()["versao"], "nome": "Keycloak revalidado",
            "issuer": dados["issuer"], "client_id": "farol", "segredo": dados["client_secret"],
        })
        assert r.status_code == 201, r.json().get("detail")
        candidata = r.json()
        login("administrador", "TESTE", admin)
        assert client.get("/internal/oidc/sessao", headers=leitor).status_code == 200
        r = client.get("/api/admin/sso", headers=admin)
        assert r.json()["teste"]["pessoa_id"] == pessoa and "prova_id" not in r.text
        r = client.post("/api/admin/sso/ativar", headers=admin, json={
            "revisao_id": candidata["revisao_id"], "versao_esperada": candidata["versao"], "revisao_acl": _acl(),
        })
        assert r.status_code == 403, r.json().get("detail")
        assert repo.ler_configuracao()["versao"] == candidata["versao"]
        assert client.get("/internal/oidc/sessao", headers=admin).status_code == 200
        assert client.get("/internal/oidc/sessao", headers=leitor).status_code == 200
        # A prova corporativa deve pertencer a sessao local que ativa o provedor.
        login("administrador", "TESTE", proprietario)
        r = client.get("/api/admin/sso", headers=proprietario)
        assert r.status_code == 200 and r.json()["teste"]["pessoa_id"] == pessoa
        r = client.post("/api/admin/sso/ativar", headers=proprietario, json={
            "revisao_id": candidata["revisao_id"], "versao_esperada": candidata["versao"], "revisao_acl": _acl(),
        })
        assert r.status_code == 200, r.json().get("detail")
        assert client.get("/internal/oidc/sessao", headers=leitor).status_code == 401
        assert client.get("/internal/oidc/sessao", headers=admin).status_code == 401
        admin = login("administrador")
        assert client.post("/internal/oidc/logout", headers=admin).status_code == 204
        assert client.get("/internal/oidc/sessao", headers=admin).status_code == 401
    finally:
        config.get_settings.cache_clear()
