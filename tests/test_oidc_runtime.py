"""Runtime OIDC: SQL real descartavel, canal BFF, revogacao e contratos HTTP."""
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import conftest
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from test_local_mfa import _codigo, _criar
from test_local_repositorio import SENHA
from test_local_repositorio import local as local

from govweb import config, local_repositorio, oidc_fluxo, oidc_runtime
from govweb import oidc_repositorio as repo
from govweb.config import Settings
from govweb.identidade import Usuario
from govweb.identidade_repositorio import registrar_identidade_verificada
from govweb.main import app
from govweb.oidc_runtime import proteger_rota_oidc

pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")


def revisao_acl():
    with conftest._connect(conftest.TEST_DB) as conn:
        return conn.cursor().execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval()


def conceder(pessoa, perfil="ADMINISTRADOR", escopo="GLOBAL", ambiente=None):
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        ident = cur.execute(
            "INSERT INTO web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo,AmbienteSigla) "
            "OUTPUT INSERTED.AtribuicaoId VALUES(?,?,?,?)", pessoa, perfil, escopo, ambiente,
        ).fetchval()
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
        return ident


@pytest.fixture
def instalado(monkeypatch, local):
    conta = _criar(local, monkeypatch)
    chave = Fernet.generate_key().decode()
    issuer = "https://idp.exemplo.invalid/" + uuid4().hex
    autor = Usuario("operador-local", "ADMIN", "operacional:" + uuid4().hex)
    cfg = repo.ConfiguracaoOidc("OIDC de teste", issuer, "farol")
    rev = repo.criar_revisao(cfg, "segredo-sintetico", chave=chave,
                            versao_esperada=repo.ler_configuracao()["versao"], autor=autor)
    pessoa = registrar_identidade_verificada(issuer, "admin", "Admin corporativo")
    grant = conceder(pessoa)
    binding, iniciador = repo.gerar_token(), repo.gerar_token()
    tx = repo.criar_transacao(rev["revisao_id"], binding, chave=chave, finalidade="TESTE",
                             iniciador_sujeito_id=autor.sujeito_id, vinculo_iniciador=iniciador)
    contexto = repo.consumir_transacao(tx.state, binding, finalidade="TESTE", chave=chave)
    prova = repo.registrar_prova_teste(
        contexto, issuer=issuer, subject="admin", claims={},
        expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), revisao_acl=revisao_acl(), chave=chave,
    )
    repo.ativar_revisao(rev["revisao_id"], versao_esperada=rev["versao"], revisao_acl=revisao_acl(),
                       prova_id=prova["prova_id"], autor=autor, vinculo_iniciador=iniciador,
                       chave=chave, validar_administradores=lambda *args: None)
    envs = {"GOVWEB_AUTH_MODE": "oidc", "GOVWEB_SSO_KEY": chave, "GOVWEB_BFF_KEY": repo.gerar_token(),
            "GOVWEB_PUBLIC_ORIGIN": "https://farol.exemplo.invalid",
            "GOVWEB_SSO_ALLOWED_HOSTS": '["idp.exemplo.invalid"]'}
    for nome, valor in envs.items():
        monkeypatch.setenv(nome, valor)
    config.get_settings.cache_clear()

    # Ativar SSO encerra a sessão cotidiana; o proprietário entra de novo em contingência.
    vinculo_local = repo.gerar_token()
    inicio_local = local_repositorio.iniciar_login(SENHA, vinculo_local, "Validar configuração corporativa")
    sessao_local = local_repositorio.concluir_login(inicio_local["transacao"], vinculo_local,
        codigo_totp=_codigo(conta.segredo, conta.clock), credencial=None)
    conta.session_token, conta.csrf_token = sessao_local["session_token"], sessao_local["csrf_token"]

    def emitir(subject="admin", claims=None):
        registrar_identidade_verificada(issuer, subject, subject)
        binding = repo.gerar_token()
        tx = repo.criar_transacao(rev["revisao_id"], binding, chave=chave)
        contexto = repo.consumir_transacao(tx.state, binding, finalidade="LOGIN", chave=chave)
        return repo.emitir_sessao(
            contexto, issuer=issuer, subject=subject, claims=claims or {},
            expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), chave=chave,
        )

    sessao = emitir()
    headers = {"X-Farol-BFF-Key": envs["GOVWEB_BFF_KEY"], "X-Farol-Session": sessao.token,
               "X-Farol-CSRF": sessao.csrf, "X-Farol-Origin": envs["GOVWEB_PUBLIC_ORIGIN"]}
    with conftest._connect(conftest.TEST_DB) as conn:
        proprietario_pessoa = str(conn.cursor().execute("SELECT PessoaId FROM authlocal.Conta WHERE Id=1").fetchval()).lower()
    headers_proprietario = headers | {"X-Farol-Session": conta.session_token, "X-Farol-CSRF": conta.csrf_token}
    yield SimpleNamespace(client=TestClient(app), headers=headers, sessao=sessao, chave=chave,
                          pessoa=pessoa, grant=grant, cfg=cfg, rev=rev, emitir=emitir, autor=autor,
                          conta=conta, proprietario_pessoa=proprietario_pessoa, headers_proprietario=headers_proprietario)
    config.get_settings.cache_clear()


def test_settings_oidc_recusam_instalacao_incompleta():
    with pytest.raises(ValidationError):
        Settings(auth_mode="oidc")
    parametros = dict(auth_mode="oidc", public_origin="https://farol.exemplo.invalid",
                      sso_key=Fernet.generate_key().decode(), bff_key=repo.gerar_token(),
                      sso_allowed_hosts=("idp.exemplo.invalid",))
    assert Settings(**parametros).auth_mode == "oidc"
    for alteracao in ({"public_origin": "http://farol.exemplo.invalid"},
                      {"public_origin": "https://farol.exemplo.invalid/"},
                      {"public_origin": "https://farol.exemplo.invalid#"},
                      {"public_origin": "https://FAROL.exemplo.invalid"},
                      {"public_origin": "https://farol.exemplo.invalid:443"},
                      {"sso_allowed_hosts": ("*.example.org",)},
                      {"cred_key": parametros["sso_key"]},
                      {"bff_key": parametros["sso_key"]}):
        with pytest.raises(ValidationError):
            Settings(**(parametros | alteracao))


def test_sessao_publica_nao_vaza_provas_e_politica_muda_imediatamente(instalado):
    i = instalado
    r = i.client.get("/internal/oidc/sessao", headers=i.headers)
    assert r.status_code == 200, r.text
    assert r.json()["user"]["pessoaId"] == i.pessoa
    assert r.json()["modo"] == "oidc" and "admin.sso" in r.json()["capacidades"]
    assert r.headers["cache-control"] == "no-store"
    for segredo in (i.sessao.token, i.sessao.csrf, i.chave, "segredo-sintetico"):
        assert segredo not in r.text
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE web.AtribuicaoAcesso SET RevogadaEm=SYSUTCDATETIME() WHERE AtribuicaoId=?", i.grant)
        conn.cursor().execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    r = i.client.get("/internal/oidc/sessao", headers=i.headers)
    assert r.status_code == 200 and r.json()["capacidades"] == []
    assert i.client.get("/api/admin/sso", headers=i.headers).status_code == 403


@pytest.mark.parametrize("nome", ["X-Farol-BFF-Key", "X-Farol-Session", "X-Farol-CSRF", "X-Farol-Origin"])
def test_escrita_exige_canal_sessao_csrf_e_origem(instalado, nome):
    i = instalado
    headers = {k: v for k, v in i.headers.items() if k != nome}
    r = i.client.post("/internal/oidc/logout", headers=headers)
    assert r.status_code in {401, 403}
    assert repo.obter_sessao(i.sessao.token, chave=i.chave) is not None


def test_headers_duplicados_e_origem_parecida_recusados(instalado):
    i = instalado
    headers = list(i.headers.items()) + [("X-Farol-BFF-Key", i.headers["X-Farol-BFF-Key"])]
    assert i.client.get("/internal/oidc/sessao", headers=headers).status_code == 401
    for origem in ("https://farol.exemplo.invalid.evil.test", "null", "https://farol.exemplo.invalid/"):
        headers = i.headers | {"X-Farol-Origin": origem}
        assert i.client.post("/internal/oidc/logout", headers=headers).status_code == 403


def test_logout_rejeita_reuso_e_pessoa_inativa(instalado):
    i = instalado
    assert i.client.post("/internal/oidc/logout", headers=i.headers).status_code == 204
    assert i.client.get("/internal/oidc/sessao", headers=i.headers).status_code == 401
    nova = i.emitir()
    headers = i.headers | {"X-Farol-Session": nova.token, "X-Farol-CSRF": nova.csrf}
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE web.Pessoa SET Ativa=0 WHERE PessoaId=?", i.pessoa)
    assert i.client.get("/internal/oidc/sessao", headers=headers).status_code == 401


def test_manifesto_nega_handler_novo_mesmo_autenticado(instalado):
    from fastapi import Depends
    isolado = FastAPI(dependencies=[Depends(proteger_rota_oidc)])

    @isolado.get("/api/nova-superficie")
    def superficie():
        raise AssertionError("Handler sem politica nao pode executar")

    assert TestClient(isolado).get("/api/nova-superficie", headers=instalado.headers).status_code == 404
    assert instalado.client.get("/api/health").status_code == 200


def test_api_catalogo_exige_canal_e_nao_cai_em_claim_admin(instalado):
    i = instalado
    assert i.client.get("/api/fontes", headers={"X-Dev-Email": "fake", "X-Dev-Papel": "ADMIN"}).status_code == 401
    sem_grant = i.emitir(subject="novo-sem-grant", claims={"roles": ["admin"]})
    headers = i.headers | {"X-Farol-Session": sem_grant.token, "X-Farol-CSRF": sem_grant.csrf}
    r = i.client.get("/internal/oidc/sessao", headers=headers)
    assert r.status_code == 200 and r.json()["capacidades"] == []
    assert i.client.get("/api/admin/permissoes/pessoas", headers=headers).status_code == 403


def descoberta_falsa(cfg, revisao_id, **_):
    return oidc_fluxo.DescobertaOidc(revisao_id, cfg, cfg.issuer + "/authorize",
                                    cfg.issuer + "/token", cfg.issuer + "/jwks", "discovery")


def test_callback_consumido_antes_protocolo_nao_replay_e_cancelamento(instalado, monkeypatch):
    i = instalado
    monkeypatch.setattr(oidc_fluxo, "descobrir", descoberta_falsa)
    binding = repo.gerar_token()
    r = i.client.post("/internal/oidc/iniciar", headers=i.headers,
                      json={"finalidade": "LOGIN", "vinculo": binding})
    assert r.status_code == 200, r.text
    from urllib.parse import parse_qs, urlsplit
    state = parse_qs(urlsplit(r.json()["authorization_url"]).query)["state"][0]
    def falhar(*_, **__):
        raise oidc_fluxo.FalhaOidc("falha sanitizada")
    monkeypatch.setattr(oidc_fluxo, "concluir_login", falhar)
    dados = {"finalidade": "LOGIN", "vinculo": binding, "state": state, "code": "codigo-efemero"}
    assert i.client.post("/internal/oidc/callback", headers=i.headers, json=dados).status_code == 400
    with pytest.raises(repo.FluxoOidcInvalido):
        repo.consumir_transacao(state, binding, finalidade="LOGIN", chave=i.chave)
    binding = repo.gerar_token()
    tx = repo.criar_transacao(i.rev["revisao_id"], binding, chave=i.chave)
    dados = {"finalidade": "LOGIN", "vinculo": binding, "state": tx.state, "error": "access_denied"}
    assert i.client.post("/internal/oidc/callback", headers=i.headers, json=dados).status_code == 401
    assert i.client.post("/internal/oidc/callback", headers=i.headers, json=dados).status_code == 400


def test_login_jit_sem_grants_teste_sem_jit_prova_sem_id_publico(instalado, monkeypatch):
    i = instalado
    monkeypatch.setattr(oidc_fluxo, "descobrir", descoberta_falsa)
    desconhecido = "novo-" + uuid4().hex
    def validar(material, *_, **__):
        return oidc_fluxo.IdentidadeOidcVerificada(
            material.configuracao.issuer, desconhecido, "Pessoa nova",
            datetime.now(UTC) + timedelta(hours=1), {"roles": ["admin"]},
        )
    monkeypatch.setattr(oidc_fluxo, "concluir_login", validar)
    binding = repo.gerar_token()
    tx = repo.criar_transacao(i.rev["revisao_id"], binding, chave=i.chave)
    dados = {"finalidade": "LOGIN", "vinculo": binding, "state": tx.state, "code": "codigo"}
    r = i.client.post("/internal/oidc/callback", headers=i.headers, json=dados)
    assert r.status_code == 200, r.text
    assert set(r.json()) == {"finalidade", "session_token", "csrf_token", "valida_ate"}
    nova = r.json()
    r = i.client.get("/internal/oidc/sessao", headers=i.headers | {"X-Farol-Session": nova["session_token"]})
    assert r.status_code == 200 and r.json()["capacidades"] == []

    rev = repo.criar_revisao(i.cfg, "segredo", chave=i.chave, autor=i.autor,
                            versao_esperada=repo.ler_configuracao()["versao"])
    desconhecido = "teste-" + uuid4().hex
    binding = repo.gerar_token()
    tx = repo.criar_transacao(rev["revisao_id"], binding, chave=i.chave, finalidade="TESTE",
                             iniciador_sujeito_id="farol:" + i.proprietario_pessoa, vinculo_iniciador=i.conta.session_token)
    dados = {"finalidade": "TESTE", "vinculo": binding, "state": tx.state, "code": "codigo"}
    r = i.client.post("/internal/oidc/callback", headers=i.headers_proprietario, json=dados)
    assert r.status_code == 200 and r.json() == {"finalidade": "TESTE", "concluido": True}
    r = i.client.get("/api/admin/sso", headers=i.headers_proprietario)
    assert r.status_code == 200 and r.json()["teste"]["pessoa_id"] is None
    assert "prova_id" not in r.text and "segredo" not in r.text.replace("segredo_cadastrado", "")
    with conftest._connect(conftest.TEST_DB) as conn:
        assert conn.cursor().execute("SELECT COUNT(*) FROM web.IdentidadeExterna WHERE Subject=?", desconhecido).fetchval() == 0
    r = i.client.post("/api/admin/sso/ativar", headers=i.headers_proprietario,
                      json={"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
                            "revisao_acl": revisao_acl()})
    assert r.status_code == 403
    with conftest._connect(conftest.TEST_DB) as conn:
        assert conn.cursor().execute("SELECT COUNT(*) FROM web.IdentidadeExterna WHERE Subject=?", desconhecido).fetchval() == 0


def test_ativacao_revalida_admin_candidato_e_invalida_sessao(instalado, monkeypatch):
    i = instalado
    monkeypatch.setattr(oidc_fluxo, "descobrir", descoberta_falsa)
    r = i.client.post("/api/admin/sso/revisoes", headers=i.headers, json={
        "versao_esperada": repo.ler_configuracao()["versao"], "nome": "Novo provedor",
        "issuer": i.cfg.issuer, "client_id": i.cfg.client_id, "segredo": "segredo-candidato",
    })
    assert r.status_code == 201, r.text
    rev = r.json()
    binding = repo.gerar_token()
    tx = repo.criar_transacao(rev["revisao_id"], binding, chave=i.chave, finalidade="TESTE",
                             iniciador_sujeito_id="farol:" + i.proprietario_pessoa, vinculo_iniciador=i.conta.session_token)
    contexto = repo.consumir_transacao(tx.state, binding, finalidade="TESTE", chave=i.chave)
    repo.registrar_prova_teste(
        contexto, issuer=i.cfg.issuer, subject="admin", claims={},
        expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), revisao_acl=revisao_acl(), chave=i.chave,
    )
    r = i.client.post("/api/admin/sso/ativar", headers=i.headers_proprietario,
                      json={"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
                            "revisao_acl": revisao_acl()})
    assert r.status_code == 200, r.text
    assert i.client.get("/internal/oidc/sessao", headers=i.headers).status_code == 401


def test_prova_nao_pode_ser_ativada_por_outra_sessao_da_mesma_pessoa(instalado):
    i = instalado
    rev = repo.criar_revisao(i.cfg, "segredo", chave=i.chave, autor=i.autor,
                            versao_esperada=repo.ler_configuracao()["versao"])
    binding = repo.gerar_token()
    tx = repo.criar_transacao(rev["revisao_id"], binding, chave=i.chave, finalidade="TESTE",
                             iniciador_sujeito_id="farol:" + i.proprietario_pessoa, vinculo_iniciador=i.conta.session_token)
    contexto = repo.consumir_transacao(tx.state, binding, finalidade="TESTE", chave=i.chave)
    repo.registrar_prova_teste(contexto, issuer=i.cfg.issuer, subject="admin", claims={},
                              expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1),
                              revisao_acl=revisao_acl(), chave=i.chave)
    vinculo = repo.gerar_token()
    i.conta.clock.agora += timedelta(seconds=30)
    inicio = local_repositorio.iniciar_login(SENHA, vinculo, "Renovar a sessão local de teste")
    outra = local_repositorio.concluir_login(inicio["transacao"], vinculo,
                                              codigo_totp=_codigo(i.conta.segredo, i.conta.clock), credencial=None)
    headers = i.headers | {"X-Farol-Session": outra["session_token"], "X-Farol-CSRF": outra["csrf_token"]}
    assert i.client.get("/api/admin/sso", headers=headers).json()["teste"] is None
    r = i.client.post("/api/admin/sso/ativar", headers=headers,
                      json={"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
                            "revisao_acl": revisao_acl()})
    assert r.status_code == 409


def test_candidato_cadastrado_sem_admin_nao_ativa(instalado):
    i = instalado
    registrar_identidade_verificada(i.cfg.issuer, "leitor", "Leitor")
    rev = repo.criar_revisao(i.cfg, "segredo", chave=i.chave, autor=i.autor,
                            versao_esperada=repo.ler_configuracao()["versao"])
    binding = repo.gerar_token()
    tx = repo.criar_transacao(rev["revisao_id"], binding, chave=i.chave, finalidade="TESTE",
                             iniciador_sujeito_id="farol:" + i.proprietario_pessoa, vinculo_iniciador=i.conta.session_token)
    contexto = repo.consumir_transacao(tx.state, binding, finalidade="TESTE", chave=i.chave)
    repo.registrar_prova_teste(contexto, issuer=i.cfg.issuer, subject="leitor", claims={"roles": ["admin"]},
                              expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1),
                              revisao_acl=revisao_acl(), chave=i.chave)
    r = i.client.post("/api/admin/sso/ativar", headers=i.headers_proprietario,
                      json={"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
                            "revisao_acl": revisao_acl()})
    assert r.status_code == 403
    assert repo.ler_configuracao()["ativa"]["revisao_id"] == i.rev["revisao_id"]


def test_mapeamento_de_claim_reavaliado_sem_jit_de_concessao(instalado):
    i = instalado
    pessoa = registrar_identidade_verificada(i.cfg.issuer, "grupo-externo", "Pessoa de grupo")
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        grupo = cur.execute("INSERT INTO web.GrupoAcesso(Nome) OUTPUT INSERTED.GrupoId VALUES(?)",
                            "Grupo-" + uuid4().hex).fetchval()
        cur.execute("INSERT INTO web.VinculoGrupoOidc(GrupoId,Issuer,Claim,Valor) VALUES(?,?,'groups','catalogo')",
                    grupo, i.cfg.issuer)
        cur.execute("INSERT INTO web.AtribuicaoAcesso(GrupoId,Perfil,TipoEscopo,AmbienteSigla) "
                    "VALUES(?,'LEITOR_CATALOGO','AMBIENTE','HMG')", grupo)
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    sessao = i.emitir("grupo-externo", {"groups": ["catalogo"]})
    headers = i.headers | {"X-Farol-Session": sessao.token, "X-Farol-CSRF": sessao.csrf}
    r = i.client.get("/internal/oidc/sessao", headers=headers)
    assert r.status_code == 200 and r.json()["capacidades"] == ["catalogo.ler"]
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        assert cur.execute("SELECT COUNT(*) FROM web.MembroGrupo WHERE PessoaId=?", pessoa).fetchval() == 0
        assert cur.execute("SELECT COUNT(*) FROM web.AtribuicaoAcesso WHERE PessoaId=?", pessoa).fetchval() == 0
        cur.execute("UPDATE web.VinculoGrupoOidc SET Ativo=0 WHERE GrupoId=?", grupo)
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    r = i.client.get("/internal/oidc/sessao", headers=headers)
    assert r.status_code == 200 and r.json()["capacidades"] == []


def test_falha_metastore_nao_cai_em_papel_de_token(instalado, monkeypatch):
    i = instalado
    def falhar(*_, **__):
        raise RuntimeError("conteudo-interno-nao-publico")
    monkeypatch.setattr(oidc_runtime.acesso_repositorio, "carregar_politica_no_cursor", falhar)
    r = i.client.get("/api/fontes", headers=i.headers | {"X-Dev-Papel": "ADMIN"})
    assert r.status_code == 503 and "conteudo-interno-nao-publico" not in r.text


def test_transicao_oidc_nao_altera_autorizacao_operacional(instalado):
    from govweb.db import transacao
    with transacao() as cur:
        repo._bloquear_transicao_execucao(cur)
    assert repo.obter_sessao(instalado.sessao.token, chave=instalado.chave) is not None
    with conftest._connect(conftest.TEST_DB) as conn:
        assert conn.cursor().execute("SELECT OBJECT_ID('web.ModoAutorizacaoExecucao')").fetchval() is None


@pytest.mark.parametrize("com_ancora", [False, True], ids=["sem-ancora-recusa", "com-ancora-ativa"])
def test_novo_provedor_por_grupo_exige_ancora_permanente_sem_grant_jit(instalado, com_ancora):
    i = instalado
    issuer = "https://idp.exemplo.invalid/novo-" + uuid4().hex
    subject = "admin-candidato-" + uuid4().hex
    # O administrador do issuer anterior não é uma via de recuperação do candidato.
    # A âncora do novo issuer é independente da pessoa comprovada pelo grupo.
    ancora = None
    if com_ancora:
        ancora = registrar_identidade_verificada(issuer, "admin-permanente", "Admin permanente")
        conceder(ancora)
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        grupo = cur.execute("INSERT INTO web.GrupoAcesso(Nome) OUTPUT INSERTED.GrupoId VALUES(?)",
                            "Administracao-" + uuid4().hex).fetchval()
        cur.execute("INSERT INTO web.VinculoGrupoOidc(GrupoId,Issuer,Claim,Valor) "
                    "VALUES(?,?,'groups','administradores')", grupo, issuer)
        cur.execute("INSERT INTO web.AtribuicaoAcesso(GrupoId,Perfil,TipoEscopo) "
                    "VALUES(?,'ADMINISTRADOR','GLOBAL')", grupo)
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    cfg = repo.ConfiguracaoOidc("Provedor candidato", issuer, "farol")
    rev = repo.criar_revisao(cfg, "segredo", chave=i.chave, autor=i.autor,
                            versao_esperada=repo.ler_configuracao()["versao"])
    binding = repo.gerar_token()
    tx = repo.criar_transacao(rev["revisao_id"], binding, chave=i.chave, finalidade="TESTE",
                             iniciador_sujeito_id="farol:" + i.proprietario_pessoa, vinculo_iniciador=i.conta.session_token)
    contexto = repo.consumir_transacao(tx.state, binding, finalidade="TESTE", chave=i.chave)
    prova = repo.registrar_prova_teste(
        contexto, issuer=issuer, subject=subject, claims={"groups": ["administradores"]},
        expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), revisao_acl=revisao_acl(),
        chave=i.chave, rotulo="Administrador candidato",
    )
    assert prova["pessoa_id"] is None
    estado_anterior = repo.ler_configuracao()
    politica_anterior = revisao_acl()
    with conftest._connect(conftest.TEST_DB) as conn:
        pessoas_antes = conn.cursor().execute("SELECT COUNT(*) FROM web.Pessoa").fetchval()
    r = i.client.post("/api/admin/sso/ativar", headers=i.headers_proprietario,
                      json={"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
                            "revisao_acl": revisao_acl()})
    if not com_ancora:
        assert r.status_code == 409, r.text
        assert repo.ler_configuracao() == estado_anterior
        assert revisao_acl() == politica_anterior
        with conftest._connect(conftest.TEST_DB) as conn:
            cur = conn.cursor()
            assert cur.execute("SELECT COUNT(*) FROM web.Pessoa").fetchval() == pessoas_antes
            assert cur.execute(
                "SELECT COUNT(*) FROM web.IdentidadeExterna WHERE Issuer=? AND Subject=?",
                issuer, subject,
            ).fetchval() == 0
            assert cur.execute(
                "SELECT UtilizadaEm FROM sso.ProvaTeste WHERE ProvaId=?", prova["prova_id"],
            ).fetchval() is None
        assert i.client.get("/internal/oidc/sessao", headers=i.headers).status_code == 200
        return

    assert r.status_code == 200, r.text
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        pessoa = cur.execute("SELECT PessoaId FROM web.IdentidadeExterna WHERE Issuer=? AND Subject=?",
                             issuer, subject).fetchval()
        assert pessoa is not None and str(pessoa) != ancora
        assert cur.execute("SELECT COUNT(*) FROM web.AtribuicaoAcesso WHERE PessoaId=?", pessoa).fetchval() == 0
        assert cur.execute("SELECT COUNT(*) FROM web.MembroGrupo WHERE PessoaId=?", pessoa).fetchval() == 0
    assert i.client.get("/internal/oidc/sessao", headers=i.headers).status_code == 401


def test_sessao_informa_expiracao_sem_depender_de_revisao_ou_capacidades(instalado):
    i = instalado
    antes = i.client.get("/internal/oidc/sessao", headers=i.headers).json()
    assert antes["autorizacao_valida_ate"] is None
    expiracao = (datetime.now(UTC) + timedelta(minutes=10)).replace(microsecond=0)
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute(
            "INSERT INTO web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo,ValidaAte) "
            "VALUES(?,'ADMINISTRADOR','GLOBAL',?)", i.pessoa, expiracao,
        )
    depois = i.client.get("/internal/oidc/sessao", headers=i.headers).json()
    assert depois["revisao_politica"] == antes["revisao_politica"]
    assert depois["capacidades"] == antes["capacidades"]
    assert datetime.fromisoformat(depois["autorizacao_valida_ate"]) == expiracao
