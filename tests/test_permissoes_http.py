"""CRUD e simulacao com grants SQL reais, identidade local e CAS."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from conftest import TEST_DB, _connect
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from govweb import acesso_repositorio as repo
from govweb import oidc_repositorio as oidc
from govweb.acesso_http import politica_de_snapshot
from govweb.db import cursor
from govweb.identidade import Usuario
from govweb.identidade_repositorio import registrar_identidade_verificada
from govweb.main import app
from govweb.seguranca import obter_usuario_atual

BASE = "/api/admin/permissoes"


def revisao():
    with cursor() as cur:
        return int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())


def pessoa():
    return registrar_identidade_verificada("https://acl-ui.invalid/" + uuid4().hex, "pessoa")


def conceder_local(pessoa_id, perfil="ADMINISTRADOR", tipo="GLOBAL", **kwargs):
    if perfil == "ADMINISTRADOR":
        # Arranjo privilegiado e explicito no banco descartavel; nao e concessao HTTP.
        with _connect(TEST_DB) as conn:
            cur = conn.cursor()
            aid = cur.execute(
                "INSERT web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo) "
                "OUTPUT INSERTED.AtribuicaoId VALUES(?,'ADMINISTRADOR','GLOBAL')", pessoa_id,
            ).fetchval()
            cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
        return {"AtribuicaoId": aid, "Revisao": revisao()}
    return repo.criar_atribuicao(
        perfil, tipo, pessoa_id=pessoa_id,
        ator=Usuario("Operacao de teste", "ADMIN", "operacao:teste"),
        revisao_esperada=revisao(), **kwargs,
    )


@pytest.fixture
def administrador(monkeypatch):
    admin = pessoa()
    conceder_local(admin)
    def identidade():
        return Usuario("Admin de teste", "ADMIN", "farol:" + admin, pessoa_id=admin,
                       politica=politica_de_snapshot(repo.carregar_politica(admin)))
    monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, identidade)
    with TestClient(app) as client:
        yield client, admin


def test_listas_admin_referencias_e_paginacao(administrador):
    client, _ = administrador
    for caminho in ("pessoas", "grupos", "atribuicoes", "vinculos-oidc"):
        r = client.get(f"{BASE}/{caminho}?tamanho=1")
        assert r.status_code == 200, r.text
        corpo = r.json()
        assert corpo["tamanho"] == 1 and len(corpo["itens"]) <= 1
        assert corpo["revisao"] == revisao()
    r = client.get(BASE + "/referencias")
    assert r.status_code == 200, r.text
    assert {p["codigo"] for p in r.json()["perfis"]} == {
        "LEITOR_CATALOGO", "OPERADOR_COLETAS", "CURADOR_PRIVACIDADE",
        "ANALISTA_ACESSOS", "GESTOR_FONTES", "EXPORTADOR",
        "USUARIO_CREDENCIAL", "ADMINISTRADOR", "ADMIN_ESCOPO",
    }
    assert r.json()["granular_disponivel"] is True
    assert {p["codigo"] for p in r.json()["perfis"] if "BANCO" in p["escopos"]} == {
        "LEITOR_CATALOGO", "CURADOR_PRIVACIDADE", "ANALISTA_ACESSOS",
        "EXPORTADOR", "ADMIN_ESCOPO",
    }
    assert not any(t in r.text for t in ("SegredoCifrado", "UsuarioSql", "password"))


def test_concessao_explica_acao_escopo_e_revogacao(administrador):
    client, _ = administrador
    alvo = pessoa()
    payload = {"pessoa_id": alvo, "perfil": "OPERADOR_COLETAS",
               "tipo_escopo": "AMBIENTE", "ambiente_sigla": "hmg", "revisao_esperada": revisao()}
    r = client.post(BASE + "/atribuicoes", json=payload)
    assert r.status_code == 201, r.text
    identificador = r.json()["id"]
    sim = {"pessoa_id": alvo, "acao": "operacao.coletar",
           "tipo_escopo": "AMBIENTE", "ambiente_sigla": "HMG"}
    permitido = client.post(BASE + "/simular", json=sim)
    assert permitido.status_code == 200, permitido.text
    assert permitido.json()["permitido"]
    assert permitido.json()["atribuicoes"][0]["id"] == identificador
    assert not client.post(BASE + "/simular", json={**sim, "ambiente_sigla": "PRD"}).json()["permitido"]
    r = client.post(f"{BASE}/atribuicoes/{identificador}/revogar", json={"revisao_esperada": revisao()})
    assert r.status_code == 200, r.text
    assert not client.post(BASE + "/simular", json=sim).json()["permitido"]


def test_cas_recusa_pagina_obsoleta_e_corpo_nao_concede_admin(administrador):
    client, _ = administrador
    versao = revisao()
    r = client.post(BASE + "/grupos", json={"nome": "Equipe", "revisao_esperada": versao})
    assert r.status_code == 201, r.text
    r = client.post(BASE + "/grupos", json={"nome": "Outra equipe", "revisao_esperada": versao})
    assert r.status_code == 409
    r = client.post(BASE + "/grupos", json={"nome": "Injetar", "revisao_esperada": revisao(), "papel": "ADMIN"})
    assert r.status_code == 422


def test_grupo_membro_vinculo_revogacao_sem_jit(administrador):
    client, _ = administrador
    alvo = pessoa()
    grupo = client.post(BASE + "/grupos", json={"nome": "Time de acesso", "revisao_esperada": revisao()})
    assert grupo.status_code == 201, grupo.text
    gid = grupo.json()["grupo_id"]
    r = client.put(f"{BASE}/grupos/{gid}/membros/{alvo}",
                   json={"ativo": True, "revisao_esperada": revisao()})
    assert r.status_code == 200, r.text
    r = client.get(f"{BASE}/grupos/{gid}/membros")
    assert r.status_code == 200, r.text
    assert r.json()["itens"][0]["pessoa_id"] == alvo
    r = client.post(BASE + "/vinculos-oidc", json={
        "grupo_id": gid, "issuer": "https://idp.invalid", "claim": "groups", "valor": "grupo-exato",
        "revisao_esperada": revisao(),
    })
    assert r.status_code == 201, r.text
    vid = r.json()["vinculo_id"]
    r = client.post(f"{BASE}/vinculos-oidc/{vid}/revogar", json={"revisao_esperada": revisao()})
    assert r.status_code == 200, r.text
    assert client.get(f"{BASE}/grupos/{gid}/membros").json()["total"] == 1


def test_simulacao_nao_aceita_prova_corporativa_do_navegador(administrador):
    client, admin = administrador
    sim = {"pessoa_id": admin, "acao": "admin.permissoes", "tipo_escopo": "GLOBAL"}
    r = client.post(BASE + "/simular", json={**sim, "claims": {"roles": ["admin"]}})
    assert r.status_code == 422
    r = client.post(BASE + "/simular", json=sim)
    assert r.status_code == 200 and r.json()["evidencia"] == "LOCAL"
    assert "Grupos corporativos" in r.json()["aviso"]


def test_ultimo_admin_nao_pode_ser_desativado(administrador):
    client, admin = administrador
    # A garantia se aplica a uma instalacao ativada. Provedor exclusivo deste
    # cenario elimina dependencia de anchors deixadas por outros testes.
    with _connect(TEST_DB) as conn:
        cur = conn.cursor()
        original = tuple(cur.execute(
            "SELECT Versao,RevisaoAtivaId,RevisaoCandidataId,GeracaoAtiva "
            "FROM sso.Configuracao WHERE ConfiguracaoId=1",
        ).fetchone())
        issuer = cur.execute("SELECT Issuer FROM web.IdentidadeExterna WHERE PessoaId=?", admin).fetchval()
        try:
            config = oidc.ConfiguracaoOidc("Provedor do teste", issuer, "farol")
            candidata = oidc.criar_revisao(
                config, "segredo-sintetico", chave=Fernet.generate_key(),
                versao_esperada=original[0], autor=Usuario("Operacao de teste", "ADMIN", "operacao:teste"),
            )
            cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=? WHERE ConfiguracaoId=1",
                        candidata["revisao_id"])
            anterior = revisao()
            r = client.put(f"{BASE}/pessoas/{admin}/estado",
                           json={"ativo": False, "revisao_esperada": anterior})
            assert r.status_code == 403, r.text
            assert r.json()["codigo"] == "PROPRIETARIO_NECESSARIO"
            assert repo.carregar_politica(admin).pessoa_ativa
            assert revisao() == anterior
        finally:
            cur.execute("UPDATE sso.Configuracao SET Versao=?,RevisaoAtivaId=?,"
                        "RevisaoCandidataId=?,GeracaoAtiva=? WHERE ConfiguracaoId=1", *original)


def test_leitor_nao_administra_mesmo_enviando_id_conhecido(monkeypatch):
    alvo = pessoa()
    conceder_local(alvo, "LEITOR_CATALOGO")
    user = Usuario("Leitor", "ADMIN", "farol:" + alvo, pessoa_id=alvo,
                   politica=politica_de_snapshot(repo.carregar_politica(alvo)))
    monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: user)
    with TestClient(app) as client:
        assert client.get(BASE + "/referencias").status_code == 403
        assert client.post(BASE + "/grupos", json={
            "nome": "Nao pode", "revisao_esperada": revisao(),
        }).status_code == 403


@pytest.mark.parametrize("mudanca", [
    {"tipo_escopo": "BANCO"},
    {"tipo_escopo": "FONTE", "fonte_id": 1, "ambiente_sigla": "HMG"},
    {"perfil": "ADMINISTRADOR", "tipo_escopo": "AMBIENTE", "ambiente_sigla": "HMG"},
    {"valida_ate": (datetime.now(UTC) - timedelta(days=1)).isoformat()},
    {"valida_ate": "2027-01-01T00:00:00"},
])
def test_concessao_invalida_nao_persiste(administrador, mudanca):
    client, _ = administrador
    anterior = revisao()
    corpo = {"pessoa_id": pessoa(), "perfil": "LEITOR_CATALOGO",
             "tipo_escopo": "GLOBAL", "revisao_esperada": anterior, **mudanca}
    r = client.post(BASE + "/atribuicoes", json=corpo)
    assert r.status_code == 422, r.text
    assert revisao() == anterior
