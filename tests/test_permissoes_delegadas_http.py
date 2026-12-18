"""Contrato HTTP real da administracao delegada com SQL descartavel."""
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_delegacao_repositorio import (
    LEITURA,
    conceder,
    delegado,
    pessoa,
    revisao,
    usuario,
)
from test_delegacao_repositorio import (
    admin as admin,
)
from test_delegacao_repositorio import (
    geracoes as geracoes,
)

from govweb import contrato_acesso, rotas_permissoes
from govweb.autorizacao import LimitesDelegacao, Perfil

API = "/api/admin/permissoes"


@pytest.fixture
def cliente(monkeypatch):
    monkeypatch.setattr(contrato_acesso, "GRANULAR_PUBLICADO", True)
    app = FastAPI()
    app.include_router(rotas_permissoes.router, prefix="/api")

    def abrir(ator):
        app.dependency_overrides[rotas_permissoes.obter_usuario_atual] = lambda: usuario(ator.pessoa_id)
        return TestClient(app)

    return abrir


def test_gestor_de_banco_recebe_contexto_minimo_sem_fonte_irma(admin, geracoes, cliente):
    gestor, _ = delegado(admin, tipo="BANCO", recurso_banco_id=geracoes.atual, delegacao=LEITURA)
    with cliente(gestor) as c:
        r = c.get(API + "/referencias")
        assert r.status_code == 200, r.text
        refs = r.json()
        assert not refs["administracao_global"]
        assert refs["ambientes"] == [] and refs["credenciais"] == []
        assert len(refs["fontes"]) == 1 and refs["fontes"][0]["id"] == geracoes.a
        assert refs["fontes"][0]["gerenciavel"] is False
        assert refs["perfis"] == [{
            "codigo": "LEITOR_CATALOGO", "nome": "Leitor do catálogo",
            "acoes": ["catalogo.ler"], "escopos": ["BANCO"],
            "pode_conceder": True, "motivo_bloqueio": None,
        }]
        bancos = c.get(API + "/bancos", params={"fonte_id": geracoes.a}).json()
        assert bancos["total"] == 1 and bancos["itens"][0]["id"] == geracoes.atual
        assert c.get(API + "/bancos", params={"fonte_id": geracoes.b}).json()["total"] == 0


def test_concede_banco_na_api_e_rejeita_irmao_parentes_e_perfil(admin, geracoes, cliente):
    gestor, _ = delegado(admin, tipo="BANCO", recurso_banco_id=geracoes.atual, delegacao=LEITURA)
    alvo = pessoa()
    base = {"pessoa_id": alvo, "perfil": "LEITOR_CATALOGO", "tipo_escopo": "BANCO",
            "recurso_banco_id": geracoes.atual}
    with cliente(gestor) as c:
        r = c.post(API + "/atribuicoes", json={**base, "revisao_esperada": revisao()})
        assert r.status_code == 201, r.text
        id = r.json()["id"]
        for extra in ({"recurso_banco_id": geracoes.irmao}, {"perfil": "CURADOR_PRIVACIDADE"}):
            r = c.post(API + "/atribuicoes", json={**base, **extra, "revisao_esperada": revisao()})
            assert r.status_code == 403
        for extra in ({"fonte_id": geracoes.a}, {"ambiente_sigla": "HMG"},
                      {"ambiente_limite": "HMG"}, {"autoridade_id": 1}):
            r = c.post(API + "/atribuicoes", json={**base, **extra, "revisao_esperada": revisao()})
            assert r.status_code == 422
        r = c.post(f"{API}/atribuicoes/{id}/revogar", json={"revisao_esperada": revisao()})
        # O grant nomeado por um admin de banco sem limite de ambiente pode ser
        # revogado por essa mesma autoridade de banco.
        assert r.status_code == 200, r.text


def test_listagem_filtra_antes_de_total_paginacao_e_busca(admin, geracoes, cliente):
    gestor, _ = delegado(admin, tipo="BANCO", recurso_banco_id=geracoes.atual, delegacao=LEITURA)
    alvo = pessoa()
    visiveis = []
    for _ in range(3):
        visiveis.append(conceder(gestor, alvo, "LEITOR_CATALOGO", "BANCO",
                                recurso_banco_id=geracoes.atual)["AtribuicaoId"])
        conceder(admin, alvo, "LEITOR_CATALOGO", "BANCO", recurso_banco_id=geracoes.irmao)
    with cliente(gestor) as c:
        a = c.get(API + "/atribuicoes", params={"tamanho": 1, "pagina": 1})
        assert a.status_code == 200, a.text
        assert a.json()["total"] == 3 and a.json()["itens"][0]["id"] == visiveis[-1]
        b = c.get(API + "/atribuicoes", params={"tamanho": 1, "pagina": 2}).json()
        assert b["total"] == 3 and b["itens"][0]["id"] == visiveis[-2]
        assert a.json()["itens"][0]["pode_revogar"]


def test_delegado_nao_administra_pessoas_grupos_oidc_ou_diretorio_completo(admin, geracoes, cliente):
    gestor, _ = delegado(admin)
    with cliente(gestor) as c:
        for caminho in ("pessoas", "grupos", "vinculos-oidc"):
            assert c.get(API + "/" + caminho).status_code == 403
        assert c.post(API + "/grupos", json={"nome": "Indevido", "revisao_esperada": revisao()}).status_code == 403
        r = c.get(API + "/destinatarios", params={"tipo": "pessoa", "tamanho": 1})
        assert r.status_code == 200
        assert set(r.json()["itens"][0]) == {"pessoa_id", "rotulo"}
        assert c.put(API + "/pessoas/" + gestor.pessoa_id + "/estado",
                     json={"ativo": False, "revisao_esperada": revisao()}).status_code == 403


def test_simulacao_autoriza_apenas_alvo_e_nao_expoe_concessao_global(admin, geracoes, cliente):
    gestor, _ = delegado(admin, tipo="BANCO", recurso_banco_id=geracoes.atual)
    amplo = pessoa()
    conceder(admin, amplo, "LEITOR_CATALOGO", "GLOBAL")
    body = {"pessoa_id": amplo, "acao": "catalogo.ler", "tipo_escopo": "BANCO",
            "recurso_banco_id": geracoes.atual}
    with cliente(gestor) as c:
        r = c.post(API + "/simular", json=body)
        assert r.status_code == 200, r.text
        assert r.json()["permitido"] and r.json()["atribuicoes"] == []
        r = c.post(API + "/simular", json={**body, "recurso_banco_id": geracoes.irmao})
        assert r.status_code == 404


def test_delegacao_explicita_exige_perfis_e_preserva_prazo(admin, geracoes, cliente):
    prazo = datetime.now(UTC) + timedelta(hours=2)
    gestor, _ = delegado(admin, valida_ate=prazo)
    body = {"pessoa_id": pessoa(), "perfil": "ADMIN_ESCOPO", "tipo_escopo": "BANCO",
            "recurso_banco_id": geracoes.atual}
    with cliente(gestor) as c:
        assert c.post(API + "/atribuicoes", json={**body, "revisao_esperada": revisao()}).status_code == 422
        body["delegacao"] = {"perfis": ["LEITOR_CATALOGO"], "pode_subdelegar": False}
        assert c.post(API + "/atribuicoes", json={**body, "revisao_esperada": revisao()}).status_code == 403
        body["valida_ate"] = (prazo - timedelta(minutes=10)).isoformat()
        r = c.post(API + "/atribuicoes", json={**body, "revisao_esperada": revisao()})
        assert r.status_code == 201, r.text
        nova = usuario(body["pessoa_id"]).politica.atribuicoes[0]
        assert nova.delegacao == LimitesDelegacao(frozenset({Perfil.LEITOR_CATALOGO}))
        assert nova.ambiente_limite == "HMG"
