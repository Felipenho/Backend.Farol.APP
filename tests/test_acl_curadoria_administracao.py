"""ACL de privacidade e administracao no metastore descartavel da suite."""
from contextlib import ExitStack, contextmanager
from types import SimpleNamespace
from uuid import uuid4

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient
from test_api import _fonte_homonima_privacidade_temporaria

from govweb import rotas_curadoria
from govweb.autorizacao import Atribuicao, Escopo, Perfil, Politica, TipoEscopo
from govweb.main import app
from govweb.seguranca import obter_usuario_atual


@pytest.fixture
def mundo_acl():
    with ExitStack() as pilha:
        a = pilha.enter_context(_fonte_homonima_privacidade_temporaria())
        # O helper legado usa o mesmo endpoint; preserve o nome homonimo e
        # libere a chave unica Tipo/NomeServidor antes de criar a segunda fonte.
        with _connect(TEST_DB) as conn:
            conn.execute("UPDATE ctrl.Fonte SET NomeServidor=? WHERE FonteId=?",
                         "acl-a-" + uuid4().hex + ",1433", a["FonteId"])
        b = pilha.enter_context(_fonte_homonima_privacidade_temporaria())
        with _connect(TEST_DB) as conn:
            conn.execute("UPDATE ctrl.Fonte SET Ambiente='HMG' WHERE FonteId=?", a["FonteId"])
            conn.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?", b["FonteId"])
            empresas = []
            for fonte in (a, b, None):
                empresa = int(conn.execute(
                    "INSERT ctrl.Empresa(Nome) OUTPUT INSERTED.EmpresaId VALUES(?)",
                    "empresa-acl-" + uuid4().hex,
                ).fetchval())
                empresas.append(empresa)
                if fonte is not None:
                    conn.execute("UPDATE ctrl.Fonte SET EmpresaId=? WHERE FonteId=?", empresa, fonte["FonteId"])
        yield a, b, empresas


def _usuario(perfil=Perfil.CURADOR_PRIVACIDADE, fonte_id=None, *, ambiente=None, revisao=None, papel="VIEWER"):
    if revisao is None:
        with _connect(TEST_DB) as conn:
            revisao = int(conn.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
    escopo = (Escopo(TipoEscopo.FONTE, fonte_id=fonte_id) if fonte_id else
              Escopo(TipoEscopo.AMBIENTE, ambiente=ambiente) if ambiente else Escopo(TipoEscopo.GLOBAL))
    atribuicoes = (Atribuicao(1, perfil, escopo),) if perfil else ()
    return SimpleNamespace(
        email="acl-privacidade@teste.invalid", papel=papel, sujeito_id="dev:acl-privacidade",
        politica=Politica(revisao, True, atribuicoes),
    )


@contextmanager
def _cliente(usuario):
    anterior = app.dependency_overrides.get(obter_usuario_atual)
    app.dependency_overrides[obter_usuario_atual] = lambda: usuario
    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            yield client
    finally:
        if anterior is None:
            app.dependency_overrides.pop(obter_usuario_atual, None)
        else:
            app.dependency_overrides[obter_usuario_atual] = anterior


@pytest.mark.parametrize("rota", [
    "/api/lgpd/curadoria", "/api/lgpd/curadoria/ids", "/api/lgpd/curadoria/padroes",
    "/api/lgpd/cobertura",
])
def test_privacidade_listas_totais_facetas_filtram_antes_de_contar(mundo_acl, rota):
    a, b, _ = mundo_acl
    with _cliente(_usuario(fonte_id=a["FonteId"])) as client:
        response = client.get(rota, params={"paginado": True})
        assert response.status_code == 200, response.text
        data = response.json()
        assert len(data["itens"]) == 1, data
        if "total" in data:
            assert data["total"] == 1
        if rota.endswith("padroes"):
            assert data["itens"][0]["Qtde"] == 1
        for params in ({"fonte_id": b["FonteId"]}, {"ambiente": "PRD"}, {"ambiente": "NAO_EXISTE_ACL"}):
            hidden = client.get(rota, params=params)
            assert hidden.status_code == 200, hidden.text
            assert hidden.json()["itens"] == []
        if "/curadoria" in rota:
            # Homonimos fora do escopo nao causam conflito nem ampliam a fonte.
            same_name = client.get(rota, params={"fonte": "suite-base"})
            assert same_name.status_code == 200, same_name.text
            assert len(same_name.json()["itens"]) == 1
    with _cliente(_usuario(fonte_id=b["FonteId"])) as client:
        data = client.get("/api/lgpd/curadoria").json()
        assert {r["FonteId"] for r in data["itens"]} == {b["FonteId"]}


def test_estado_e_referencias_usam_perfil_local_sem_exigir_papel_curador(mundo_acl):
    a, b, _ = mundo_acl
    with _cliente(_usuario(fonte_id=a["FonteId"])) as client:
        for path in (f'/api/lgpd/marcacoes/coluna/{a["ColunaId"]}',
                     f'/api/lgpd/marcacoes/objeto/{a["ObjetoId"]}', "/api/lgpd/referencias/bases-legais"):
            response = client.get(path)
            assert response.status_code == 200, response.text
        denied = client.get(f'/api/lgpd/marcacoes/coluna/{b["ColunaId"]}')
        assert denied.status_code == 404, denied.text
        lote = client.post("/api/lgpd/marcacoes/lote/estado", json={"coluna_ids": [a["ColunaId"], b["ColunaId"]]})
        assert lote.status_code == 404, lote.text
    with _cliente(_usuario(Perfil.LEITOR_CATALOGO, a["FonteId"], papel="ADMIN")) as client:
        assert client.get(f'/api/lgpd/marcacoes/coluna/{a["ColunaId"]}').status_code == 403
        assert client.get("/api/lgpd/referencias/bases-legais").status_code == 403
        assert client.get("/api/lgpd/curadoria").json()["itens"] == []


def test_lote_misto_e_recusado_antes_da_primeira_marcacao(mundo_acl, monkeypatch):
    a, b, _ = mundo_acl
    chamadas = []
    original = rotas_curadoria._upsert_marcacao

    def observar(*args, **kwargs):
        chamadas.append(args[2])
        return original(*args, **kwargs)

    monkeypatch.setattr(rotas_curadoria, "_upsert_marcacao", observar)
    with _cliente(_usuario(fonte_id=a["FonteId"])) as client:
        response = client.post("/api/lgpd/marcacoes/lote", json={
            "coluna_ids": [a["ColunaId"], b["ColunaId"]],
            "versoes_esperadas": {str(a["ColunaId"]): None, str(b["ColunaId"]): None},
            "categoria_lgpd": "PESSOAL",
        })
        assert response.status_code == 404, response.text
        assert chamadas == []
        response = client.post("/api/lgpd/curadoria/revisar", json={
            "candidato_ids": [a["CandidatoPiiId"], b["CandidatoPiiId"]], "decisao": "CONFIRMADO",
        })
        assert response.status_code == 404, response.text
    with _connect(TEST_DB) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM clsf.MarcacaoCatalogo WHERE ColunaId IN (?,?)",
            a["ColunaId"], b["ColunaId"],
        ).fetchval() == 0
        assert [r[0] for r in conn.execute(
            "SELECT StatusRevisao FROM clsf.CandidatoPii WHERE CandidatoPiiId IN (?,?)",
            a["CandidatoPiiId"], b["CandidatoPiiId"],
        )] == ["PENDENTE", "PENDENTE"]


def test_curador_local_escreve_e_reabertura_exige_administracao(mundo_acl):
    a, _, _ = mundo_acl
    with _cliente(_usuario(fonte_id=a["FonteId"])) as client:
        response = client.put(f'/api/lgpd/marcacoes/coluna/{a["ColunaId"]}', json={
            "versao_esperada": None, "categoria_lgpd": "PESSOAL",
        })
        assert response.status_code == 200, response.text
        review = client.post("/api/lgpd/curadoria/revisar", json={
            "candidato_ids": [a["CandidatoPiiId"]], "decisao": "REJEITADO",
        })
        assert review.status_code == 200, review.text
        assert client.post("/api/lgpd/curadoria/reabrir", json={
            "candidato_ids": [a["CandidatoPiiId"]], "motivo": "revisao administrativa",
        }).status_code == 403
    with _cliente(_usuario(Perfil.ADMINISTRADOR)) as client:
        reopen = client.post("/api/lgpd/curadoria/reabrir", json={
            "candidato_ids": [a["CandidatoPiiId"]], "motivo": "revisao administrativa",
        })
        assert reopen.status_code == 200, reopen.text


def test_escrita_recusa_revisao_de_politica_obsoleta(mundo_acl):
    a, _, _ = mundo_acl
    usuario = _usuario(fonte_id=a["FonteId"])
    with _connect(TEST_DB) as conn:
        conn.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    with _cliente(usuario) as client:
        response = client.put(f'/api/lgpd/marcacoes/coluna/{a["ColunaId"]}', json={
            "versao_esperada": None, "categoria_lgpd": "PESSOAL",
        })
        assert response.status_code == 409, response.text
    with _connect(TEST_DB) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM clsf.MarcacaoCatalogo WHERE ColunaId=?", a["ColunaId"],
        ).fetchval() == 0


def test_empresas_so_contexto_visivel_e_admin_local_independe_papel(mundo_acl):
    a, _, empresas = mundo_acl
    with _cliente(_usuario(Perfil.LEITOR_CATALOGO, a["FonteId"], papel="ADMIN")) as client:
        response = client.get("/api/empresas")
        assert response.status_code == 200, response.text
        assert [e["EmpresaId"] for e in response.json()["itens"]] == [empresas[0]]
        assert client.post("/api/gestao/empresas", json={"nome": "bloqueada-acl"}).status_code == 403
        assert client.get("/api/admin/usuarios").status_code == 403
        assert client.get("/api/admin/auditoria").status_code == 403
    with _cliente(_usuario(Perfil.ADMINISTRADOR)) as client:
        assert set(empresas) <= {e["EmpresaId"] for e in client.get("/api/empresas").json()["itens"]}
        assert client.get("/api/admin/usuarios").status_code == 200
        assert client.get("/api/admin/auditoria").status_code == 200
        created = client.post("/api/gestao/empresas", json={"nome": "nova-acl-" + uuid4().hex})
        assert created.status_code == 201, created.text
        edited = client.put(f'/api/gestao/empresas/{created.json()["EmpresaId"]}', json={
            "nome": "editada-acl-" + uuid4().hex, "versao_esperada": created.json()["VersaoEmpresa"],
        })
        assert edited.status_code == 200, edited.text


def test_legado_viewer_continua_sem_estado_de_curadoria_e_sem_admin(mundo_acl):
    a, _, _ = mundo_acl
    with TestClient(app) as client:
        headers = {"X-Dev-Email": "viewer-acl@local", "X-Dev-Papel": "VIEWER"}
        assert client.get("/api/lgpd/curadoria", headers=headers).status_code == 200
        assert client.get(f'/api/lgpd/marcacoes/coluna/{a["ColunaId"]}', headers=headers).status_code == 403
        assert client.get("/api/admin/usuarios", headers=headers).status_code == 403
        assert client.get("/api/lgpd/referencias/bases-legais", headers=headers).status_code == 200
