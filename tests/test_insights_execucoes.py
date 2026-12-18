"""Contrato do painel de execuções sobre SQL descartável, incluindo ACL e bordas UTC."""
from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb.autorizacao import Atribuicao, Escopo, Perfil, Politica, TipoEscopo
from govweb.db import leitura_snapshot
from govweb.identidade import Usuario
from govweb.main import app
from govweb.seguranca import obter_usuario_atual

INICIO = "2040-01-01T00:00:00Z"
FIM = "2040-01-03T00:00:00Z"
PERIODO = {"inicio": INICIO, "fim": FIM}
STATUS = {"CONCLUIDO", "PARCIAL", "FALHOU", "BLOQUEADO", "IGNORADO"}


def grant(fonte=None, *, ambiente=None, perfil=Perfil.OPERADOR_COLETAS, identificador=1):
    escopo = (Escopo(TipoEscopo.AMBIENTE, ambiente=ambiente) if ambiente else
              Escopo(TipoEscopo.FONTE, fonte_id=fonte) if fonte else Escopo(TipoEscopo.GLOBAL))
    return Atribuicao(identificador, perfil, escopo)


@pytest.fixture
def acesso(monkeypatch):
    def entrar(*atribuicoes):
        usuario = SimpleNamespace(email="overview@teste", sujeito_id="teste:overview", papel="VIEWER",
                                  politica=Politica(1, True, atribuicoes))
        monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: usuario)
    with TestClient(app) as cliente:
        yield cliente, entrar


@pytest.fixture
def execucoes():
    fontes, ids = [], []
    with _connect(TEST_DB) as conn:
        cur = conn.cursor()
        try:
            nome = "overview-" + uuid.uuid4().hex
            for ambiente in ("DEV", "HMG"):
                fontes.append(int(cur.execute(
                    "INSERT ctrl.Fonte(TipoFonte,NomeFonte,NomeServidor,Ambiente) "
                    "OUTPUT INSERTED.FonteId VALUES('SQLSERVER',?,?,?)",
                    nome, f"overview-{ambiente}", ambiente,
                ).fetchval()))
            a, b = fontes
            # O mesmo nome não pode ampliar uma concessão de fonte por identidade.
            linhas = [
                (a, "CATALOGO", "CONCLUIDO", "2040-01-01T00:00:00.000"),
                (a, "CATALOGO", "PARCIAL", "2040-01-01T12:00:00.000"),
                (a, "QUALIDADE", "FALHOU", "2040-01-02T00:00:00.000"),
                (a, "CATALOGO", "BLOQUEADO", "2040-01-02T12:00:00.000"),
                (a, "CATALOGO", "IGNORADO", "2040-01-02T23:59:59.999"),
                (a, "CATALOGO", "FALHOU", "2039-12-31T23:59:59.999"),
                (a, "CATALOGO", "FALHOU", "2040-01-03T00:00:00.000"),
                (a, "CATALOGO", "EXECUTANDO", "2039-12-01T00:00:00.000"),
                (a, "QUALIDADE", "EXECUTANDO", "2040-01-01T08:00:00.000"),
                (b, "CATALOGO", "FALHOU", "2040-01-01T01:00:00.000"),
                (b, "CATALOGO", "EXECUTANDO", "2039-12-01T00:00:00.000"),
                (None, "EXPURGO", "CONCLUIDO", "2040-01-01T01:00:00.000"),
            ]
            for fonte, dominio, status, inicio in linhas:
                ids.append(int(cur.execute(
                    "INSERT ctrl.ExecucaoColeta(FonteId,Dominio,Status,IniciadoEm,EncerradoEm) "
                    "OUTPUT INSERTED.ExecucaoId VALUES(?,?,?,?,?)",
                    fonte, dominio, status, inicio, None if status == "EXECUTANDO" else inicio,
                ).fetchval()))
            conn.commit()
            yield a, b, ids
        finally:
            conn.rollback()
            for eid in ids:
                cur.execute("DELETE ctrl.ExecucaoColeta WHERE ExecucaoId=?", eid)
            for fid in fontes:
                cur.execute("DELETE ctrl.Fonte WHERE FonteId=?", fid)
            conn.commit()


def ok(resposta):
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def painel(cliente, **filtros):
    return ok(cliente.get("/api/insights/execucoes", params={**PERIODO, **filtros}))


def test_contrato_normaliza_utc_bordas_e_ativas_fora_do_periodo(execucoes, acesso):
    a, _, _ = execucoes
    cliente, entrar = acesso
    entrar(grant(a))
    dados = painel(cliente, inicio="2039-12-31T21:00:00-03:00", fim="2040-01-02T21:00:00-03:00")
    assert set(dados) == {"versao_contrato", "calculado_em", "recorte", "resultados", "serie",
                          "total", "em_execucao"}
    assert dados["versao_contrato"] == 1
    assert datetime.fromisoformat(dados["calculado_em"]).utcoffset() == UTC.utcoffset(None)
    assert dados["recorte"] == {"inicio": INICIO, "fim": FIM, "base": "INICIO", "fuso": "UTC",
                                "fonte_id": None, "ambiente": None, "dominio": None}
    assert {r["status"]: r["quantidade"] for r in dados["resultados"]} == dict.fromkeys(STATUS, 1)
    assert dados["total"] == 5
    assert dados["em_execucao"] == 2  # Uma delas começou um mês antes do recorte.
    assert len(dados["serie"]) == 10
    assert {r["dia"] for r in dados["serie"]} == {"2040-01-01", "2040-01-02"}
    assert sum(r["quantidade"] for r in dados["serie"]) == dados["total"]
    assert sum(r["quantidade"] == 0 for r in dados["serie"]) == 5


def test_agregado_e_lista_compartilham_recorte_contexto_e_status(execucoes, acesso):
    a, b, ids = execucoes
    cliente, entrar = acesso
    entrar(grant(a))
    for filtros in ({}, {"fonte_id": a}, {"fonte_id": b}, {"ambiente": "dev"},
                    {"ambiente": "HMG"}, {"dominio": "catalogo"}, {"dominio": "QUALIDADE"},
                    {"ambiente": "INEXISTENTE"}, {"fonte_id": 2147483647}):
        dados = painel(cliente, **filtros)
        params = {**PERIODO, **filtros, "com_resultado": True}
        lista = ok(cliente.get("/api/execucoes", params=params))
        assert lista["total"] == dados["total"]
        assert all(r["Status"] in STATUS for r in lista["itens"])
        for resultado in dados["resultados"]:
            por_status = ok(cliente.get("/api/execucoes", params={**params, "status": resultado["status"]}))
            assert por_status["total"] == resultado["quantidade"]
    periodo_sem_terminal = ok(cliente.get("/api/execucoes", params=PERIODO))
    assert periodo_sem_terminal["total"] == 6  # Cinco resultados e uma execução iniciada na janela.
    assert {r["ExecucaoId"] for r in periodo_sem_terminal["itens"]} == set(ids[:5] + [ids[8]])
    sem_periodo = ok(cliente.get("/api/execucoes", params={"fonte_id": a}))
    assert sem_periodo["total"] == 9  # Contrato anterior continua incluindo todas as datas/status.
    assert ok(cliente.get("/api/execucoes", params={**PERIODO, "com_resultado": True,
                                                   "status": "EXECUTANDO"}))["total"] == 0
    contexto = painel(cliente, fonte_id=a, ambiente=" dev ", dominio=" catalogo ")
    assert contexto["recorte"]["ambiente"] == "DEV"
    assert contexto["recorte"]["dominio"] == "CATALOGO"
    assert contexto["em_execucao"] == 1


def test_acl_global_ambiente_fonte_e_banco_nao_elevam_escopo(execucoes, acesso):
    a, b, _ = execucoes
    cliente, entrar = acesso
    entrar(grant())
    assert painel(cliente)["total"] == 7  # Inclui a rotina interna sem fonte.
    assert painel(cliente, ambiente="HMG")["total"] == 1
    assert painel(cliente, fonte_id=a)["total"] == 5
    assert painel(cliente, dominio="EXPURGO")["total"] == 1
    entrar(grant(ambiente="DEV"))
    assert painel(cliente)["total"] == 5
    assert painel(cliente, fonte_id=b)["total"] == 0
    assert painel(cliente, dominio="EXPURGO")["total"] == 0
    # Uma permissão de banco não transforma a leitura em permissão de toda a fonte.
    banco = Atribuicao(2, Perfil.LEITOR_CATALOGO, Escopo(TipoEscopo.BANCO, recurso_banco_id=1))
    entrar(grant(a), banco)
    assert painel(cliente)["total"] == 5
    assert painel(cliente, fonte_id=b)["total"] == 0
    entrar(banco)
    assert cliente.get("/api/insights/execucoes", params=PERIODO).status_code == 403
    entrar()
    assert cliente.get("/api/insights/execucoes", params=PERIODO).status_code == 403


@pytest.mark.parametrize("params", [
    {"inicio": INICIO}, {"fim": FIM},
    {"inicio": "2040-01-01T00:00:00", "fim": FIM},
    {"inicio": INICIO, "fim": "2040-01-03T00:00:00"},
    {"inicio": "2040-01-01", "fim": FIM},
    {"inicio": "2208988800", "fim": FIM},
    {"inicio": "inválido", "fim": FIM},
    {"inicio": "", "fim": FIM},
    {"inicio": FIM, "fim": INICIO},
    {"inicio": INICIO, "fim": INICIO},
    {"inicio": INICIO, "fim": "2040-06-29T00:00:00.000001Z"},
    {"inicio": "0001-01-01T00:00:00+01:00", "fim": "0001-01-02T00:00:00Z"},
])
def test_periodo_invalido_e_rejeitado_sem_ampliar_consulta(acesso, params):
    cliente, entrar = acesso
    entrar(grant())
    for rota in ("/api/insights/execucoes", "/api/execucoes"):
        resposta = cliente.get(rota, params=params)
        assert resposta.status_code == 422, (rota, params, resposta.text)


def test_periodo_obrigatorio_no_painel_e_limite_exato_180_dias(acesso):
    cliente, entrar = acesso
    entrar(grant())
    assert cliente.get("/api/insights/execucoes").status_code == 422
    dados = painel(cliente, fonte_id=2147483647, fim="2040-06-29T00:00:00Z")
    assert dados["total"] == dados["em_execucao"] == 0
    assert len(dados["serie"]) == 180 * 5
    assert {r["status"]: r["quantidade"] for r in dados["resultados"]} == dict.fromkeys(STATUS, 0)
    assert {r["dia"] for r in dados["serie"]} >= {"2040-01-01", "2040-06-28"}
    assert not any(r["dia"] == "2040-06-29" for r in dados["serie"])


def test_resultados_e_ativas_observam_o_mesmo_snapshot(execucoes, acesso, monkeypatch):
    """Finalizar uma execução entre os SELECTs não pode fazê-la desaparecer do painel."""
    a, _, ids = execucoes
    cliente, entrar = acesso
    entrar(grant(a))
    mudou = False

    class CursorConcorrente:
        def __init__(self, cur):
            self.cur = cur

        def execute(self, sql, *params):
            nonlocal mudou
            if not mudou and "SELECT COUNT_BIG(*)" in sql:
                with _connect(TEST_DB) as escritor:
                    escritor.cursor().execute(
                        "UPDATE ctrl.ExecucaoColeta SET Status='CONCLUIDO', EncerradoEm=IniciadoEm "
                        "WHERE ExecucaoId=?", ids[8],
                    )
                    escritor.commit()
                mudou = True
            return self.cur.execute(sql, *params)

        def __getattr__(self, nome):
            return getattr(self.cur, nome)

    @contextmanager
    def snapshot_concorrente():
        with leitura_snapshot() as cur:
            yield CursorConcorrente(cur)

    monkeypatch.setattr("govweb.rotas.leitura_snapshot", snapshot_concorrente)
    primeira = painel(cliente)
    assert mudou and primeira["total"] == 5 and primeira["em_execucao"] == 2
    segunda = painel(cliente)
    assert segunda["total"] == 6 and segunda["em_execucao"] == 1


@pytest.mark.parametrize("modo,descartes,quantidade", [("fonte", 12, 3), ("dev", 34, 5)])
def test_resumo_publica_recorte_exato_reproduzivel_na_lista(execucoes, acesso, monkeypatch,
                                                         modo, descartes, quantidade):
    a, _, ids = execucoes
    cliente, entrar = acesso
    if modo == "fonte":
        entrar(grant(a))
    else:
        usuario = Usuario(email="overview-dev@teste", papel="VIEWER", sujeito_id="teste:overview-dev")
        monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: usuario)

    class Relogio(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2040, 1, 2, tzinfo=UTC).astimezone(tz)

    monkeypatch.setattr("govweb.rotas.datetime", Relogio)
    with _connect(TEST_DB) as conn:
        for indice, eid in enumerate(ids, start=1):
            conn.cursor().execute("UPDATE ctrl.ExecucaoColeta SET LinhasDescartadas=? WHERE ExecucaoId=?",
                                  indice, eid)
        conn.commit()
    resumo = ok(cliente.get("/api/insights/resumo"))
    recorte = resumo["recorte_execucoes_24h"]
    assert recorte == {"inicio": INICIO, "fim": "2040-01-02T00:00:00Z", "base": "INICIO", "fuso": "UTC"}
    lista = ok(cliente.get("/api/execucoes", params={"inicio": recorte["inicio"], "fim": recorte["fim"],
                                                   "com_descartes": True, "tamanho": 500}))
    assert resumo["descartes_24h"] == sum(r["LinhasDescartadas"] for r in lista["itens"]) == descartes
    assert sum(resumo["execucoes_24h"].values()) == lista["total"] == quantidade
    assert resumo["execucoes_24h"]["EXECUTANDO"] == 1  # Só a iniciada dentro do período.
    visiveis = {r["ExecucaoId"] for r in lista["itens"]}
    assert ids[0] in visiveis  # Igual ao início: incluído.
    assert not {ids[2], ids[5], ids[7]} & visiveis  # Fim exato, antes do início e ativa antiga.


def test_resumo_sem_permissao_operacional_nao_expoe_recorte(execucoes, acesso):
    a, _, _ = execucoes
    cliente, entrar = acesso
    entrar(grant(a, perfil=Perfil.LEITOR_CATALOGO))
    resumo = ok(cliente.get("/api/insights/resumo"))
    assert resumo["recorte_execucoes_24h"] is resumo["execucoes_24h"] is resumo["descartes_24h"] is None


def test_openapi_publica_datas_com_fuso_e_dto_estavel():
    spec = app.openapi()
    endpoint = spec["paths"]["/api/insights/execucoes"]["get"]
    params = {p["name"]: p for p in endpoint["parameters"]}
    assert params["inicio"]["required"] and params["fim"]["required"]
    assert params["inicio"]["schema"]["format"] == "date-time"
    assert endpoint["responses"]["200"]["content"]["application/json"]["schema"]["$ref"].endswith(
        "/RespostaInsightsExecucoes")
    assert spec["components"]["schemas"]["ResultadoInsightsExecucoes"]["properties"]["status"]["enum"] == [
        "CONCLUIDO", "PARCIAL", "FALHOU", "BLOQUEADO", "IGNORADO"]
