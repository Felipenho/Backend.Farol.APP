"""Testes de integracao do govweb-api.

Rodam no compose (servico webui-tests) contra um banco PROPRIO e descartavel
(DataGovernance_TesteWeb), criado pelo conftest com todo o DDL + semente minima
e destruido ao final (A18, 2026-08-20). O metastore real NAO e tocado: as
escritas da suite (fontes, ambientes, janelas, padroes) caem no descartavel.
Auth em modo dev (headers X-Dev-*).
"""
from __future__ import annotations

import csv
import datetime as dt
import inspect
import io
import os
import re
import uuid
from contextlib import closing, contextmanager
from types import SimpleNamespace

os.environ.setdefault("GOVWEB_AUTH_MODE", "dev")

import pyodbc
import pytest
from fastapi.testclient import TestClient

from govweb import rotas as rotas_modulo
from govweb.db import primeira_linha_disponivel
from govweb.main import app
from govweb.rotas import _fechamento_impacto

cliente = TestClient(app)

DEV_VIEWER = {"X-Dev-Email": "viewer@teste", "X-Dev-Papel": "VIEWER"}
DEV_OPERADOR = {"X-Dev-Email": "operador@teste", "X-Dev-Papel": "OPERADOR"}
DEV_CURADOR = {"X-Dev-Email": "curador@teste", "X-Dev-Papel": "CURADOR"}
DEV_ADMIN = {"X-Dev-Email": "admin@teste", "X-Dev-Papel": "ADMIN"}
# Direct algorithm tests supply the same explicit identity as the HTTP dev fixture.
USUARIO_VIEWER_DIRETO = SimpleNamespace(email="viewer@teste", papel="VIEWER", politica=None)


def _estado_marcacao(tipo_alvo: str, alvo_id: int) -> dict:
    resposta = cliente.get(
        f"/api/lgpd/marcacoes/{tipo_alvo}/{alvo_id}", headers=DEV_ADMIN,
    )
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def _versao_marcacao(tipo_alvo: str, alvo_id: int) -> str | None:
    return _estado_marcacao(tipo_alvo, alvo_id)["versao_marcacao"]


def _versoes_lote(coluna_ids: list[int]) -> dict[str, str | None]:
    resposta = cliente.post(
        "/api/lgpd/marcacoes/lote/estado",
        json={"coluna_ids": coluna_ids},
        headers=DEV_ADMIN,
    )
    assert resposta.status_code == 200, resposta.text
    return {
        str(item["alvo_id"]): item["versao_marcacao"]
        for item in resposta.json()["itens"]
    }


def _erro_interno_para_testar_envelope():
    raise RuntimeError("senha-supersecreta-nao-pode-vazar")


@pytest.fixture
def rota_erro_interno():
    """A rota artificial existe apenas durante o teste do envelope HTTP."""
    app.add_api_route(
        "/api/__teste__/erro-interno",
        _erro_interno_para_testar_envelope,
        methods=["GET"],
        include_in_schema=False,
    )
    rota = app.router.routes[-1]
    try:
        yield
    finally:
        app.router.routes.remove(rota)


def test_health_sem_auth():
    r = cliente.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_sem_headers_dev_e_recusado():
    """FAIL CLOSED (auditoria 2026-07-22): request sem X-Dev-Email nao vira
    admin por default - 401. E papel ausente cai para VIEWER, nunca ADMIN."""
    assert cliente.get("/api/insights/resumo").status_code == 401
    # so o e-mail, sem papel -> VIEWER: le, mas nao acessa gestao
    so_email = {"X-Dev-Email": "sem-papel@teste"}
    assert cliente.get("/api/insights/resumo", headers=so_email).status_code == 200
    assert cliente.get("/api/gestao/credenciais", headers=so_email).status_code == 403


def test_erros_http_usam_envelope_e_correlacao_uniformes():
    requisicao_id = "contrato-erro-401"
    r = cliente.get("/api/insights/resumo", headers={"X-Request-ID": requisicao_id})
    assert r.status_code == 401
    assert r.headers["X-Request-ID"] == requisicao_id
    assert r.json() == {
        "detail": "Sessao dev ausente (X-Dev-Email)",
        "correlacao_id": requisicao_id,
    }


@pytest.mark.parametrize("requisicao_id", [
    "a" * 65,
    "correlacao com espaco",
    "../nao-e-um-id",
])
def test_request_id_invalido_e_substituido_antes_de_log_resposta_e_auditoria(requisicao_id):
    r = cliente.get("/api/insights/resumo", headers={"X-Request-ID": requisicao_id})
    assert r.status_code == 401
    gerado = r.headers["X-Request-ID"]
    assert gerado != requisicao_id
    assert re.fullmatch(r"[0-9a-f]{16}", gerado)
    assert r.json()["correlacao_id"] == gerado


def test_impacto_atual_so_e_publicado_no_conflito_de_impacto():
    from govweb.main import _impacto_atual_http

    assert _impacto_atual_http(
        409,
        {"codigo": "JANELA_IMPACTO_DIVERGENTE", "impacto_atual": 3},
    ) == 3
    assert _impacto_atual_http(
        409,
        {"codigo": "AGENDA_VERSAO_DIVERGENTE", "impacto_atual": 3},
    ) is None
    assert _impacto_atual_http(
        409,
        {"codigo": "JANELA_IMPACTO_DIVERGENTE", "impacto_atual": True},
    ) is None


def test_422_estrutural_e_normalizado_sem_ecoar_entrada():
    requisicao_id = "contrato-erro-422"
    r = cliente.get(
        "/api/catalogo/busca",
        params={"q": "a"},
        headers={**DEV_VIEWER, "X-Request-ID": requisicao_id},
    )
    assert r.status_code == 422
    corpo = r.json()
    assert corpo["detail"] == "Requisicao invalida"
    assert corpo["correlacao_id"] == requisicao_id
    assert corpo["erros"]
    assert {"campo", "mensagem", "codigo"} == set(corpo["erros"][0])
    assert "input" not in str(corpo).lower()
    assert '"q": "a"' not in r.text


def test_500_nao_vaza_excecao_e_mantem_correlacao(rota_erro_interno):
    requisicao_id = "contrato-erro-500"
    r = cliente.get(
        "/api/__teste__/erro-interno",
        headers={"X-Request-ID": requisicao_id},
    )
    assert r.status_code == 500
    assert r.headers["X-Request-ID"] == requisicao_id
    assert r.json() == {"detail": "Erro interno", "correlacao_id": requisicao_id}
    assert "supersecreta" not in r.text


def test_insights_resumo(o=None):
    r = cliente.get("/api/insights/resumo", headers=DEV_VIEWER)
    assert r.status_code == 200
    corpo = r.json()
    for chave in ("fontes_ativas", "objetos_catalogados", "pii_pendentes", "execucoes_24h"):
        assert chave in corpo
    # o checklist "Primeiros passos" da home depende deste contador: sem ele o passo 1
    # (cadastrar ambiente) nunca se marca e o cliente fica sem caminho de arranque
    assert "ambientes" in corpo and isinstance(corpo["ambientes"], int)
    # A23: processo vivo != varredura viva - a home precisa dos DOIS sinais
    sch = corpo["scheduler"]
    for chave in ("sem_batimento", "ultimo_tick_cheio", "coleta_parada"):
        assert chave in sch, f"campo {chave} do batimento sumiu do resumo"
    # no banco da suite nao ha scheduler rodando: ambos os alarmes acesos
    assert sch["sem_batimento"] is True and sch["coleta_parada"] is True


def test_resumo_conta_ativos_sem_duplicar_colunas_ou_candidatos():
    """O resumo preserva identidade e filtros das views, mesmo com fan-out."""
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute("SELECT ObjetoId, ColunaId FROM pub.vCatalogoDados")
        catalogo = cur.fetchall()
        cur.execute("SELECT ColunaId, StatusRevisaoPii FROM pub.vColunasSensiveis")
        sensiveis = cur.fetchall()

    objetos = {linha.ObjetoId for linha in catalogo}
    colunas = [linha.ColunaId for linha in catalogo if linha.ColunaId is not None]
    colunas_sensiveis = {linha.ColunaId for linha in sensiveis}
    # A seed deve exercitar os tres casos; perder a fixture nao pode tornar o
    # teste tautologico: varias colunas por objeto, objeto sem coluna e varios
    # candidatos vigentes para a mesma coluna.
    assert len(catalogo) > len(objetos)
    assert any(linha.ColunaId is None for linha in catalogo)
    assert len(sensiveis) > len(colunas_sensiveis)

    resposta = cliente.get("/api/insights/resumo", headers=DEV_VIEWER)
    assert resposta.status_code == 200, resposta.text
    corpo = resposta.json()
    assert corpo["objetos_catalogados"] == len(objetos)
    assert corpo["colunas_catalogadas"] == len(colunas)
    assert corpo["colunas_sensiveis"] == len(colunas_sensiveis)
    assert corpo["pii_pendentes"] == sum(
        linha.StatusRevisaoPii == "PENDENTE" for linha in sensiveis
    )


def test_fontes_v2_lista_e_detalhe_tem_shape_estavel():
    r = cliente.get("/api/fontes", headers=DEV_VIEWER)
    assert r.status_code == 200
    corpo = r.json()
    assert set(corpo) == {"versao_contrato", "total", "itens"}
    assert corpo["versao_contrato"] == 2
    fontes = corpo["itens"]
    assert len(fontes) >= 1
    assert corpo["total"] == len(fontes)
    assert set(fontes[0]) == {
        "FonteId", "TipoFonte", "Hospedagem", "NomeFonte", "NomeServidor",
        "Ambiente", "Descricao", "EstaAtiva", "ColecaoId", "CredencialId",
        "versao_fonte", "EmpresaId", "Localizacao", "ModeloServico",
    }
    assert re.fullmatch(r"f1:[0-9a-fA-F]{16}", fontes[0]["versao_fonte"])

    detalhe = cliente.get(f"/api/fontes/{fontes[0]['FonteId']}", headers=DEV_VIEWER)
    assert detalhe.status_code == 200
    ficha = detalhe.json()
    assert set(ficha) == {
        "versao_contrato", "versao_fonte", "FonteId", "TipoFonte", "Hospedagem",
        "NomeFonte", "NomeServidor", "Ambiente", "Descricao", "EstaAtiva",
        "ColecaoId", "CredencialId", "credencial", "instancia", "bancos",
        "teste_conexao", "saude_por_dominio", "EmpresaId", "Localizacao", "ModeloServico",
    }
    assert ficha["versao_contrato"] == 2
    assert ficha["versao_fonte"] == fontes[0]["versao_fonte"]
    assert isinstance(ficha["bancos"], list)
    assert isinstance(ficha["saude_por_dominio"], list)


def test_detalhe_fonte_usa_um_snapshot_e_selects_explicitos(monkeypatch):
    fonte_id = cliente.get("/api/fontes", headers=DEV_VIEWER).json()["itens"][0]["FonteId"]
    original = rotas_modulo.leitura_snapshot
    entradas = 0

    @contextmanager
    def snapshot_observado():
        nonlocal entradas
        entradas += 1
        with original() as cur:
            yield cur

    with monkeypatch.context() as contexto:
        contexto.setattr(rotas_modulo, "leitura_snapshot", snapshot_observado)
        resposta = cliente.get(f"/api/fontes/{fonte_id}", headers=DEV_VIEWER)

    assert resposta.status_code == 200, resposta.text
    assert entradas == 1
    codigo = inspect.getsource(rotas_modulo.detalhar_fonte)
    select_asterisco = re.compile(
        r"\bSELECT\s+(?:TOP\s+(?:\(\s*\d+\s*\)|\d+)\s+)?(?:[A-Za-z_]\w*\.)?\*",
        re.IGNORECASE,
    )
    assert select_asterisco.search(codigo) is None


def test_fontes_v2_tipifica_openapi_inclusive_cas_e_indisponibilidade():
    spec = app.openapi()
    paths = spec["paths"]

    def componente(esquema: dict) -> dict:
        ref = esquema.get("$ref")
        assert ref and ref.startswith("#/components/schemas/"), esquema
        return spec["components"]["schemas"][ref.rsplit("/", 1)[-1]]

    lista_schema = paths["/api/fontes"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert {x["$ref"].rsplit("/", 1)[-1] for x in lista_schema["anyOf"]} == {
        "RespostaListaFontes", "ListaFontesLeitura",
    }
    lista = spec["components"]["schemas"]["RespostaListaFontes"]
    leitura = spec["components"]["schemas"]["ListaFontesLeitura"]
    assert leitura["properties"]["versao_contrato"]["const"] == 3
    contexto = componente(leitura["properties"]["itens"]["items"])
    assert "areas_disponiveis" in contexto["required"]
    assert "versao_fonte" not in contexto["required"]
    assert {"versao_contrato", "total", "itens"} <= set(lista["required"])
    linha = componente(lista["properties"]["itens"]["items"])
    assert {"Hospedagem", "versao_fonte"} <= set(linha["required"])

    detalhe_schema = paths["/api/fontes/{fonte_id}"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert {x["$ref"].rsplit("/", 1)[-1] for x in detalhe_schema["anyOf"]} == {
        "RespostaDetalheFonte", "DetalheFonteLeitura",
    }
    detalhe = spec["components"]["schemas"]["RespostaDetalheFonte"]
    assert {
        "versao_contrato", "versao_fonte", "credencial", "instancia", "bancos",
        "teste_conexao", "saude_por_dominio",
    } <= set(detalhe["required"])

    criar = paths["/api/gestao/fontes"]["post"]
    editar = paths["/api/gestao/fontes/{fonte_id}"]["put"]
    corpo_criar = componente(criar["requestBody"]["content"]["application/json"]["schema"])
    corpo_editar = componente(editar["requestBody"]["content"]["application/json"]["schema"])
    assert "versao_esperada" not in corpo_criar.get("properties", {})
    assert "versao_esperada" in corpo_editar["required"]
    assert "versao_fonte" in componente(criar["responses"]["201"]["content"][
        "application/json"
    ]["schema"])["properties"]
    assert "versao_fonte" in componente(editar["responses"]["200"]["content"][
        "application/json"
    ]["schema"])["properties"]

    testar = paths["/api/gestao/fontes/testar-conexao"]["post"]
    assert "$ref" in testar["responses"]["201"]["content"]["application/json"]["schema"]
    indisponivel = testar["responses"]["503"]
    assert "Retry-After" in indisponivel["headers"]
    erro = componente(indisponivel["content"]["application/json"]["schema"])
    assert {"detail", "correlacao_id"} <= set(erro["required"])


def test_agendas_v3_deriva_estados_e_limite_exato():
    from govweb.contratos_agendas import derivar_item_agenda

    calculado = dt.datetime(2026, 9, 5, 12, 31)

    def dados(**alteracoes):
        base = {
            "AgendaId": 1,
            "FonteId": 10,
            "NomeFonte": "fonte",
            "Dominio": "CATALOGO",
            "JanelaId": 2,
            "NomeJanela": "a cada minuto",
            "ExpressaoCron": "* * * * *",
            "FusoHorario": "UTC",
            "JanelaAtiva": True,
            "EstaAtiva": True,
            "UltimaExecucaoEm": dt.datetime(2026, 9, 5, 12, 0),
            "Observacao": None,
            "FonteAtiva": True,
            "VersaoAgenda": "a1:0000000000000001",
            "VersaoJanela": "j1:0000000000000001",
        }
        base.update(alteracoes)
        return base

    no_limite = derivar_item_agenda(
        dados(), calculado_em=calculado, tolerancia_atraso_min=30,
    )
    assert no_limite.SituacaoDisparo == "AGUARDANDO_COLETOR"
    assert no_limite.AtrasoSegundos == 1800
    assert no_limite.UltimoDisparoEm == dados()["UltimaExecucaoEm"]
    assert no_limite.ProximoDisparoEm == dt.datetime(2026, 9, 5, 12, 1)

    acima = derivar_item_agenda(
        dados(),
        calculado_em=calculado + dt.timedelta(microseconds=1),
        tolerancia_atraso_min=30,
    )
    assert acima.SituacaoDisparo == "ATRASADO"
    assert acima.AtrasoSegundos == 1801

    programada = derivar_item_agenda(
        dados(),
        calculado_em=dt.datetime(2026, 9, 5, 12, 0, 30),
        tolerancia_atraso_min=30,
    )
    assert programada.SituacaoDisparo == "PROGRAMADO"
    assert programada.AtrasoSegundos is None

    primeira = derivar_item_agenda(
        dados(UltimaExecucaoEm=None),
        calculado_em=calculado,
        tolerancia_atraso_min=30,
    )
    assert primeira.SituacaoDisparo == "PRIMEIRO_DISPARO_PENDENTE"
    assert primeira.ProximoDisparoEm is None
    assert primeira.AtrasoSegundos is None

    pausas = [
        (dados(EstaAtiva=False), "PAUSADA_AGENDA"),
        (dados(JanelaAtiva=False), "PAUSADA_JANELA"),
        (dados(FonteAtiva=False), "PAUSADA_FONTE"),
    ]
    for entrada, estado in pausas:
        item = derivar_item_agenda(
            entrada, calculado_em=calculado, tolerancia_atraso_min=30,
        )
        assert item.EstadoEfetivo == estado
        assert item.SituacaoDisparo == "PAUSADO"
        assert item.EstaAtivaEfetivamente is False

    interna = derivar_item_agenda(
        dados(
            FonteId=None,
            FonteAtiva=None,
            NomeFonte="(interno)",
            Dominio="EXPURGO",
            UltimaExecucaoEm=None,
        ),
        calculado_em=calculado,
        tolerancia_atraso_min=30,
    )
    assert interna.EstadoEfetivo == "ATIVA"
    assert interna.SituacaoDisparo == "PRIMEIRO_DISPARO_PENDENTE"

    vinculos_invalidos = [
        dados(FonteId=None, FonteAtiva=None, NomeFonte="(interno)"),
        dados(Dominio="EXPURGO"),
    ]
    for entrada in vinculos_invalidos:
        item = derivar_item_agenda(
            entrada, calculado_em=calculado, tolerancia_atraso_min=30,
        )
        assert item.EstadoEfetivo == "CONFIGURACAO_INVALIDA"
        assert item.SituacaoDisparo == "CONFIGURACAO_INVALIDA"
        assert item.EstaAtivaEfetivamente is False

    pausada_e_invalida = derivar_item_agenda(
        dados(EstaAtiva=False, FonteAtiva=None),
        calculado_em=calculado,
        tolerancia_atraso_min=30,
    )
    assert pausada_e_invalida.EstadoEfetivo == "CONFIGURACAO_INVALIDA"
    assert pausada_e_invalida.EstaAtiva is False

    janela_pausada_com_vinculo_invalido = derivar_item_agenda(
        dados(JanelaAtiva=False, FonteId=None, FonteAtiva=None, NomeFonte="(interno)"),
        calculado_em=calculado,
        tolerancia_atraso_min=30,
    )
    assert janela_pausada_com_vinculo_invalido.EstadoEfetivo == "CONFIGURACAO_INVALIDA"
    assert janela_pausada_com_vinculo_invalido.JanelaAtiva is False

    precedencia_pausas = [
        (dados(EstaAtiva=False, JanelaAtiva=False, FonteAtiva=False), "PAUSADA_AGENDA"),
        (dados(JanelaAtiva=False, FonteAtiva=False), "PAUSADA_JANELA"),
    ]
    for entrada, estado in precedencia_pausas:
        assert derivar_item_agenda(
            entrada, calculado_em=calculado, tolerancia_atraso_min=30,
        ).EstadoEfetivo == estado

    invalida = derivar_item_agenda(
        dados(ExpressaoCron="cron invalido"),
        calculado_em=calculado,
        tolerancia_atraso_min=30,
    )
    assert invalida.CronValido is False
    assert invalida.EstadoEfetivo == "CONFIGURACAO_INVALIDA"
    assert invalida.SituacaoDisparo == "CONFIGURACAO_INVALIDA"

    fuso_invalido = derivar_item_agenda(
        dados(FusoHorario="Fuso/Inexistente"),
        calculado_em=calculado,
        tolerancia_atraso_min=30,
    )
    assert fuso_invalido.CronValido is False
    assert fuso_invalido.EstadoEfetivo == "CONFIGURACAO_INVALIDA"

    fonte_orfa = derivar_item_agenda(
        dados(FonteAtiva=None),
        calculado_em=calculado,
        tolerancia_atraso_min=30,
    )
    assert fonte_orfa.EstadoEfetivo == "CONFIGURACAO_INVALIDA"
    assert fonte_orfa.SituacaoDisparo == "CONFIGURACAO_INVALIDA"

    assert derivar_item_agenda(
        dados(), calculado_em=calculado, tolerancia_atraso_min=525_600,
    ).EstadoEfetivo == "ATIVA"
    with pytest.raises(ValueError):
        derivar_item_agenda(
            dados(), calculado_em=calculado, tolerancia_atraso_min=525_601,
        )


def test_config_agendas_usa_env_unica_e_valida_limites_da_tolerancia(monkeypatch):
    from pydantic import ValidationError

    from govweb.config import Settings

    monkeypatch.setenv("GOV_TOLERANCIA_ATRASO_MIN", "0")
    assert Settings(_env_file=None).tolerancia_atraso_min == 0
    monkeypatch.setenv("GOV_TOLERANCIA_ATRASO_MIN", "525600")
    assert Settings(_env_file=None).tolerancia_atraso_min == 525_600
    monkeypatch.setenv("GOV_TOLERANCIA_ATRASO_MIN", "-1")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
    monkeypatch.setenv("GOV_TOLERANCIA_ATRASO_MIN", "525601")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_agendas_v3_openapi_view_aditiva_fonte_inativa_e_rotina_interna():
    from conftest import TEST_DB, _connect

    conexao = _connect(TEST_DB)
    cur = conexao.cursor()
    cur.execute(
        "SELECT name FROM sys.columns WHERE object_id=OBJECT_ID('pub.vAgenda') "
        "ORDER BY column_id"
    )
    assert [linha.name for linha in cur.fetchall()] == [
        "AgendaId", "FonteId", "NomeFonte", "Dominio", "JanelaId", "NomeJanela",
        "ExpressaoCron", "FusoHorario", "JanelaAtiva", "EstaAtiva",
        "UltimaExecucaoEm", "Observacao", "FonteAtiva", "VersaoAgenda", "VersaoJanela",
    ]

    sufixo = uuid.uuid4().hex[:8]
    janela_id = int(cur.execute(
        "INSERT INTO ctrl.Janela (Nome, ExpressaoCron, FusoHorario) "
        "OUTPUT INSERTED.JanelaId VALUES (?, '* * * * *', 'UTC')",
        f"janela-w123-{sufixo}",
    ).fetchone()[0])
    fonte_id = int(cur.execute(
        "INSERT INTO ctrl.Fonte "
        "(TipoFonte, NomeFonte, NomeServidor, Ambiente, EstaAtiva) "
        "OUTPUT INSERTED.FonteId VALUES ('SQLSERVER', ?, ?, 'DEV', 0)",
        f"fonte-w123-{sufixo}", f"w123-{sufixo}.suite.local,1433",
    ).fetchone()[0])
    cur.execute(
        "DECLARE @NovaAgenda TABLE (AgendaId INT NOT NULL); "
        "INSERT INTO ctrl.Agenda (FonteId, Dominio, JanelaId) "
        "OUTPUT INSERTED.AgendaId INTO @NovaAgenda (AgendaId) "
        "VALUES (?, 'QUALIDADE', ?); "
        "SELECT AgendaId FROM @NovaAgenda;",
        fonte_id, janela_id,
    )
    linha_agenda_fonte = primeira_linha_disponivel(cur)
    assert linha_agenda_fonte is not None
    agenda_fonte_id = int(linha_agenda_fonte[0])
    internas_usadas = {
        linha.Dominio for linha in cur.execute(
            "SELECT Dominio FROM ctrl.Agenda WHERE FonteId IS NULL"
        ).fetchall()
    }
    dominio_interno = next(
        dominio for dominio in ("EXPURGO", "EXPORT_LEDGER", "DIGEST_LEDGER")
        if dominio not in internas_usadas
    )
    cur.execute(
        "DECLARE @NovaAgenda TABLE (AgendaId INT NOT NULL); "
        "INSERT INTO ctrl.Agenda (FonteId, Dominio, JanelaId) "
        "OUTPUT INSERTED.AgendaId INTO @NovaAgenda (AgendaId) "
        "VALUES (NULL, ?, ?); "
        "SELECT AgendaId FROM @NovaAgenda;",
        dominio_interno, janela_id,
    )
    linha_agenda_interna = primeira_linha_disponivel(cur)
    assert linha_agenda_interna is not None
    agenda_interna_id = int(linha_agenda_interna[0])

    try:
        resposta = cliente.get("/api/agendas", headers=DEV_VIEWER)
        assert resposta.status_code == 200, resposta.text
        corpo = resposta.json()
        assert set(corpo) == {
            "versao_contrato", "calculado_em", "tolerancia_atraso_min", "total", "itens",
        }
        assert corpo["versao_contrato"] == 3
        assert corpo["total"] == len(corpo["itens"])
        assert corpo["tolerancia_atraso_min"] >= 0
        por_id = {item["AgendaId"]: item for item in corpo["itens"]}
        externa = por_id[agenda_fonte_id]
        assert externa["FonteAtiva"] is False
        assert re.fullmatch(r"a1:[0-9A-F]{16}", externa["versao_agenda"])
        assert re.fullmatch(r"j1:[0-9A-F]{16}", externa["versao_janela"])
        assert externa["EstadoEfetivo"] == "PAUSADA_FONTE"
        assert externa["SituacaoDisparo"] == "PAUSADO"
        interna = por_id[agenda_interna_id]
        assert interna["FonteAtiva"] is None
        assert interna["EstadoEfetivo"] == "ATIVA"
        assert interna["SituacaoDisparo"] == "PRIMEIRO_DISPARO_PENDENTE"

        resumo = cliente.get("/api/insights/resumo", headers=DEV_VIEWER)
        assert resumo.status_code == 200, resumo.text
        assert resumo.json()["agendas_ativas"] == sum(
            item["EstadoEfetivo"] == "ATIVA" for item in corpo["itens"]
        )
    finally:
        cur.execute(
            "DELETE FROM ctrl.Agenda WHERE AgendaId IN (?, ?)",
            agenda_fonte_id, agenda_interna_id,
        )
        cur.execute("DELETE FROM ctrl.Janela WHERE JanelaId = ?", janela_id)
        cur.execute("DELETE FROM ctrl.Fonte WHERE FonteId = ?", fonte_id)
        conexao.close()

    spec = app.openapi()
    schema = spec["paths"]["/api/agendas"]["get"]["responses"]["200"][
        "content"
    ]["application/json"]["schema"]
    assert "$ref" in schema
    resposta_schema = spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[-1]]
    assert {
        "versao_contrato", "calculado_em", "tolerancia_atraso_min", "total", "itens",
    } <= set(resposta_schema["required"])
    assert resposta_schema["properties"]["tolerancia_atraso_min"]["maximum"] == 525_600
    item_ref = resposta_schema["properties"]["itens"]["items"]["$ref"]
    item_schema = spec["components"]["schemas"][item_ref.rsplit("/", 1)[-1]]
    assert {
        "FonteAtiva", "EstadoEfetivo", "SituacaoDisparo", "UltimoDisparoEm",
        "ProximoDisparoEm",
        "AtrasoSegundos", "CronValido", "EstaAtivaEfetivamente",
        "versao_agenda", "versao_janela",
    } <= set(item_schema["required"])


    assert resposta_schema["properties"]["versao_contrato"]["const"] == 3
    assert not {"UltimaExecucaoEm", "ProximaJanela", "Atrasada"} & set(item_schema["properties"])

def test_execucoes_paginadas_com_drill():
    r = cliente.get("/api/execucoes?pagina=1&tamanho=5", headers=DEV_VIEWER)
    assert r.status_code == 200
    corpo = r.json()
    assert corpo["versao_contrato"] == 2
    assert corpo["tamanho"] == 5 and len(corpo["itens"]) <= 5 and corpo["total"] >= 1
    assert "TipoFonte" in corpo["itens"][0]
    execucao_id = corpo["itens"][0]["ExecucaoId"]
    d = cliente.get(f"/api/execucoes/{execucao_id}", headers=DEV_VIEWER)
    assert d.status_code == 200
    assert "erros" in d.json() and "reconciliacao" in d.json()
    assert "descartes" in d.json(), "A27 fase 2: o drill carrega a amostra de descartes"

    # CSV dos descartes: existe, e text/csv e traz o cabecalho do contrato
    csv = cliente.get(f"/api/execucoes/{execucao_id}/descartes/csv", headers=DEV_VIEWER)
    assert csv.status_code == 200 and "text/csv" in csv.headers["content-type"]
    assert "CodigoMotivo" in csv.text and "Dica" in csv.text
    assert cliente.get("/api/execucoes/999999999/descartes/csv",
                       headers=DEV_VIEWER).status_code == 404


def test_execucoes_v2_tipifica_openapi_e_preserva_ordinais_da_view():
    from conftest import TEST_DB, _connect

    fonte = _fonte_suite_da_arvore()
    resposta = cliente.get(
        "/api/execucoes",
        params={"fonte_id": fonte["FonteId"], "pagina": 1, "tamanho": 5},
        headers=DEV_VIEWER,
    )
    assert resposta.status_code == 200, resposta.text
    corpo = resposta.json()
    assert set(corpo) == {"versao_contrato", "itens", "total", "pagina", "tamanho"}
    assert corpo["versao_contrato"] == 2 and corpo["itens"]
    assert corpo["itens"][0]["TipoFonte"] == "SQLSERVER"

    spec = app.openapi()
    schema_resposta = spec["paths"]["/api/execucoes"]["get"]["responses"]["200"][
        "content"
    ]["application/json"]["schema"]
    assert schema_resposta["$ref"].endswith("/RespostaExecucoes")
    assert "versao_contrato" in spec["components"]["schemas"][
        "RespostaExecucoes"
    ]["required"]
    schema_linha = spec["components"]["schemas"]["LinhaExecucaoColeta"]
    assert "TipoFonte" in schema_linha["properties"]
    assert "TipoFonte" in schema_linha["required"]

    conexao = _connect(TEST_DB)
    try:
        cur = conexao.cursor()
        cur.execute("""
            SELECT name FROM sys.columns
            WHERE object_id = OBJECT_ID('pub.vExecucaoColeta') ORDER BY column_id
        """)
        assert [linha[0] for linha in cur.fetchall()] == [
            "ExecucaoId", "FonteId", "NomeFonte", "Ambiente", "NomeServidor",
            "Dominio", "Status", "TipoExecucao", "IniciadoEm", "EncerradoEm",
            "DuracaoSegundos", "LinhasColetadas", "LinhasDescartadas",
            "MensagemErro", "TipoFonte",
        ]
    finally:
        conexao.close()


@contextmanager
def _execucoes_w112_temporarias(linhas: list[dict]):
    """Cria historico isolado e o remove mesmo se uma assercao falhar."""
    from conftest import TEST_DB, _connect

    conexao = _connect(TEST_DB)
    conexao.autocommit = False
    execucao_ids: list[int] = []
    publicou = False
    try:
        cur = conexao.cursor()
        for linha in linhas:
            iniciado_em = linha.get("iniciado_em", "2099-01-02T03:04:05.123")
            cur.execute("""
                INSERT INTO ctrl.ExecucaoColeta
                    (FonteId, Dominio, TipoExecucao, Status, IniciadoEm, EncerradoEm,
                     LinhasColetadas, LinhasDescartadas, NomeColetor, MensagemErro)
                OUTPUT inserted.ExecucaoId
                VALUES
                    (?, ?, 'COMPLETA', ?, CONVERT(DATETIME2(3), ?),
                     DATEADD(SECOND, 1, CONVERT(DATETIME2(3), ?)),
                     10, ?, N'teste-w112', N'fixture-w112')
            """, linha.get("fonte_id"), linha["dominio"], linha["status"],
                        iniciado_em, iniciado_em, linha.get("descartadas"))
            execucao_ids.append(int(cur.fetchone()[0]))
        conexao.commit()
        publicou = True
        yield execucao_ids
    finally:
        try:
            conexao.rollback()
            if publicou and execucao_ids:
                cur = conexao.cursor()
                for execucao_id in execucao_ids:
                    cur.execute(
                        "DELETE FROM ctrl.ExecucaoColeta WHERE ExecucaoId = ?", execucao_id,
                    )
                conexao.commit()
        except Exception:
            try:
                conexao.rollback()
            except Exception:
                pass
            raise
        finally:
            conexao.close()


def test_execucoes_filtra_por_fonte_id_sem_misturar_homonimos_e_ordena_empates():
    fonte_base = _fonte_suite_da_arvore()
    with _fonte_homonima_privacidade_temporaria() as dados_fonte:
        fonte_homonima_id = dados_fonte["FonteId"]
        fixtures = [
            {"fonte_id": fonte_base["FonteId"], "dominio": "DETECCAO_PII",
             "status": "PARCIAL", "descartadas": 4},
            {"fonte_id": fonte_base["FonteId"], "dominio": "DETECCAO_PII",
             "status": "PARCIAL", "descartadas": 0},
            {"fonte_id": fonte_base["FonteId"], "dominio": "DETECCAO_PII",
             "status": "PARCIAL", "descartadas": 0},
            {"fonte_id": fonte_homonima_id, "dominio": "DETECCAO_PII",
             "status": "PARCIAL", "descartadas": 7},
            {"fonte_id": None, "dominio": "EXPURGO", "status": "IGNORADO",
             "descartadas": 1},
            {"fonte_id": None, "dominio": "EXPORT_LEDGER", "status": "IGNORADO",
             "descartadas": 0},
            {"fonte_id": None, "dominio": "DIGEST_LEDGER", "status": "IGNORADO",
             "descartadas": 0},
        ]
        with _execucoes_w112_temporarias(fixtures) as execucoes:
            (base_com_descarte, base_sem_descarte, base_sem_descarte_2,
             homonima, expurgo, export_ledger, digest_ledger) = execucoes
            filtros = {
                "fonte_id": fonte_base["FonteId"],
                "dominio": "  deteccao_pii  ",
                "status": "  parcial  ",
                "ambiente": "  dev  ",
                "com_descartes": "true",
                "tamanho": 500,
            }
            resposta = cliente.get("/api/execucoes", params=filtros, headers=DEV_VIEWER)
            assert resposta.status_code == 200, resposta.text
            itens_base = resposta.json()["itens"]
            assert [item["ExecucaoId"] for item in itens_base] == [base_com_descarte]
            assert itens_base[0]["TipoFonte"] == "SQLSERVER"

            filtros["com_descartes"] = "1"
            resposta_bool_numerico = cliente.get(
                "/api/execucoes", params=filtros, headers=DEV_VIEWER,
            )
            assert resposta_bool_numerico.status_code == 200
            assert resposta_bool_numerico.json() == resposta.json()

            filtros["fonte_id"] = fonte_homonima_id
            filtros["ambiente"] = "dev"
            resposta_homonima = cliente.get(
                "/api/execucoes", params=filtros, headers=DEV_VIEWER,
            )
            assert resposta_homonima.status_code == 200, resposta_homonima.text
            itens_homonima = resposta_homonima.json()["itens"]
            assert [item["ExecucaoId"] for item in itens_homonima] == [homonima]
            assert itens_homonima[0]["TipoFonte"] == "POSTGRES"
            for campo in ("NomeFonte", "Ambiente", "NomeServidor"):
                assert itens_homonima[0][campo] == itens_base[0][campo]

            empate_pagina_1 = cliente.get(
                "/api/execucoes",
                params={
                    "fonte_id": fonte_base["FonteId"],
                    "dominio": "DETECCAO_PII",
                    "status": "PARCIAL",
                    "pagina": 1,
                    "tamanho": 2,
                },
                headers=DEV_VIEWER,
            )
            empate_pagina_2 = cliente.get(
                "/api/execucoes",
                params={
                    "fonte_id": fonte_base["FonteId"],
                    "dominio": "DETECCAO_PII",
                    "status": "PARCIAL",
                    "pagina": 2,
                    "tamanho": 2,
                },
                headers=DEV_VIEWER,
            )
            assert empate_pagina_1.status_code == empate_pagina_2.status_code == 200
            ids_ordenados = [
                item["ExecucaoId"]
                for pagina in (empate_pagina_1, empate_pagina_2)
                for item in pagina.json()["itens"]
            ]
            assert ids_ordenados[:3] == [
                base_sem_descarte_2, base_sem_descarte, base_com_descarte,
            ]

            for dominio, execucao_id in zip(
                ("EXPURGO", "EXPORT_LEDGER", "DIGEST_LEDGER"),
                (expurgo, export_ledger, digest_ledger),
                strict=True,
            ):
                historico_interno = cliente.get(
                    "/api/execucoes",
                    params={"dominio": dominio.lower(), "status": "ignorado", "tamanho": 500},
                    headers=DEV_VIEWER,
                )
                assert historico_interno.status_code == 200, historico_interno.text
                item_interno = next(
                    item for item in historico_interno.json()["itens"]
                    if item["ExecucaoId"] == execucao_id
                )
                assert item_interno["FonteId"] is None
                assert item_interno["TipoFonte"] is None
                assert item_interno["NomeFonte"] == "(interno)"


def test_execucoes_preserva_outros_filtros_vazios_e_recusa_limites_invalidos():
    sem_filtros = cliente.get(
        "/api/execucoes", params={"tamanho": 5}, headers=DEV_VIEWER,
    )
    vazios = cliente.get(
        "/api/execucoes",
        params={"dominio": "", "status": "", "tamanho": 5},
        headers=DEV_VIEWER,
    )
    espacos = cliente.get(
        "/api/execucoes",
        params={"dominio": "   ", "status": "   ", "tamanho": 5},
        headers=DEV_VIEWER,
    )
    assert sem_filtros.status_code == vazios.status_code == espacos.status_code == 200
    assert sem_filtros.json() == vazios.json() == espacos.json()

    invalidos = [
        {"fonte_id": 0},
        {"dominio": "x" * 21},
        {"status": "x" * 13},
        {"ambiente": "x" * 21},
        {"ambiente": ""},
        {"ambiente": "   "},
        {"ambiente": "bad space"},
        {"ambiente": "UX2_NAO_CADASTRADO"},
        {"pagina": 0},
        {"tamanho": 501},
        {"com_descartes": "talvez"},
    ]
    for params in invalidos:
        resposta = cliente.get("/api/execucoes", params=params, headers=DEV_VIEWER)
        assert resposta.status_code == 422, (params, resposta.text)


def test_execucoes_total_e_itens_observam_o_mesmo_snapshot(monkeypatch):
    """Publicacao entre COUNT e itens nao pode produzir envelope impossivel."""
    from conftest import TEST_DB, _connect

    from govweb.db import leitura_snapshot as leitura_snapshot_real

    publicados: list[int] = []
    disparou = False

    class CursorInterceptado:
        def __init__(self, cur):
            self._cur = cur
            self._ultimo_sql = ""

        def execute(self, sql, *params):
            self._ultimo_sql = sql
            return self._cur.execute(sql, *params)

        def fetchone(self):
            nonlocal disparou
            linha = self._cur.fetchone()
            if not disparou and "SELECT COUNT(*) FROM (" in self._ultimo_sql:
                disparou = True
                escritor = _connect(TEST_DB)
                try:
                    cur = escritor.cursor()
                    cur.execute("""
                        INSERT INTO ctrl.ExecucaoColeta
                            (FonteId, Dominio, Status, IniciadoEm, EncerradoEm,
                             LinhasColetadas, LinhasDescartadas, NomeColetor)
                        OUTPUT inserted.ExecucaoId
                        VALUES (?, 'DETECCAO_PII', 'FALHOU',
                                CONVERT(DATETIME2(3), '2099-02-03T04:05:06.789'),
                                CONVERT(DATETIME2(3), '2099-02-03T04:05:07.789'),
                                0, 0, N'teste-w112-snapshot')
                    """, fonte_homonima_id)
                    publicados.append(int(cur.fetchone()[0]))
                finally:
                    escritor.close()
            return linha

        def __getattr__(self, nome):
            return getattr(self._cur, nome)

    @contextmanager
    def snapshot_interceptado():
        with leitura_snapshot_real() as cur:
            yield CursorInterceptado(cur)

    with _fonte_homonima_temporaria() as ids_fonte:
        fonte_homonima_id = ids_fonte[0]
        try:
            monkeypatch.setattr(rotas_modulo, "leitura_snapshot", snapshot_interceptado)
            resposta = cliente.get(
                "/api/execucoes",
                params={
                    "fonte_id": fonte_homonima_id,
                    "dominio": "DETECCAO_PII",
                    "status": "FALHOU",
                    "ambiente": "HMG",
                    "tamanho": 500,
                },
                headers=DEV_VIEWER,
            )
            assert resposta.status_code == 200, resposta.text
            assert publicados and resposta.json()["total"] == 0
            assert resposta.json()["itens"] == []
        finally:
            if publicados:
                conexao = _connect(TEST_DB)
                try:
                    conexao.cursor().execute(
                        "DELETE FROM ctrl.ExecucaoColeta WHERE ExecucaoId = ?", publicados[0],
                    )
                finally:
                    conexao.close()


@contextmanager
def _detalhe_execucao_w113_temporario():
    """Monta detalhe completo + rotina interna e remove toda a arvore ao sair."""
    from conftest import TEST_DB, _connect

    fonte = _fonte_suite_da_arvore()
    conexao = _connect(TEST_DB)
    conexao.autocommit = False
    ids: dict[str, int | list[int]] = {"erros": []}
    publicou = False
    try:
        cur = conexao.cursor()
        cur.execute("""
            INSERT INTO ctrl.ExecucaoColeta
                (FonteId, Dominio, TipoExecucao, Status, IniciadoEm, EncerradoEm,
                 LinhasColetadas, LinhasDescartadas, NomeColetor, VersaoColetor,
                 MensagemErro, Fase)
            OUTPUT inserted.ExecucaoId
            VALUES
                (?, 'CATALOGO', 'COMPLETA', 'CONCLUIDO',
                 CONVERT(DATETIME2(3), '2099-03-04T04:00:00.000'),
                 CONVERT(DATETIME2(3), '2099-03-04T04:00:05.000'),
                 20, 0, N'teste-w113-base', N'1.2.3', NULL, 'ENCERRADA')
        """, fonte["FonteId"])
        ids["base"] = int(cur.fetchone()[0])

        cur.execute("""
            INSERT INTO ctrl.CicloColeta
                (FonteId, Modo, Status, CatalogoExecucaoBaseId, CriadoEm,
                 IniciadoEm, AtualizadoEm, EncerradoEm)
            OUTPUT inserted.CicloId
            VALUES
                (?, 'CICLO_CONSISTENTE', 'CONCLUIDO', ?,
                 CONVERT(DATETIME2(3), '2099-03-04T05:00:00.000'),
                 CONVERT(DATETIME2(3), '2099-03-04T05:00:01.000'),
                 CONVERT(DATETIME2(3), '2099-03-04T05:06:18.000'),
                 CONVERT(DATETIME2(3), '2099-03-04T05:06:18.000'))
        """, fonte["FonteId"], ids["base"])
        ids["ciclo"] = int(cur.fetchone()[0])

        cur.execute("""
            INSERT INTO ctrl.ExecucaoColeta
                (FonteId, Dominio, TipoExecucao, Status, IniciadoEm, EncerradoEm,
                 LinhasColetadas, LinhasDescartadas, NomeColetor, VersaoColetor,
                 MensagemErro, HeartbeatEm, CicloId, CatalogoExecucaoBaseId, Fase)
            OUTPUT inserted.ExecucaoId
            VALUES
                (?, 'SEGURANCA', 'INCREMENTAL', 'PARCIAL',
                 CONVERT(DATETIME2(3), '2099-03-04T05:06:07.123'),
                 CONVERT(DATETIME2(3), '2099-03-04T05:06:17.123'),
                 42, 3, N'py-govcollector', N'1.2.3', N'falha agregada',
                 CONVERT(DATETIME2(3), '2099-03-04T05:06:16.123'), ?, ?, 'ENCERRADA')
        """, fonte["FonteId"], ids["ciclo"], ids["base"])
        ids["detalhe"] = int(cur.fetchone()[0])

        cur.execute("""
            INSERT INTO ctrl.ExecucaoColeta
                (FonteId, Dominio, TipoExecucao, Status, IniciadoEm, EncerradoEm,
                 LinhasColetadas, LinhasDescartadas, NomeColetor)
            OUTPUT inserted.ExecucaoId
            VALUES
                (NULL, 'EXPURGO', 'COMPLETA', 'IGNORADO',
                 CONVERT(DATETIME2(3), '2099-03-04T06:00:00.000'),
                 CONVERT(DATETIME2(3), '2099-03-04T06:00:01.000'),
                 7, 11, N'ctrl.sp_Expurgar')
        """)
        ids["interno"] = int(cur.fetchone()[0])

        for contexto, numero, mensagem in (
            ("SEGURANCA:z", None, None),
            ("SEGURANCA:a", 50002, "falha granular"),
        ):
            cur.execute("""
                INSERT INTO ctrl.ErroColeta
                    (ExecucaoId, Contexto, NumeroErro, MensagemErro, CapturadoEm)
                OUTPUT inserted.ErroId
                VALUES (?, ?, ?, ?, CONVERT(DATETIME2(3), '2099-03-04T05:06:15.000'))
            """, ids["detalhe"], contexto, numero, mensagem)
            erros = ids["erros"]
            assert isinstance(erros, list)
            erros.append(int(cur.fetchone()[0]))

        cur.execute("""
            INSERT INTO ctrl.Reconciliacao
                (ExecucaoId, Entidade, LinhasRecebidas, LinhasDescartadas, RegistradoEm)
            VALUES
                (?, 'seg.Zeta', 5, 0, CONVERT(DATETIME2(3), '2099-03-04T05:06:16.000')),
                (?, 'seg.Alfa', 10, 3, CONVERT(DATETIME2(3), '2099-03-04T05:06:16.000'))
        """, ids["detalhe"], ids["detalhe"])
        cur.execute("""
            INSERT INTO ctrl.LinhaDescartada
                (ExecucaoId, Entidade, CodigoMotivo, NomeBanco, NomeEsquema,
                 NomeObjeto, NomeColuna, Detalhe, RegistradoEm)
            VALUES
                (?, 'seg.Permissao', 'SEM_OBJETO', N'BancoZ', N'dbo', N'Tabela',
                 N'Coluna', N'z', CONVERT(DATETIME2(3), '2099-03-04T05:06:16.000')),
                (?, 'seg.Permissao', 'SEM_OBJETO', N'BancoA', N'dbo', N'Tabela',
                 N'Coluna', N'a', CONVERT(DATETIME2(3), '2099-03-04T05:06:16.000'))
        """, ids["detalhe"], ids["detalhe"])
        conexao.commit()
        publicou = True
        yield {**ids, "fonte": fonte}
    finally:
        try:
            conexao.rollback()
            if publicou:
                cur = conexao.cursor()
                for tabela in ("LinhaDescartada", "Reconciliacao", "ErroColeta"):
                    cur.execute(
                        f"DELETE FROM ctrl.{tabela} WHERE ExecucaoId IN (?, ?)",
                        ids["detalhe"], ids["interno"],
                    )
                cur.execute(
                    "DELETE FROM ctrl.ExecucaoColeta WHERE ExecucaoId IN (?, ?)",
                    ids["detalhe"], ids["interno"],
                )
                cur.execute("DELETE FROM ctrl.CicloColeta WHERE CicloId = ?", ids["ciclo"])
                cur.execute("DELETE FROM ctrl.ExecucaoColeta WHERE ExecucaoId = ?", ids["base"])
                conexao.commit()
        finally:
            conexao.close()


def test_detalhe_execucao_v2_tipifica_openapi_e_view_aditiva():
    from conftest import TEST_DB, _connect

    spec = app.openapi()
    schema_resposta = spec["paths"]["/api/execucoes/{execucao_id}"]["get"]["responses"]["200"][
        "content"
    ]["application/json"]["schema"]
    assert {item["$ref"].rsplit("/", 1)[1] for item in schema_resposta["anyOf"]} == {
        "RespostaDetalheExecucao", "RespostaDetalheExecucaoLocal",
    }
    schemas = spec["components"]["schemas"]
    detalhe = schemas["RespostaDetalheExecucao"]
    detalhe_local = schemas["RespostaDetalheExecucaoLocal"]
    assert detalhe["properties"]["versao_contrato"]["const"] == 2
    assert detalhe_local["properties"]["versao_contrato"]["const"] == 3
    for campo in ("erros", "reconciliacao", "descartes"):
        # Legado continua com listas; so v3 distingue inacessivel de lista vazia.
        assert detalhe["properties"][campo]["type"] == "array"
        assert {item["type"] for item in detalhe_local["properties"][campo]["anyOf"]} == {
            "array", "null",
        }
    obrigatorios = set(detalhe["required"])
    assert {
        "versao_contrato", "ExecucaoId", "FonteId", "TipoFonte", "NomeColetor",
        "VersaoColetor", "HeartbeatEm", "CicloId", "CatalogoExecucaoBaseId",
        "Fase", "erros", "reconciliacao", "descartes",
    } <= obrigatorios
    assert "MensagemErro" in schemas["ErroDetalheExecucao"]["required"]

    conexao = _connect(TEST_DB)
    try:
        cur = conexao.cursor()
        cur.execute("""
            SELECT name FROM sys.columns
            WHERE object_id = OBJECT_ID('pub.vExecucaoDetalhe') ORDER BY column_id
        """)
        assert [linha[0] for linha in cur.fetchall()] == [
            "ExecucaoId", "FonteId", "NomeFonte", "Ambiente", "NomeServidor",
            "Dominio", "Status", "TipoExecucao", "IniciadoEm", "EncerradoEm",
            "DuracaoSegundos", "LinhasColetadas", "LinhasDescartadas",
            "MensagemErro", "TipoFonte", "NomeColetor", "VersaoColetor",
            "HeartbeatEm", "CicloId", "CatalogoExecucaoBaseId", "Fase",
        ]
    finally:
        conexao.close()


def test_detalhe_execucao_v2_preserva_shape_rbac_nulos_e_ordem():
    with _detalhe_execucao_w113_temporario() as dados:
        execucao_id = dados["detalhe"]
        respostas = [
            cliente.get(f"/api/execucoes/{execucao_id}", headers=headers)
            for headers in (DEV_VIEWER, DEV_OPERADOR, DEV_CURADOR, DEV_ADMIN)
        ]
        assert all(resposta.status_code == 200 for resposta in respostas)
        assert all(resposta.json() == respostas[0].json() for resposta in respostas[1:])
        corpo = respostas[0].json()
        assert set(corpo) == {
            "ExecucaoId", "FonteId", "NomeFonte", "Ambiente", "NomeServidor",
            "Dominio", "Status", "TipoExecucao", "IniciadoEm", "EncerradoEm",
            "DuracaoSegundos", "LinhasColetadas", "LinhasDescartadas",
            "MensagemErro", "TipoFonte", "versao_contrato", "NomeColetor",
            "VersaoColetor", "HeartbeatEm", "CicloId", "CatalogoExecucaoBaseId",
            "Fase", "erros", "reconciliacao", "descartes", "diagnostico_disponivel",
        }
        assert corpo["versao_contrato"] == 2
        assert corpo["diagnostico_disponivel"] is True
        assert corpo["ExecucaoId"] == execucao_id
        assert corpo["FonteId"] == dados["fonte"]["FonteId"]
        assert corpo["NomeFonte"] == "suite-base"
        assert corpo["TipoFonte"] == "SQLSERVER"
        assert corpo["Ambiente"] == "DEV"
        assert corpo["NomeServidor"] == "suite-host,1433"
        assert corpo["Dominio"] == "SEGURANCA" and corpo["Status"] == "PARCIAL"
        assert corpo["TipoExecucao"] == "INCREMENTAL" and corpo["DuracaoSegundos"] == 10
        assert corpo["LinhasColetadas"] == 42 and corpo["LinhasDescartadas"] == 3
        assert corpo["NomeColetor"] == "py-govcollector"
        assert corpo["VersaoColetor"] == "1.2.3"
        assert corpo["CicloId"] == dados["ciclo"]
        assert corpo["CatalogoExecucaoBaseId"] == dados["base"]
        assert corpo["Fase"] == "ENCERRADA"
        assert corpo["HeartbeatEm"].startswith("2099-03-04T05:06:16.123")

        erros = dados["erros"]
        assert isinstance(erros, list)
        assert [erro["ErroId"] for erro in corpo["erros"]] == erros
        assert corpo["erros"][0]["MensagemErro"] is None
        assert corpo["erros"][0]["NumeroErro"] is None
        assert [item["Entidade"] for item in corpo["reconciliacao"]] == [
            "seg.Alfa", "seg.Zeta",
        ]
        assert all("RegistradoEm" in item for item in corpo["reconciliacao"])
        assert [item["NomeBanco"] for item in corpo["descartes"]] == ["BancoA", "BancoZ"]
        assert all("RegistradoEm" in item for item in corpo["descartes"])

        interno = cliente.get(
            f"/api/execucoes/{dados['interno']}", headers=DEV_VIEWER,
        )
        assert interno.status_code == 200, interno.text
        corpo_interno = interno.json()
        assert corpo_interno["FonteId"] is None and corpo_interno["NomeFonte"] == "(interno)"
        for campo in (
            "TipoFonte", "Ambiente", "NomeServidor", "VersaoColetor", "HeartbeatEm",
            "CicloId", "CatalogoExecucaoBaseId", "Fase", "MensagemErro",
        ):
            assert corpo_interno[campo] is None
        assert corpo_interno["erros"] == []
        assert corpo_interno["reconciliacao"] == []
        assert corpo_interno["descartes"] == []

        assert cliente.get(f"/api/execucoes/{execucao_id}").status_code == 401


def test_detalhe_execucao_e_csv_validam_bigint_404_e_ordem():
    caminhos = (
        "/api/execucoes/{id}",
        "/api/execucoes/{id}/descartes/csv",
    )
    for caminho in caminhos:
        assert cliente.get(
            caminho.format(id=9_223_372_036_854_775_807), headers=DEV_VIEWER,
        ).status_code == 404
        for invalido in (0, -1, 9_223_372_036_854_775_808, "nao-numero"):
            assert cliente.get(
                caminho.format(id=invalido), headers=DEV_VIEWER,
            ).status_code == 422

    with _detalhe_execucao_w113_temporario() as dados:
        resposta = cliente.get(
            f"/api/execucoes/{dados['detalhe']}/descartes/csv", headers=DEV_VIEWER,
        )
        assert resposta.status_code == 200
        linhas = list(csv.DictReader(
            io.StringIO(resposta.content.decode("utf-8-sig")), delimiter=";",
        ))
        assert [linha["NomeBanco"] for linha in linhas[:2]] == ["BancoA", "BancoZ"]
        assert linhas[2]["Entidade"].startswith("AMOSTRA: 2 de 3 descartes")


def test_detalhe_execucao_observa_um_snapshot_unico(monkeypatch):
    from conftest import TEST_DB, _connect

    from govweb.db import leitura_snapshot as leitura_snapshot_real

    disparou = False
    erros_publicados: list[int] = []

    class CursorInterceptado:
        def __init__(self, cur):
            self._cur = cur
            self._ultimo_sql = ""

        def execute(self, sql, *params):
            self._ultimo_sql = sql
            return self._cur.execute(sql, *params)

        def fetchall(self):
            nonlocal disparou
            linhas = self._cur.fetchall()
            if not disparou and "FROM pub.vExecucaoDetalhe" in self._ultimo_sql:
                disparou = True
                with closing(_connect(TEST_DB)) as escritor, closing(escritor.cursor()) as cur:
                    cur.execute("""
                        INSERT INTO ctrl.ErroColeta
                            (ExecucaoId, Contexto, NumeroErro, MensagemErro, CapturadoEm)
                        OUTPUT inserted.ErroId
                        VALUES (?, N'CONCORRENTE', 59999, N'publicado entre SELECTs',
                                CONVERT(DATETIME2(3), '2099-03-04T05:06:15.000'))
                    """, execucao_id)
                    erros_publicados.append(int(cur.fetchone()[0]))
                    # Drenar OUTPUT conclui o autocommit sob MARS antes da proxima leitura.
                    while cur.nextset():
                        pass
            return linhas

        def __getattr__(self, nome):
            return getattr(self._cur, nome)

    @contextmanager
    def snapshot_interceptado():
        with leitura_snapshot_real() as cur:
            yield CursorInterceptado(cur)

    with _detalhe_execucao_w113_temporario() as dados:
        execucao_id = dados["detalhe"]
        monkeypatch.setattr(rotas_modulo, "leitura_snapshot", snapshot_interceptado)
        primeira = cliente.get(f"/api/execucoes/{execucao_id}", headers=DEV_VIEWER)
        assert primeira.status_code == 200, primeira.text
        assert erros_publicados
        ids_primeira = [erro["ErroId"] for erro in primeira.json()["erros"]]
        assert erros_publicados[0] not in ids_primeira

        segunda = cliente.get(f"/api/execucoes/{execucao_id}", headers=DEV_VIEWER)
        assert segunda.status_code == 200, segunda.text
        assert erros_publicados[0] in [erro["ErroId"] for erro in segunda.json()["erros"]]


def _fonte_suite_da_arvore() -> dict:
    resposta = cliente.get("/api/catalogo/arvore", headers=DEV_VIEWER)
    assert resposta.status_code == 200, resposta.text
    corpo = resposta.json()
    assert set(corpo) == {"versao_contrato", "nivel", "itens", "total"}
    assert corpo["versao_contrato"] == 2 and corpo["nivel"] == "fonte"
    assert corpo["total"] == len(corpo["itens"]) >= 1
    return next(item for item in corpo["itens"] if item["Nome"] == "suite-base")


def test_catalogo_arvore_e_busca_usam_fonte_id_e_preservam_nome_legado():
    fonte = _fonte_suite_da_arvore()
    assert set(fonte) == {"FonteId", "Nome", "Ambiente", "NomeServidor", "Objetos"}
    assert isinstance(fonte["FonteId"], int)
    assert fonte["Ambiente"] == "DEV" and fonte["NomeServidor"] == "suite-host,1433"

    canonica = cliente.get(
        "/api/catalogo/arvore", params={"fonte_id": fonte["FonteId"]}, headers=DEV_VIEWER,
    )
    legada = cliente.get(
        # Caixa e acento diferentes provam que a resolucao e da collation CI_AI
        # do SQL Server, e nao uma aproximacao em JavaScript/Python.
        "/api/catalogo/arvore", params={"fonte": "SUÍTE-BASE"}, headers=DEV_VIEWER,
    )
    assert canonica.status_code == legada.status_code == 200
    corpo_legado = legada.json()
    assert corpo_legado.pop("fonte_id_resolvido") == fonte["FonteId"]
    assert canonica.json() == corpo_legado
    assert canonica.json()["nivel"] == "banco" and canonica.json()["itens"]

    ausente = cliente.get(
        "/api/catalogo/arvore",
        params={"fonte": "rotulo-legado-inexistente"}, headers=DEV_VIEWER,
    )
    assert ausente.status_code == 200
    assert ausente.json() == {
        "versao_contrato": 2,
        "nivel": "banco",
        "itens": [],
        "total": 0,
        "fonte_id_resolvido": None,
    }

    busca = cliente.get(
        "/api/catalogo/busca",
        params={"q": "Fonte", "fonte_id": fonte["FonteId"], "pagina": 1, "tamanho": 10},
        headers=DEV_VIEWER,
    )
    busca_legada = cliente.get(
        "/api/catalogo/busca",
        params={"q": "Fonte", "fonte": fonte["Nome"], "pagina": 1, "tamanho": 10},
        headers=DEV_VIEWER,
    )
    assert busca.status_code == busca_legada.status_code == 200
    assert busca.json() == busca_legada.json()
    assert busca.json()["total"] >= 1
    assert all(item["FonteId"] == fonte["FonteId"] for item in busca.json()["itens"])

    # Quando ambos chegam, o ID e canonico; o rotulo legado nao pode redireciona-lo.
    com_rotulo_divergente = cliente.get(
        "/api/catalogo/busca",
        params={"q": "Fonte", "fonte_id": fonte["FonteId"], "fonte": "outro-rotulo"},
        headers=DEV_VIEWER,
    )
    assert com_rotulo_divergente.status_code == 200
    assert com_rotulo_divergente.json()["total"] == busca.json()["total"]
    assert cliente.get("/api/catalogo/busca?q=a", headers=DEV_VIEWER).status_code == 422


@pytest.mark.parametrize(
    ("caminho", "parametros_escopo"),
    [
        ("/api/catalogo/arvore", {}),
        (
            "/api/catalogo/diagrama",
            {"banco": "SuiteBanco", "esquema": "dbo"},
        ),
    ],
)
def test_catalogo_fonte_id_prevalece_sobre_nome_divergente(
    caminho, parametros_escopo,
):
    fonte = _fonte_suite_da_arvore()
    parametros = {"fonte_id": fonte["FonteId"], **parametros_escopo}

    canonica = cliente.get(caminho, params=parametros, headers=DEV_VIEWER)
    com_rotulo_divergente = cliente.get(
        caminho,
        params={**parametros, "fonte": "rotulo-legado-divergente"},
        headers=DEV_VIEWER,
    )

    assert canonica.status_code == com_rotulo_divergente.status_code == 200
    assert com_rotulo_divergente.json() == canonica.json()


def test_catalogo_arvore_v2_valida_hierarquia_e_pagina_objetos_com_ordem_estavel():
    fonte = _fonte_suite_da_arvore()
    bancos = cliente.get(
        "/api/catalogo/arvore", params={"fonte_id": fonte["FonteId"]}, headers=DEV_VIEWER,
    ).json()
    assert set(bancos) == {"versao_contrato", "nivel", "itens", "total"}
    assert bancos["nivel"] == "banco" and bancos["total"] == len(bancos["itens"])
    banco = next(item["Nome"] for item in bancos["itens"] if item["Nome"] == "SuiteBanco")

    esquemas = cliente.get(
        "/api/catalogo/arvore",
        params={"fonte_id": fonte["FonteId"], "banco": banco},
        headers=DEV_VIEWER,
    ).json()
    assert set(esquemas) == {"versao_contrato", "nivel", "itens", "total"}
    assert esquemas["nivel"] == "esquema" and esquemas["total"] == len(esquemas["itens"])
    esquema = next(item["Nome"] for item in esquemas["itens"] if item["Nome"] == "dbo")

    params = {"fonte_id": fonte["FonteId"], "banco": banco, "esquema": esquema}
    completa = cliente.get(
        "/api/catalogo/arvore", params={**params, "tamanho": 500}, headers=DEV_VIEWER,
    )
    assert completa.status_code == 200, completa.text
    corpo = completa.json()
    assert set(corpo) == {
        "versao_contrato", "nivel", "itens", "total", "pagina", "tamanho",
    }
    assert corpo["versao_contrato"] == 2 and corpo["nivel"] == "objeto"
    assert corpo["pagina"] == 1 and corpo["tamanho"] == 500
    assert corpo["total"] == len(corpo["itens"]) >= 5

    # Python nao reproduz a collation do SQL Server. O proprio banco e o
    # oraculo da ordem CI_AI, incluindo o desempate unico por ObjetoId.
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute("""
            SELECT Nome, ObjetoId FROM (
                SELECT DISTINCT Nome = NomeObjeto, ObjetoId
                FROM pub.vCatalogoDados
                WHERE FonteId = ? AND NomeBanco = ? AND NomeEsquema = ?
            ) AS objetos
            ORDER BY Nome COLLATE Latin1_General_CI_AI, ObjetoId
        """, fonte["FonteId"], banco, esquema)
        ordem_esperada = [(linha.Nome, int(linha.ObjetoId)) for linha in cur.fetchall()]
    assert [(item["Nome"], item["ObjetoId"]) for item in corpo["itens"]] == ordem_esperada

    primeira = cliente.get(
        "/api/catalogo/arvore", params={**params, "pagina": 1, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    repetida = cliente.get(
        "/api/catalogo/arvore", params={**params, "pagina": 1, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    segunda = cliente.get(
        "/api/catalogo/arvore", params={**params, "pagina": 2, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    assert primeira.status_code == repetida.status_code == segunda.status_code == 200
    assert primeira.json() == repetida.json()
    assert primeira.json()["total"] == segunda.json()["total"] == corpo["total"]
    ids_primeira = {item["ObjetoId"] for item in primeira.json()["itens"]}
    ids_segunda = {item["ObjetoId"] for item in segunda.json()["itens"]}
    assert len(ids_primeira) == len(ids_segunda) == 2 and ids_primeira.isdisjoint(ids_segunda)

    assert cliente.get(
        "/api/catalogo/arvore", params={"banco": banco}, headers=DEV_VIEWER,
    ).status_code == 422
    assert cliente.get(
        "/api/catalogo/arvore",
        params={"fonte_id": fonte["FonteId"], "esquema": esquema}, headers=DEV_VIEWER,
    ).status_code == 422
    assert cliente.get(
        "/api/catalogo/arvore", params={**params, "pagina": 0}, headers=DEV_VIEWER,
    ).status_code == 422
    assert cliente.get(
        "/api/catalogo/arvore", params={**params, "tamanho": 501}, headers=DEV_VIEWER,
    ).status_code == 422


def test_leitura_snapshot_preserva_uma_publicacao_entre_statements():
    """RCSI sozinho mudaria a fotografia depois do commit concorrente."""
    from conftest import TEST_DB, _connect

    from govweb.db import cursor, leitura_snapshot

    fonte = _fonte_suite_da_arvore()
    filtro = (fonte["FonteId"], "SuiteBanco", "dbo")
    sql_total = (
        "SELECT COUNT(DISTINCT ObjetoId) FROM pub.vCatalogoDados "
        "WHERE FonteId = ? AND NomeBanco = ? AND NomeEsquema = ?"
    )
    escritor = _connect(TEST_DB)
    escritor.autocommit = False
    objeto_id: int | None = None
    publicado = False
    try:
        with leitura_snapshot() as cur:
            cur.execute(sql_total, *filtro)
            total_inicial = int(cur.fetchone()[0])

            cur_escritor = escritor.cursor()
            cur_escritor.execute("""
                DECLARE @EsquemaId INT, @ExecucaoId BIGINT;
                SELECT TOP (1) @EsquemaId = e.EsquemaId,
                               @ExecucaoId = o.UltimaExecucaoId
                FROM cat.Objeto AS o
                JOIN cat.Esquema AS e ON e.EsquemaId = o.EsquemaId
                JOIN cat.BancoDados AS b ON b.BancoDadosId = e.BancoDadosId
                JOIN cat.Instancia AS i ON i.InstanciaId = b.InstanciaId
                WHERE i.FonteId = ? AND b.NomeBanco = ? AND e.NomeEsquema = ?
                ORDER BY o.ObjetoId;

                INSERT INTO cat.Objeto
                    (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, HashLinha,
                     PrimeiraExecucaoId, UltimaExecucaoId)
                OUTPUT inserted.ObjetoId
                VALUES
                    (@EsquemaId, 909099, N'ObjetoSnapshotConcorrente', 'U ',
                     HASHBYTES('SHA2_256', N'fixture-snapshot-concorrente'),
                     @ExecucaoId, @ExecucaoId);
            """, *filtro)
            objeto_id = int(cur_escritor.fetchone()[0])
            escritor.commit()
            publicado = True

            cur.execute(sql_total, *filtro)
            assert int(cur.fetchone()[0]) == total_inicial

        with cursor() as cur:
            cur.execute(sql_total, *filtro)
            assert int(cur.fetchone()[0]) == total_inicial + 1
            cur.execute("""
                SELECT transaction_isolation_level
                FROM sys.dm_exec_sessions WHERE session_id = @@SPID
            """)
            assert int(cur.fetchone()[0]) == 2  # READ COMMITTED, nao SNAPSHOT (5)
    finally:
        try:
            escritor.rollback()
            if publicado and objeto_id is not None:
                escritor.cursor().execute(
                    "DELETE FROM cat.Objeto WHERE ObjetoId = ?", objeto_id,
                )
                escritor.commit()
        except Exception:
            try:
                escritor.rollback()
            except Exception:
                pass
            raise
        finally:
            escritor.close()


@contextmanager
def _fonte_homonima_temporaria():
    """Publica uma segunda `suite-base` e sempre restaura o metastore da suite."""
    from conftest import TEST_DB, _connect

    conexao = _connect(TEST_DB)
    conexao.autocommit = False
    ids: tuple[int, int, int, int, int] | None = None
    try:
        cur = conexao.cursor()
        cur.execute("""
            SET NOCOUNT ON;
            DECLARE @FonteId INT, @InstanciaId INT, @BancoId INT, @EsquemaId INT,
                    @ObjetoId BIGINT, @ExecucaoId BIGINT;
            SELECT TOP (1) @ExecucaoId = ExecucaoId
            FROM ctrl.ExecucaoColeta ORDER BY ExecucaoId;

            INSERT INTO ctrl.Fonte (TipoFonte, NomeFonte, NomeServidor, Ambiente)
            VALUES ('SQLSERVER', N'suite-base', N'suite-homonima,1433', 'HMG');
            SET @FonteId = SCOPE_IDENTITY();
            INSERT INTO cat.Instancia
                (FonteId, NomeServidor, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@FonteId, N'suite-homonima,1433', HASHBYTES('SHA2_256', N'homonima-instancia'),
                 @ExecucaoId, @ExecucaoId);
            SET @InstanciaId = SCOPE_IDENTITY();
            INSERT INTO cat.BancoDados
                (InstanciaId, NomeBanco, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@InstanciaId, N'BancoHomonimo', HASHBYTES('SHA2_256', N'homonima-banco'),
                 @ExecucaoId, @ExecucaoId);
            SET @BancoId = SCOPE_IDENTITY();
            INSERT INTO cat.Esquema
                (BancoDadosId, NomeEsquema, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@BancoId, N'dbo', HASHBYTES('SHA2_256', N'homonima-esquema'),
                 @ExecucaoId, @ExecucaoId);
            SET @EsquemaId = SCOPE_IDENTITY();
            INSERT INTO cat.Objeto
                (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, HashLinha,
                 PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@EsquemaId, 909001, N'FonteHomonima', 'U ',
                 HASHBYTES('SHA2_256', N'homonima-objeto'), @ExecucaoId, @ExecucaoId);
            SET @ObjetoId = SCOPE_IDENTITY();
            SELECT @FonteId, @InstanciaId, @BancoId, @EsquemaId, @ObjetoId;
        """)
        ids = tuple(map(int, cur.fetchone()))
        conexao.commit()
        yield ids
    finally:
        try:
            # Remove qualquer setup incompleto antes de tentar limpar a fixture
            # ja publicada. Assim uma falha no INSERT nao contamina outros testes.
            try:
                conexao.rollback()
            except Exception:
                pass
            if ids is not None:
                fonte_id, instancia_id, banco_id, esquema_id, objeto_id = ids
                cur = conexao.cursor()
                cur.execute("""
                    DELETE FROM cat.Objeto WHERE ObjetoId = ?;
                    DELETE FROM cat.Esquema WHERE EsquemaId = ?;
                    DELETE FROM cat.BancoDados WHERE BancoDadosId = ?;
                    DELETE FROM cat.Instancia WHERE InstanciaId = ?;
                    DELETE FROM ctrl.Fonte WHERE FonteId = ?;
                """, objeto_id, esquema_id, banco_id, instancia_id, fonte_id)
                conexao.commit()
        except Exception:
            try:
                conexao.rollback()
            except Exception:
                pass
            raise
        finally:
            conexao.close()


@contextmanager
def _fonte_homonima_privacidade_temporaria():
    """Cria dados LGPD em fonte homonima com o mesmo ambiente e banco da base.

    A coincidencia completa dos rotulos prova que cobertura e filtros dependem
    de FonteId, nao de uma combinacao visual que ainda possa colidir.
    """
    from conftest import TEST_DB, _connect

    conexao = _connect(TEST_DB)
    conexao.autocommit = False
    ids: tuple[int, int, int, int, int, int, int] | None = None
    try:
        cur = conexao.cursor()
        cur.execute("""
            SET NOCOUNT ON;
            DECLARE @FonteId INT, @InstanciaId INT, @BancoId BIGINT,
                    @EsquemaId BIGINT, @ObjetoId BIGINT, @ColunaId BIGINT,
                    @CandidatoId BIGINT, @ExecucaoId BIGINT;
            SELECT TOP (1) @ExecucaoId = ExecucaoId
            FROM ctrl.ExecucaoColeta ORDER BY ExecucaoId;

            INSERT INTO ctrl.Fonte (TipoFonte, NomeFonte, NomeServidor, Ambiente)
            VALUES ('POSTGRES', N'suite-base', N'suite-host,1433', 'DEV');
            SET @FonteId = SCOPE_IDENTITY();
            INSERT INTO cat.Instancia
                (FonteId, NomeServidor, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@FonteId, N'suite-host,1433',
                 HASHBYTES('SHA2_256', N'privacidade-homonima-instancia'),
                 @ExecucaoId, @ExecucaoId);
            SET @InstanciaId = SCOPE_IDENTITY();
            INSERT INTO cat.BancoDados
                (InstanciaId, NomeBanco, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@InstanciaId, N'SuiteBanco',
                 HASHBYTES('SHA2_256', N'privacidade-homonima-banco'),
                 @ExecucaoId, @ExecucaoId);
            SET @BancoId = SCOPE_IDENTITY();
            INSERT INTO cat.Esquema
                (BancoDadosId, NomeEsquema, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@BancoId, N'dbo', HASHBYTES('SHA2_256', N'privacidade-homonima-esquema'),
                 @ExecucaoId, @ExecucaoId);
            SET @EsquemaId = SCOPE_IDENTITY();
            INSERT INTO cat.Objeto
                (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, HashLinha,
                 PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@EsquemaId, 909101, N'PrivacidadeHomonima', 'U ',
                 HASHBYTES('SHA2_256', N'privacidade-homonima-objeto'),
                 @ExecucaoId, @ExecucaoId);
            SET @ObjetoId = SCOPE_IDENTITY();
            INSERT INTO cat.Coluna
                (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado, TamanhoMaximo,
                 HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
            VALUES
                (@ObjetoId, N'DadoPessoalHomonimo', 1, N'nvarchar', 200,
                 HASHBYTES('SHA2_256', N'privacidade-homonima-coluna'),
                 @ExecucaoId, @ExecucaoId);
            SET @ColunaId = SCOPE_IDENTITY();
            INSERT INTO clsf.CandidatoPii
                (ColunaId, PadraoDetectado, CategoriaLgpd, Confianca,
                 ExecucaoDeteccaoId, StatusRevisao)
            VALUES
                (@ColunaId, N'privacidade_homonima', 'PESSOAL', 97.00,
                 @ExecucaoId, 'PENDENTE');
            SET @CandidatoId = SCOPE_IDENTITY();
            SELECT @FonteId, @InstanciaId, @BancoId, @EsquemaId, @ObjetoId,
                   @ColunaId, @CandidatoId;
        """)
        ids = tuple(map(int, cur.fetchone()))
        conexao.commit()
    except Exception:
        conexao.rollback()
        raise
    finally:
        # Devolva a sessao ao pool fora de transacao. Uma conexao reaproveitada
        # com timestamp transacional antigo quebra DML temporal com erro 13535.
        try:
            conexao.autocommit = True
        except Exception:
            pass
        conexao.close()

    try:
        fonte_id, instancia_id, banco_id, esquema_id, objeto_id, coluna_id, candidato_id = ids
        yield {
            "FonteId": fonte_id,
            "BancoDadosId": banco_id,
            "EsquemaId": esquema_id,
            "ObjetoId": objeto_id,
            "ColunaId": coluna_id,
            "CandidatoPiiId": candidato_id,
        }
    finally:
        # O DELETE da tabela temporal precisa iniciar depois do periodo da
        # versao criada pela API. Em autocommit cada tentativa recebe um novo
        # transaction timestamp; o retry cobre a borda de arredondamento do
        # DATETIME2(3) sem manter uma transacao velha durante a espera.
        import time
        limpeza = _connect(TEST_DB)
        try:
            cur = limpeza.cursor()
            # A primeira transacao curta renova o transaction timestamp caso o
            # Driver Manager tenha entregue uma sessao fisica do pool.
            cur.execute("SELECT SYSUTCDATETIME()")
            cur.fetchone()
            for tentativa in range(5):
                try:
                    cur.execute(
                        "DELETE FROM clsf.MarcacaoCatalogo WHERE ColunaId = ?",
                        coluna_id,
                    )
                    break
                except pyodbc.ProgrammingError as exc:
                    if "13535" not in str(exc) or tentativa == 4:
                        raise
                    time.sleep(0.05 * (tentativa + 1))

            limpeza.autocommit = False
            cur.execute("""
                DELETE FROM clsf.CandidatoPii WHERE CandidatoPiiId = ?;
                DELETE FROM cat.Coluna WHERE ColunaId = ?;
                DELETE FROM cat.Objeto WHERE ObjetoId = ?;
                DELETE FROM cat.Esquema WHERE EsquemaId = ?;
                DELETE FROM cat.BancoDados WHERE BancoDadosId = ?;
                DELETE FROM cat.Instancia WHERE InstanciaId = ?;
                DELETE FROM ctrl.Fonte WHERE FonteId = ?;
            """, candidato_id, coluna_id, objeto_id, esquema_id, banco_id,
                 instancia_id, fonte_id)
            limpeza.commit()
        except Exception:
            limpeza.rollback()
            raise
        finally:
            try:
                limpeza.autocommit = True
            except Exception:
                pass
            limpeza.close()


def test_nome_de_fonte_homonimo_exige_fonte_id_sem_misturar_catalogos():
    """O adaptador legado por rotulo so e seguro quando resolve uma fonte."""
    fonte_original = _fonte_suite_da_arvore()

    with _fonte_homonima_temporaria() as ids:
        fonte_id, _, _, _, _ = ids
        raiz = cliente.get("/api/catalogo/arvore", headers=DEV_VIEWER)
        assert raiz.status_code == 200, raiz.text
        homonimas = [item for item in raiz.json()["itens"] if item["Nome"] == "suite-base"]
        assert {item["FonteId"] for item in homonimas} == {
            fonte_original["FonteId"], fonte_id,
        }

        chamadas_legadas = [
            ("/api/catalogo/arvore", {"fonte": "suite-base"}),
            ("/api/catalogo/busca", {"q": "Fonte", "fonte": "suite-base"}),
            (
                "/api/catalogo/diagrama",
                {"fonte": "suite-base", "banco": "SuiteBanco", "esquema": "dbo"},
            ),
        ]
        for caminho, params in chamadas_legadas:
            resposta = cliente.get(caminho, params=params, headers=DEV_VIEWER)
            assert resposta.status_code == 409, resposta.text
            assert "fonte_id" in resposta.json()["detail"]

        arvore_original = cliente.get(
            "/api/catalogo/arvore",
            params={"fonte_id": fonte_original["FonteId"]}, headers=DEV_VIEWER,
        )
        arvore_homonima = cliente.get(
            "/api/catalogo/arvore", params={"fonte_id": fonte_id}, headers=DEV_VIEWER,
        )
        assert arvore_original.status_code == arvore_homonima.status_code == 200
        assert {item["Nome"] for item in arvore_original.json()["itens"]} == {"SuiteBanco"}
        assert {item["Nome"] for item in arvore_homonima.json()["itens"]} == {"BancoHomonimo"}

        busca_original = cliente.get(
            "/api/catalogo/busca",
            params={"q": "Fonte", "fonte_id": fonte_original["FonteId"]},
            headers=DEV_VIEWER,
        )
        busca_homonima = cliente.get(
            "/api/catalogo/busca",
            params={"q": "Fonte", "fonte_id": fonte_id}, headers=DEV_VIEWER,
        )
        assert busca_original.status_code == busca_homonima.status_code == 200
        assert busca_original.json()["itens"] and busca_homonima.json()["itens"]
        assert all(
            item["FonteId"] == fonte_original["FonteId"]
            for item in busca_original.json()["itens"]
        )
        assert all(item["FonteId"] == fonte_id for item in busca_homonima.json()["itens"])
        assert {
            (item["Ambiente"], item["NomeServidor"])
            for item in busca_original.json()["itens"]
        } == {("DEV", "suite-host,1433")}
        assert {
            (item["Ambiente"], item["NomeServidor"])
            for item in busca_homonima.json()["itens"]
        } == {("HMG", "suite-homonima,1433")}
        assert any(
            item["NomeObjeto"] == "FonteHomonima" for item in busca_homonima.json()["itens"]
        )

        busca_conjunta = cliente.get(
            "/api/catalogo/busca",
            params={"q": "Fonte", "tamanho": 500}, headers=DEV_VIEWER,
        )
        assert busca_conjunta.status_code == 200, busca_conjunta.text
        contextos = {
            (item["FonteId"], item["Ambiente"], item["NomeServidor"])
            for item in busca_conjunta.json()["itens"]
        }
        assert {
            (fonte_original["FonteId"], "DEV", "suite-host,1433"),
            (fonte_id, "HMG", "suite-homonima,1433"),
        } <= contextos

        diagrama_original = cliente.get(
            "/api/catalogo/diagrama",
            params={
                "fonte_id": fonte_original["FonteId"],
                "banco": "SuiteBanco",
                "esquema": "dbo",
            },
            headers=DEV_VIEWER,
        )
        diagrama_homonimo = cliente.get(
            "/api/catalogo/diagrama",
            params={"fonte_id": fonte_id, "banco": "BancoHomonimo", "esquema": "dbo"},
            headers=DEV_VIEWER,
        )
        assert diagrama_original.status_code == diagrama_homonimo.status_code == 200
        nomes_originais = {item["NomeObjeto"] for item in diagrama_original.json()["tabelas"]}
        nomes_homonimos = {item["NomeObjeto"] for item in diagrama_homonimo.json()["tabelas"]}
        assert nomes_originais and "FonteHomonima" not in nomes_originais
        assert nomes_homonimos == {"FonteHomonima"}


def test_privacidade_usa_fonte_id_e_recusa_nome_homonimo_sem_misturar():
    """W10.2: inventario, fila, selecao total e cobertura usam a mesma identidade."""
    fonte_original = _fonte_suite_da_arvore()
    endpoints = [
        ("/api/lgpd/colunas-sensiveis", {"tamanho": 500}),
        ("/api/lgpd/curadoria", {"status": "TODOS", "tamanho": 500}),
        ("/api/lgpd/curadoria/ids", {"status": "TODOS"}),
    ]

    with _fonte_homonima_privacidade_temporaria() as homonima:
        fonte_id = homonima["FonteId"]

        fontes = cliente.get("/api/fontes", headers=DEV_VIEWER)
        assert fontes.status_code == 200, fontes.text
        fontes_homonimas = [
            item for item in fontes.json()["itens"] if item["NomeFonte"] == "suite-base"
        ]
        assert [item["FonteId"] for item in fontes_homonimas] == sorted({
            fonte_original["FonteId"], fonte_id,
        })
        assert {
            (item["FonteId"], item["TipoFonte"], item["Ambiente"], item["NomeServidor"])
            for item in fontes_homonimas
        } == {
            (fonte_original["FonteId"], "SQLSERVER", "DEV", "suite-host,1433"),
            (fonte_id, "POSTGRES", "DEV", "suite-host,1433"),
        }

        # O adaptador legado resolve no universo de cada contrato. Como os dois
        # IDs possuem dados de privacidade, o nome sozinho nao pode escolher.
        for caminho, params in endpoints:
            resposta = cliente.get(
                caminho, params={**params, "fonte": "suite-base"}, headers=DEV_VIEWER,
            )
            assert resposta.status_code == 409, resposta.text
            assert "fonte_id" in resposta.json()["detail"]

        inventario = cliente.get(
            "/api/lgpd/colunas-sensiveis",
            params={"fonte_id": fonte_id, "tamanho": 500}, headers=DEV_VIEWER,
        )
        assert inventario.status_code == 200, inventario.text
        assert inventario.json()["itens"]
        assert {item["FonteId"] for item in inventario.json()["itens"]} == {fonte_id}
        assert any(
            item["ColunaId"] == homonima["ColunaId"]
            and item["Ambiente"] == "DEV"
            and item["TipoFonte"] == "POSTGRES"
            for item in inventario.json()["itens"]
        )

        fila = cliente.get(
            "/api/lgpd/curadoria",
            params={"status": "TODOS", "fonte_id": fonte_id, "tamanho": 500},
            headers=DEV_VIEWER,
        )
        assert fila.status_code == 200, fila.text
        assert {item["FonteId"] for item in fila.json()["itens"]} == {fonte_id}
        assert any(
            item["CandidatoPiiId"] == homonima["CandidatoPiiId"]
            and item["Ambiente"] == "DEV"
            and item["TipoFonte"] == "POSTGRES"
            for item in fila.json()["itens"]
        )

        ids = cliente.get(
            "/api/lgpd/curadoria/ids",
            params={"status": "TODOS", "fonte_id": fonte_id}, headers=DEV_VIEWER,
        )
        assert ids.status_code == 200, ids.text
        assert ids.json()["itens"] == [{
            "CandidatoPiiId": homonima["CandidatoPiiId"],
            "ColunaId": homonima["ColunaId"],
            "RecursoBancoId": None,
        }]

        # Se ID e nome divergirem, o ID canonico prevalece sem tentar resolver
        # o rotulo ambiguo. Isso tambem cobre a rota bulk da selecao total.
        fila_com_legado = cliente.get(
            "/api/lgpd/curadoria",
            params={
                "status": "TODOS", "fonte_id": fonte_id,
                "fonte": "suite-base", "tamanho": 500,
            },
            headers=DEV_VIEWER,
        )
        assert fila_com_legado.status_code == 200, fila_com_legado.text
        assert {item["FonteId"] for item in fila_com_legado.json()["itens"]} == {fonte_id}
        ids_com_legado = cliente.get(
            "/api/lgpd/curadoria/ids",
            params={"status": "TODOS", "fonte_id": fonte_id, "fonte": "suite-base"},
            headers=DEV_VIEWER,
        )
        assert ids_com_legado.status_code == 200, ids_com_legado.text
        assert ids_com_legado.json()["itens"] == ids.json()["itens"]
        inventario_com_legado = cliente.get(
            "/api/lgpd/colunas-sensiveis",
            params={"fonte_id": fonte_id, "fonte": "suite-base", "tamanho": 500},
            headers=DEV_VIEWER,
        )
        assert inventario_com_legado.status_code == 200, inventario_com_legado.text
        assert {
            item["FonteId"] for item in inventario_com_legado.json()["itens"]
        } == {fonte_id}

        linhas_colidentes = []
        for origem_id in (fonte_original["FonteId"], fonte_id):
            cobertura = cliente.get(
                "/api/lgpd/cobertura",
                params={"fonte_id": origem_id},
                headers=DEV_VIEWER,
            )
            assert cobertura.status_code == 200, cobertura.text
            linhas_colidentes.extend(
                item for item in cobertura.json()["itens"]
                if item["NomeFonte"] == "suite-base"
                and item["Ambiente"] == "DEV"
                and item["NomeBanco"] == "SuiteBanco"
            )
        assert {item["FonteId"] for item in linhas_colidentes} >= {
            fonte_original["FonteId"], fonte_id,
        }
        assert {
            (item["FonteId"], item["TipoFonte"], item["NomeServidor"])
            for item in linhas_colidentes
        } >= {
            (fonte_original["FonteId"], "SQLSERVER", "suite-host,1433"),
            (fonte_id, "POSTGRES", "suite-host,1433"),
        }


def test_privacidade_preserva_legado_unico_vazio_e_validacao_do_id():
    """Ausencia de correspondencia nunca remove o filtro nem amplia o resultado."""
    fonte = _fonte_suite_da_arvore()
    endpoints = [
        ("/api/lgpd/colunas-sensiveis", {"tamanho": 500}, "total"),
        ("/api/lgpd/curadoria", {"status": "TODOS", "tamanho": 500}, "total"),
        ("/api/lgpd/curadoria/ids", {"status": "TODOS"}, "itens"),
    ]

    for caminho, params, chave_vazia in endpoints:
        por_id = cliente.get(
            caminho, params={**params, "fonte_id": fonte["FonteId"]}, headers=DEV_VIEWER,
        )
        legado = cliente.get(
            # A equivalencia de caixa/acento pertence a collation do SQL Server.
            caminho, params={**params, "fonte": "SUÍTE-BASE"}, headers=DEV_VIEWER,
        )
        assert por_id.status_code == legado.status_code == 200
        assert legado.json() == por_id.json()

        inexistente = cliente.get(
            caminho,
            params={**params, "fonte": "fonte-privacidade-que-nao-existe"},
            headers=DEV_VIEWER,
        )
        assert inexistente.status_code == 200, inexistente.text
        if chave_vazia == "total":
            assert inexistente.json()["total"] == 0
            assert inexistente.json()["itens"] == []
        else:
            assert inexistente.json()["itens"] == []

        invalido = cliente.get(
            caminho, params={**params, "fonte_id": 0}, headers=DEV_VIEWER,
        )
        assert invalido.status_code == 422, invalido.text

        id_inexistente = cliente.get(
            caminho, params={**params, "fonte_id": 2_147_483_647}, headers=DEV_VIEWER,
        )
        assert id_inexistente.status_code == 200, id_inexistente.text
        if chave_vazia == "total":
            assert id_inexistente.json()["total"] == 0
        assert id_inexistente.json()["itens"] == []

        # Compatibilidade anterior: string vazia equivale a filtro ausente.
        sem_filtro = cliente.get(caminho, params=params, headers=DEV_VIEWER)
        filtro_vazio = cliente.get(
            caminho, params={**params, "fonte": ""}, headers=DEV_VIEWER,
        )
        assert filtro_vazio.status_code == sem_filtro.status_code == 200
        assert filtro_vazio.json() == sem_filtro.json()


def test_views_privacidade_anexam_identidade_sem_mover_colunas_existentes():
    """O contrato pub.* e append-only e expoe contexto suficiente da fonte."""
    from govweb.db import cursor

    esperados = {
        "vColunasSensiveis": ["ColunaId", "FonteId", "Ambiente", "TipoFonte"],
        "vFilaCuradoriaPii": ["ObjetoId", "FonteId", "Ambiente", "TipoFonte"],
        "vCoberturaClassificacao": [
            "ConfirmadasSemMarcacao", "FonteId", "NomeServidor", "TipoFonte",
        ],
    }
    with cursor() as cur:
        for view, sufixo in esperados.items():
            cur.execute("""
                SELECT c.name
                FROM sys.columns AS c
                WHERE c.object_id = OBJECT_ID(?)
                ORDER BY c.column_id
            """, f"pub.{view}")
            nomes = [str(linha[0]) for linha in cur.fetchall()]
            assert nomes[-len(sufixo)-1:-1] == sufixo
            assert nomes[-1] == "RecursoBancoId"


@pytest.mark.parametrize("q", ["", " ", " a "])
def test_busca_catalogo_valida_minimo_depois_do_trim(q):
    r = cliente.get("/api/catalogo/busca", params={"q": q}, headers=DEV_VIEWER)
    assert r.status_code == 422
    assert r.json()["detail"] == "Requisicao invalida"


def test_busca_catalogo_normaliza_trim_e_limita_termo():
    limpa = cliente.get("/api/catalogo/busca", params={"q": "Fonte"}, headers=DEV_VIEWER)
    com_espacos = cliente.get("/api/catalogo/busca", params={"q": "  Fonte  "}, headers=DEV_VIEWER)
    assert limpa.status_code == com_espacos.status_code == 200
    assert limpa.json() == com_espacos.json()

    # O limite vale depois do trim: 120 caracteres cercados por espacos ainda e valido.
    limite = cliente.get("/api/catalogo/busca", params={"q": f"  {'x' * 120}  "}, headers=DEV_VIEWER)
    assert limite.status_code == 200 and limite.json()["total"] == 0
    excedido = cliente.get("/api/catalogo/busca", params={"q": "x" * 121}, headers=DEV_VIEWER)
    assert excedido.status_code == 422

    parametros = app.openapi()["paths"]["/api/catalogo/busca"]["get"]["parameters"]
    schema_q = next(item["schema"] for item in parametros if item["name"] == "q")
    assert schema_q["minLength"] == 2 and schema_q["maxLength"] == 120


@pytest.mark.parametrize("q", ["%_", "_m", "[ab]"])
def test_busca_catalogo_trata_wildcards_como_texto_literal(q):
    r = cliente.get("/api/catalogo/busca", params={"q": q, "tamanho": 20}, headers=DEV_VIEWER)
    assert r.status_code == 200, r.text
    itens = r.json()["itens"]
    assert len(itens) == 1
    assert itens[0]["TipoResultado"] == "coluna"
    assert itens[0]["NomeColuna"] == "literal%_marcador[ab]ertura"


def test_busca_catalogo_encontra_objeto_apenas_pela_descricao():
    r = cliente.get(
        "/api/catalogo/busca",
        params={"q": "marcador-descritivo-exclusivo", "fonte": "suite-base"},
        headers=DEV_VIEWER,
    )
    assert r.status_code == 200, r.text
    corpo = r.json()
    assert corpo["total"] == 1
    assert len(corpo["itens"]) == 1
    item = corpo["itens"][0]
    assert item["NomeFonte"] == "suite-base"
    assert item["Ambiente"] == "DEV"
    assert item["NomeServidor"] == "suite-host,1433"
    assert item["NomeBanco"] == "SuiteBanco"
    assert item["NomeEsquema"] == "dbo"
    assert item["NomeObjeto"] == "FonteDados"
    assert item["FonteId"] == _fonte_suite_da_arvore()["FonteId"]
    assert item["TipoObjeto"].strip() == "U"
    assert item["NomeColuna"] is None and item["ColunaId"] is None
    assert item["TipoResultado"] == "objeto" and item["Rank"] == 2


def test_busca_catalogo_preserva_paginacao_e_facetas():
    primeira = cliente.get(
        "/api/catalogo/busca",
        params={
            "q": "te",
            "fonte": "suite-base",
            "banco": "SuiteBanco",
            "tipo_objeto": "U",
            "pagina": 1,
            "tamanho": 1,
        },
        headers=DEV_VIEWER,
    )
    assert primeira.status_code == 200, primeira.text
    corpo = primeira.json()
    assert corpo["pagina"] == 1 and corpo["tamanho"] == 1
    assert corpo["total"] >= 2 and len(corpo["itens"]) == 1
    assert isinstance(corpo["itens"][0]["FonteId"], int)
    assert corpo["itens"][0]["NomeFonte"] == "suite-base"
    assert corpo["itens"][0]["Ambiente"] == "DEV"
    assert corpo["itens"][0]["NomeServidor"] == "suite-host,1433"
    assert corpo["itens"][0]["NomeBanco"] == "SuiteBanco"
    assert corpo["itens"][0]["TipoObjeto"].strip() == "U"

    segunda = cliente.get(
        "/api/catalogo/busca",
        params={
            "q": "te",
            "fonte": "suite-base",
            "banco": "SuiteBanco",
            "tipo_objeto": "U",
            "pagina": 2,
            "tamanho": 1,
        },
        headers=DEV_VIEWER,
    )
    assert segunda.status_code == 200, segunda.text
    corpo_segunda = segunda.json()
    assert corpo_segunda["pagina"] == 2 and corpo_segunda["total"] == corpo["total"]
    primeira_chave = tuple(corpo["itens"][0][campo] for campo in ("ObjetoId", "ColunaId", "TipoResultado"))
    segunda_chave = tuple(
        corpo_segunda["itens"][0][campo] for campo in ("ObjetoId", "ColunaId", "TipoResultado")
    )
    assert segunda_chave != primeira_chave

    sem_resultado = cliente.get(
        "/api/catalogo/busca",
        params={"q": "Fonte", "fonte": "fonte-inexistente", "so_pii": True},
        headers=DEV_VIEWER,
    )
    assert sem_resultado.status_code == 200 and sem_resultado.json()["total"] == 0

    comum = cliente.get(
        "/api/catalogo/busca", params={"q": "descricao"}, headers=DEV_VIEWER
    )
    apenas_pii = cliente.get(
        "/api/catalogo/busca", params={"q": "descricao", "so_pii": True}, headers=DEV_VIEWER
    )
    assert comum.status_code == apenas_pii.status_code == 200
    assert comum.json()["total"] >= 1 and apenas_pii.json()["total"] == 0

    assert cliente.get(
        "/api/catalogo/busca", params={"q": "Fonte", "pagina": 0}, headers=DEV_VIEWER
    ).status_code == 422
    assert cliente.get(
        "/api/catalogo/busca", params={"q": "Fonte", "tamanho": 501}, headers=DEV_VIEWER
    ).status_code == 422


def test_colunas_do_ativo_tem_contrato_ordem_e_paginacao():
    objeto_id = _objeto_da_suite("FonteDados")
    campos_item = {
        "NomeColuna",
        "PosicaoOrdinal",
        "TipoCompleto",
        "PermiteNulo",
        "EstaMascarada",
        "EstaCriptografada",
        "DescricaoColuna",
        "ColunaId",
        "RecursoBancoId",
    }

    primeira = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/colunas",
        params={"pagina": 1, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    assert primeira.status_code == 200, primeira.text
    corpo_primeira = primeira.json()
    assert set(corpo_primeira) == {"itens", "total", "pagina", "tamanho"}
    assert corpo_primeira["total"] == 3
    assert corpo_primeira["pagina"] == 1
    assert corpo_primeira["tamanho"] == 2
    assert len(corpo_primeira["itens"]) == 2
    assert all(set(item) == campos_item for item in corpo_primeira["itens"])
    assert [item["NomeColuna"] for item in corpo_primeira["itens"]] == [
        "cpf_cliente",
        "descricao_registro",
    ]
    assert [item["PosicaoOrdinal"] for item in corpo_primeira["itens"]] == [1, 2]

    segunda = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/colunas",
        params={"pagina": 2, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    assert segunda.status_code == 200, segunda.text
    corpo_segunda = segunda.json()
    assert set(corpo_segunda) == {"itens", "total", "pagina", "tamanho"}
    assert corpo_segunda["total"] == corpo_primeira["total"]
    assert corpo_segunda["pagina"] == 2
    assert corpo_segunda["tamanho"] == 2
    assert len(corpo_segunda["itens"]) == 1
    assert set(corpo_segunda["itens"][0]) == campos_item
    assert corpo_segunda["itens"][0]["NomeColuna"] == "literal%_marcador[ab]ertura"
    assert corpo_segunda["itens"][0]["PosicaoOrdinal"] == 3

    itens = corpo_primeira["itens"] + corpo_segunda["itens"]
    assert [item["PosicaoOrdinal"] for item in itens] == [1, 2, 3]
    assert len({item["ColunaId"] for item in itens}) == 3


def test_estrutura_do_ativo_tem_contrato_ordem_nulabilidade_e_so_dados_atuais():
    objeto_id = _objeto_da_suite("FonteDados")
    r = cliente.get(f"/api/catalogo/ativos/{objeto_id}/estrutura", headers=DEV_VIEWER)
    assert r.status_code == 200, r.text
    corpo = r.json()
    assert set(corpo) == {
        "versao_contrato", "objeto", "publicacao", "indices", "restricoes",
    }
    assert corpo["versao_contrato"] == 2
    assert corpo["objeto"] == {"ObjetoId": objeto_id, "NomeObjeto": "FonteDados"}

    publicacao = corpo["publicacao"]
    assert set(publicacao) == {"FonteId", "EstadoBanco", "FonteAtual", "Banco"}
    assert isinstance(publicacao["FonteId"], int)
    assert publicacao["EstadoBanco"] == "ATUAL"
    assert set(publicacao["FonteAtual"]) == {
        "VersaoCatalogo", "CatalogoExecucaoId", "StatusPublicacao", "PublicadoEm",
    }
    assert set(publicacao["Banco"]) == {
        "NomeBanco", "VersaoCatalogo", "CatalogoExecucaoId", "PublicadoEm",
    }
    assert publicacao["FonteAtual"]["VersaoCatalogo"] == 2
    assert publicacao["FonteAtual"]["StatusPublicacao"] == "CONCLUIDO"
    assert publicacao["Banco"]["NomeBanco"] == "SuiteBanco"
    assert publicacao["Banco"]["VersaoCatalogo"] == 2
    assert (
        publicacao["FonteAtual"]["CatalogoExecucaoId"]
        == publicacao["Banco"]["CatalogoExecucaoId"]
    )
    assert isinstance(publicacao["FonteAtual"]["PublicadoEm"], str)
    assert isinstance(publicacao["Banco"]["PublicadoEm"], str)

    campos_indice = {
        "IndiceId",
        "ObjetoId",
        "NomeIndice",
        "DescricaoTipoIndice",
        "EhUnico",
        "EhChavePrimaria",
        "EhRestricaoUnica",
        "DefinicaoFiltro",
        "EstaDesabilitado",
        "Colunas",
    }
    assert all(set(indice) == campos_indice for indice in corpo["indices"])
    assert [indice["NomeIndice"] for indice in corpo["indices"]] == [
        None,
        "IX_Alpha",
        "IX_Zeta",
    ]
    assert corpo["indices"][0] == {
        "IndiceId": corpo["indices"][0]["IndiceId"],
        "ObjetoId": objeto_id,
        "NomeIndice": None,
        "DescricaoTipoIndice": None,
        "EhUnico": None,
        "EhChavePrimaria": None,
        "EhRestricaoUnica": None,
        "DefinicaoFiltro": None,
        "EstaDesabilitado": None,
        "Colunas": [],
    }
    assert isinstance(corpo["indices"][0]["IndiceId"], int)
    alpha = corpo["indices"][1]
    assert [coluna["NomeColuna"] for coluna in alpha["Colunas"]] == [
        "cpf_cliente", "descricao_registro", "literal%_marcador[ab]ertura",
    ]
    assert alpha["Colunas"] == [
        {
            "ColunaId": alpha["Colunas"][0]["ColunaId"],
            "NomeColuna": "cpf_cliente",
            "OrdemChave": 1,
            "EhIncluida": False,
            "EhDescendente": False,
        },
        {
            "ColunaId": alpha["Colunas"][1]["ColunaId"],
            "NomeColuna": "descricao_registro",
            "OrdemChave": 2,
            "EhIncluida": False,
            "EhDescendente": True,
        },
        {
            "ColunaId": alpha["Colunas"][2]["ColunaId"],
            "NomeColuna": "literal%_marcador[ab]ertura",
            "OrdemChave": 0,
            "EhIncluida": True,
            "EhDescendente": None,
        },
    ]
    assert all(isinstance(coluna["ColunaId"], int) for coluna in alpha["Colunas"])
    assert corpo["indices"][2]["DefinicaoFiltro"] == "[cpf_cliente] IS NOT NULL"
    assert corpo["indices"][2]["EstaDesabilitado"] is True
    assert corpo["indices"][2]["Colunas"] == []
    assert all(indice["NomeIndice"] != "IX_Obsoleto" for indice in corpo["indices"])

    campos_restricao = {
        "RestricaoId",
        "ObjetoId",
        "NomeRestricao",
        "TipoRestricao",
        "Definicao",
        "ObjetoReferenciadoId",
        "ObjetoReferenciado",
        "AcaoExclusao",
        "AcaoAtualizacao",
        "EstaDesabilitado",
        "MapeamentosColunas",
    }
    assert all(set(restricao) == campos_restricao for restricao in corpo["restricoes"])
    assert [restricao["NomeRestricao"] for restricao in corpo["restricoes"]] == [
        "CK_FonteDados_Ativo",
        "FK_FonteDados_Parent",
        "PK_FonteDados",
    ]
    check, fk, pk = corpo["restricoes"]
    assert check["Definicao"] == "[ativo]=(1)"
    assert check["ObjetoReferenciado"] is None
    assert check["EstaDesabilitado"] is True
    assert fk["ObjetoReferenciadoId"] == objeto_id
    assert fk["ObjetoReferenciado"] == "FonteDados"
    assert fk["AcaoExclusao"] == "NO_ACTION"
    assert fk["AcaoAtualizacao"] == "CASCADE"
    assert isinstance(fk["RestricaoId"], int)
    assert [mapa["PosicaoOrdinal"] for mapa in fk["MapeamentosColunas"]] == [
        1, 2, None,
    ]
    assert all(
        set(mapa) == {
            "PosicaoOrdinal", "ColunaFilhaId", "ColunaFilha",
            "ColunaReferenciadaId", "ColunaReferenciada",
        }
        for mapa in fk["MapeamentosColunas"]
    )
    assert [mapa["ColunaFilha"] for mapa in fk["MapeamentosColunas"]] == [
        "cpf_cliente", "descricao_registro", "literal%_marcador[ab]ertura",
    ]
    assert [mapa["ColunaReferenciada"] for mapa in fk["MapeamentosColunas"]] == [
        "descricao_registro", "cpf_cliente", None,
    ]
    assert fk["MapeamentosColunas"][2]["ColunaReferenciadaId"] == 999999999
    assert pk["Definicao"] is None and pk["ObjetoReferenciadoId"] is None
    assert check["MapeamentosColunas"] == pk["MapeamentosColunas"] == []
    assert all(
        restricao["NomeRestricao"] != "CK_Obsoleta"
        for restricao in corpo["restricoes"]
    )
    assert cliente.get(
        "/api/catalogo/ativos/999999999/estrutura", headers=DEV_VIEWER
    ).status_code == 404

    from govweb.db import cursor

    with cursor() as cur:
        cur.execute(
            "SELECT ObjetoId FROM pub.vAtivoCabecalho "
            "WHERE NomeObjeto = N'ObjetoInativo'"
        )
        inativo_id = int(cur.fetchone().ObjetoId)
    assert cliente.get(
        f"/api/catalogo/ativos/{inativo_id}/estrutura", headers=DEV_VIEWER,
    ).status_code == 404


def test_estrutura_v2_estado_publicacao_deriva_dos_ponteiros_e_restaura_fixture():
    """Versao publicada, e nao UltimaExecucaoId da estrutura, define o estado."""
    from conftest import TEST_DB, _connect

    @contextmanager
    def cursor_admin():
        conexao = _connect(TEST_DB)
        try:
            yield conexao.cursor()
        finally:
            conexao.close()

    objeto_id = _objeto_da_suite("FonteDados")
    inicial = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/estrutura", headers=DEV_VIEWER,
    ).json()["publicacao"]
    fonte_id = inicial["FonteId"]

    with cursor_admin() as cur:
        cur.execute(
            "SELECT FonteId, VersaoCatalogo, CatalogoExecucaoId, CicloId, "
            "StatusPublicacao, PublicadoEm FROM ctrl.CatalogoPublicado "
            "WHERE FonteId = ?", fonte_id,
        )
        fonte_original = tuple(cur.fetchone())
        cur.execute(
            "SELECT FonteId, NomeBanco, VersaoCatalogo, CatalogoExecucaoId, "
            "CicloId, PublicadoEm FROM ctrl.CatalogoBancoPublicado "
            "WHERE FonteId = ? AND NomeBanco = N'SuiteBanco'", fonte_id,
        )
        banco_original = tuple(cur.fetchone())

    def publicacao() -> dict:
        resposta = cliente.get(
            f"/api/catalogo/ativos/{objeto_id}/estrutura", headers=DEV_VIEWER,
        )
        assert resposta.status_code == 200, resposta.text
        return resposta.json()["publicacao"]

    try:
        with cursor_admin() as cur:
            cur.execute(
                "UPDATE ctrl.CatalogoBancoPublicado SET VersaoCatalogo = 1 "
                "WHERE FonteId = ? AND NomeBanco = N'SuiteBanco'", fonte_id,
            )
        assert publicacao()["EstadoBanco"] == "DEFASADO"

        with cursor_admin() as cur:
            cur.execute(
                "DELETE FROM ctrl.CatalogoBancoPublicado "
                "WHERE FonteId = ? AND NomeBanco = N'SuiteBanco'", fonte_id,
            )
        sem_manifesto = publicacao()
        assert sem_manifesto["EstadoBanco"] == "SEM_MANIFESTO"
        assert sem_manifesto["Banco"] is None

        with cursor_admin() as cur:
            cur.execute("DELETE FROM ctrl.CatalogoPublicado WHERE FonteId = ?", fonte_id)
        sem_publicacao = publicacao()
        assert sem_publicacao["EstadoBanco"] == "SEM_MANIFESTO"
        assert sem_publicacao["FonteAtual"] is None and sem_publicacao["Banco"] is None

        with cursor_admin() as cur:
            cur.execute(
                "INSERT INTO ctrl.CatalogoBancoPublicado "
                "(FonteId, NomeBanco, VersaoCatalogo, CatalogoExecucaoId, "
                "CicloId, PublicadoEm) VALUES (?, ?, ?, ?, ?, ?)",
                *banco_original,
            )
            cur.execute("DELETE FROM ctrl.CatalogoPublicado WHERE FonteId = ?", fonte_id)
        sem_fonte = publicacao()
        assert sem_fonte["EstadoBanco"] == "SEM_MANIFESTO"
        assert sem_fonte["FonteAtual"] is None and sem_fonte["Banco"] is not None
    finally:
        with cursor_admin() as cur:
            cur.execute(
                "DELETE FROM ctrl.CatalogoBancoPublicado "
                "WHERE FonteId = ? AND NomeBanco = N'SuiteBanco'", fonte_id,
            )
            cur.execute("DELETE FROM ctrl.CatalogoPublicado WHERE FonteId = ?", fonte_id)
            cur.execute(
                "INSERT INTO ctrl.CatalogoPublicado "
                "(FonteId, VersaoCatalogo, CatalogoExecucaoId, CicloId, "
                "StatusPublicacao, PublicadoEm) VALUES (?, ?, ?, ?, ?, ?)",
                *fonte_original,
            )
            cur.execute(
                "INSERT INTO ctrl.CatalogoBancoPublicado "
                "(FonteId, NomeBanco, VersaoCatalogo, CatalogoExecucaoId, "
                "CicloId, PublicadoEm) VALUES (?, ?, ?, ?, ?, ?)",
                *banco_original,
            )


def test_estrutura_v2_le_toda_a_fotografia_em_uma_statement(monkeypatch):
    campos = [
        "ObjetoId", "NomeObjeto", "FonteId", "EstadoBanco", "FonteAtualJson",
        "BancoJson", "IndicesJson", "RestricoesJson",
    ]

    class CursorFake:
        def __init__(self):
            self.description = [(nome,) for nome in campos]
            self.execucoes = 0
            self.autorizacoes = []
            self.modo = None

        def execute(self, sql, *params):
            if "FROM pub.vAtivoCabecalho WHERE" in sql or "FROM ctrl.Fonte" in sql:
                self.modo = "fonte" if "FROM pub.vAtivoCabecalho" in sql else "ambiente"
                self.autorizacoes.append(params[0])
                return self
            self.execucoes += 1
            assert params == (123,)
            assert sql.count("FOR JSON PATH") == 6
            assert sql.count("INCLUDE_NULL_VALUES") == 6
            assert sql.count("JSON_QUERY(COALESCE") == 2
            assert "UltimaExecucaoId" not in sql

        def fetchone(self):
            return SimpleNamespace(FonteId=7, RecursoBancoId=None) if self.modo == "fonte" else SimpleNamespace(FonteId=7, Ambiente="DEV")

        def fetchall(self):
            return [(
                123, "Ativo", 7, "ATUAL",
                '{"VersaoCatalogo":2,"CatalogoExecucaoId":9,'
                '"StatusPublicacao":"CONCLUIDO","PublicadoEm":"2026-09-03T12:00:00"}',
                '{"NomeBanco":"Banco","VersaoCatalogo":2,'
                '"CatalogoExecucaoId":9,"PublicadoEm":"2026-09-03T12:00:00"}',
                "[]", "[]",
            )]

    cur = CursorFake()

    @contextmanager
    def cursor_fake():
        yield cur

    monkeypatch.setattr(rotas_modulo, "leitura_snapshot", cursor_fake)
    corpo = rotas_modulo.ativo_estrutura(123, usuario=USUARIO_VIEWER_DIRETO)
    assert cur.autorizacoes == [123, 7]
    assert cur.execucoes == 1
    assert corpo["versao_contrato"] == 2
    assert corpo["publicacao"]["EstadoBanco"] == "ATUAL"
    assert corpo["indices"] == corpo["restricoes"] == []


def test_acessos_do_ativo_tem_contrato_ordem_estados_e_isolamento_por_id():
    objeto_id = _objeto_da_suite("FonteDados")
    r = cliente.get(f"/api/catalogo/ativos/{objeto_id}/acessos", headers=DEV_VIEWER)
    assert r.status_code == 200, r.text
    corpo = r.json()
    assert set(corpo) == {"itens"}

    campos_item = {
        "ObjetoId",
        "NomeConcedido",
        "NomePermissao",
        "EstadoPermissao",
        "DescricaoClasse",
        "NomeSecuravel",
        "NomeConcedente",
        "ConcedidoDesde",
    }
    itens = corpo["itens"]
    assert len(itens) == 5
    assert all(set(item) == campos_item for item in itens)
    assert all(item["ObjetoId"] == objeto_id for item in itens)
    assert [
        (
            item["NomeConcedido"],
            item["NomePermissao"],
            item["DescricaoClasse"],
            item["NomeSecuravel"],
        )
        for item in itens
    ] == [
        (
            "a%_[principal]",
            "SELECT",
            "OBJECT_OR_COLUMN",
            "OBJECT::dbo.FonteDados",
        ),
        (
            "a%_[principal]",
            "SELECT",
            "OBJECT_OR_COLUMN",
            "OBJECT::dbo.FonteDados.cpf_cliente",
        ),
        (
            "a%_[principal]",
            "SELECT",
            "OBJECT_OR_COLUMN",
            "OBJECT::dbo.FonteDados.email_contato",
        ),
        (
            "a%_[principal]",
            "UPDATE",
            "OBJECT_OR_COLUMN",
            "OBJECT::dbo.FonteDados",
        ),
        (
            "z_operador",
            "SELECT",
            "OBJECT_OR_COLUMN",
            "OBJECT::dbo.FonteDados",
        ),
    ]
    assert {item["EstadoPermissao"] for item in itens} == {
        "GRANT",
        "DENY",
        "GRANT_WITH_GRANT_OPTION",
        "REVOKE",
        None,
    }
    assert all(item["ConcedidoDesde"] is not None for item in itens)
    assert all(item["NomeConcedido"] not in {"inativo", "outro_objeto"} for item in itens)
    assert cliente.get(
        "/api/catalogo/ativos/999999999/acessos", headers=DEV_VIEWER
    ).status_code == 404


def test_classificacao_do_ativo_tem_objeto_contrato_ordem_e_isolamento_por_id():
    objeto_id = _objeto_da_suite("FonteDados")
    r = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/classificacao", headers=DEV_VIEWER
    )
    assert r.status_code == 200, r.text
    corpo = r.json()
    assert set(corpo) == {"objeto", "itens", "total", "pagina", "tamanho"}
    assert corpo["total"] == 3
    assert corpo["pagina"] == 1
    assert corpo["tamanho"] == 50

    campos_objeto = {
        "ObjetoId",
        "RecursoBancoId",
        "DominioDado",
        "CategoriaLgpd",
        "BaseLegal",
        "ResponsavelDado",
        "PoliticaRetencao",
        "Observacoes",
        "AtualizadoPor",
        "AtualizadoEm",
    }
    assert set(corpo["objeto"]) == campos_objeto
    assert corpo["objeto"] == {
        "ObjetoId": objeto_id,
        "RecursoBancoId": None,
        "DominioDado": "Clientes",
        "CategoriaLgpd": "PESSOAL",
        "BaseLegal": "Execucao de contrato",
        "ResponsavelDado": "dpo@teste",
        "PoliticaRetencao": "5 anos",
        "Observacoes": None,
        "AtualizadoPor": "curador@teste",
        "AtualizadoEm": corpo["objeto"]["AtualizadoEm"],
    }
    assert corpo["objeto"]["AtualizadoEm"] is not None

    campos_item = {
        "ObjetoId",
        "RecursoBancoId",
        "NomeColuna",
        "TipoCompleto",
        "NomeRotulo",
        "TipoInformacao",
        "NivelSensibilidade",
        "CategoriaLgpd",
        "DominioDado",
        "BaseLegal",
        "ResponsavelDado",
        "PoliticaRetencao",
        "Observacoes",
        "EstaMascarada",
        "EstaCriptografada",
        "ColunaId",
        "SinaisPii",
    }
    itens = corpo["itens"]
    assert len(itens) == 3
    assert len({item["ColunaId"] for item in itens}) == 3
    assert all(set(item) == campos_item for item in itens)
    assert all(item["ObjetoId"] == objeto_id for item in itens)
    assert [item["NomeColuna"] for item in itens] == [
        "cpf_cliente",
        "descricao_registro",
        "literal%_marcador[ab]ertura",
    ]

    cpf, sem_sinal, sem_metadado = itens
    assert cpf["TipoCompleto"] == "char(11)"
    assert cpf["NomeRotulo"] == "Altamente confidencial"
    assert cpf["TipoInformacao"] == "Identificador pessoal"
    assert cpf["NivelSensibilidade"] == "HIGH"
    assert cpf["CategoriaLgpd"] == "SENSIVEL"
    assert cpf["DominioDado"] == "Cadastro"
    assert cpf["BaseLegal"] == "Protecao da vida"
    assert cpf["ResponsavelDado"] == "steward@teste"
    assert cpf["PoliticaRetencao"] == "10 anos"
    assert cpf["Observacoes"] == "Revisao manual"
    assert cpf["EstaMascarada"] is True
    assert cpf["EstaCriptografada"] == 1
    assert cpf["SinaisPii"] == [
        {
            "PadraoPii": "cpf",
            "ConfiancaPii": 95.0,
            "StatusRevisaoPii": "PENDENTE",
        },
        {
            "PadraoPii": "zz_documento",
            "ConfiancaPii": 82.5,
            "StatusRevisaoPii": "CONFIRMADO",
        },
    ]

    assert sem_sinal["TipoCompleto"] == "nvarchar(200)"
    assert sem_sinal["NomeRotulo"] is None
    assert sem_sinal["TipoInformacao"] is None
    assert sem_sinal["NivelSensibilidade"] is None
    assert sem_sinal["CategoriaLgpd"] is None
    assert sem_sinal["DominioDado"] is None
    assert sem_sinal["BaseLegal"] is None
    assert sem_sinal["ResponsavelDado"] is None
    assert sem_sinal["PoliticaRetencao"] is None
    assert sem_sinal["Observacoes"] is None
    assert sem_sinal["SinaisPii"] == []
    assert sem_sinal["EstaMascarada"] is False
    assert sem_sinal["EstaCriptografada"] == 0

    assert sem_metadado["TipoCompleto"] is None
    assert sem_metadado["NomeRotulo"] is None
    assert sem_metadado["TipoInformacao"] is None
    assert sem_metadado["NivelSensibilidade"] is None
    assert sem_metadado["CategoriaLgpd"] is None
    assert sem_metadado["SinaisPii"] == []
    assert sem_metadado["EstaMascarada"] is None
    assert sem_metadado["EstaCriptografada"] == 0

    segunda_pagina = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/classificacao",
        params={"pagina": 2, "tamanho": 2}, headers=DEV_VIEWER,
    )
    assert segunda_pagina.status_code == 200, segunda_pagina.text
    assert segunda_pagina.json()["total"] == 3
    assert segunda_pagina.json()["pagina"] == 2
    assert segunda_pagina.json()["tamanho"] == 2
    assert [item["NomeColuna"] for item in segunda_pagina.json()["itens"]] == [
        "literal%_marcador[ab]ertura",
    ]

    arvore = cliente.get(
        "/api/catalogo/arvore",
        params={"fonte": "suite-base", "banco": "SuiteBanco", "esquema": "dbo"},
        headers=DEV_VIEWER,
    )
    assert arvore.status_code == 200, arvore.text
    outro_id = next(
        item["ObjetoId"]
        for item in arvore.json()["itens"]
        if item["Nome"] == "FonteDados.coluna_outro"
    )
    outro = cliente.get(
        f"/api/catalogo/ativos/{outro_id}/classificacao", headers=DEV_VIEWER
    )
    assert outro.status_code == 200, outro.text
    assert outro.json()["objeto"] is None
    assert len(outro.json()["itens"]) == 1
    assert outro.json()["itens"][0]["ObjetoId"] == outro_id
    assert outro.json()["itens"][0]["CategoriaLgpd"] is None
    assert outro.json()["itens"][0]["DominioDado"] is None
    assert outro.json()["itens"][0]["BaseLegal"] is None
    assert outro.json()["itens"][0]["SinaisPii"] == [{
        "PadraoPii": "outro_objeto",
        "ConfiancaPii": 61.0,
        "StatusRevisaoPii": "PENDENTE",
    }]

    fila = cliente.get(
        "/api/lgpd/curadoria", params={"status": "TODOS", "tamanho": 100},
        headers=DEV_VIEWER,
    )
    assert fila.status_code == 200, fila.text
    candidato_outro = next(
        item for item in fila.json()["itens"] if item["PadraoDetectado"] == "outro_objeto"
    )
    assert candidato_outro["JaMarcada"] == 0
    candidato_rejeitado = next(
        item for item in fila.json()["itens"] if item["PadraoDetectado"] == "falso_positivo"
    )
    assert candidato_rejeitado["StatusRevisao"] == "REJEITADO"

    cobertura = cliente.get(
        "/api/lgpd/cobertura",
        params={"fonte_id": _fonte_suite_da_arvore()["FonteId"]},
        headers=DEV_VIEWER,
    )
    assert cobertura.status_code == 200, cobertura.text
    cobertura_suite = next(
        item for item in cobertura.json()["itens"]
        if item["NomeFonte"] == "suite-base" and item["NomeBanco"] == "SuiteBanco"
    )
    assert cobertura_suite["ColunasTotais"] == 4
    assert cobertura_suite["ComMarcacaoOficial"] == 1

    assert cliente.get(
        "/api/catalogo/ativos/999999999/classificacao", headers=DEV_VIEWER
    ).status_code == 404


def test_pagina_do_ativo_completa():
    objeto_id = _objeto_da_suite("FonteDados")
    for aba in ("", "/colunas", "/estrutura", "/classificacao", "/linhagem", "/acessos", "/historico"):
        r = cliente.get(f"/api/catalogo/ativos/{objeto_id}{aba}", headers=DEV_VIEWER)
        assert r.status_code == 200, f"aba {aba or 'visao-geral'} falhou: {r.text}"
    assert cliente.get("/api/catalogo/ativos/999999999", headers=DEV_VIEWER).status_code == 404


def test_historico_v2_tem_contrato_global_diffs_e_primeira_carga_agregada():
    objeto_id = _objeto_da_suite("FonteDados")
    r = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "todas", "pagina": 1, "tamanho": 500},
        headers=DEV_VIEWER,
    )
    assert r.status_code == 200, r.text
    corpo = r.json()
    assert set(corpo) == {
        "versao_contrato", "objeto", "itens", "total", "pagina", "tamanho",
        "filtro", "filtro_efetivo", "areas_disponiveis", "retencao_tecnica_dias",
    }
    assert corpo["versao_contrato"] == 2
    assert corpo["filtro_efetivo"] == "todas"
    assert corpo["areas_disponiveis"] == {"catalogo": True, "privacidade": True}
    assert corpo["objeto"] == {
        "ObjetoId": objeto_id,
        "NomeObjeto": "FonteDados",
        "EstaNoCatalogo": True,
    }
    assert corpo["filtro"] == "todas"
    assert corpo["pagina"] == 1 and corpo["tamanho"] == 500
    assert corpo["total"] == len(corpo["itens"])
    assert corpo["retencao_tecnica_dias"] == 730

    campos_evento = {
        "EventoId", "Origem", "TipoAlvo", "EntidadeId", "NomeAlvo",
        "TipoEvento", "RegistradoEm", "EhAtual", "ExecucaoId", "Autor",
        "ColunasIniciais", "Alteracoes",
    }
    assert corpo["itens"]
    assert all(set(item) == campos_evento for item in corpo["itens"])
    assert {item["Origem"] for item in corpo["itens"]} <= {"CATALOGO", "LGPD"}
    assert {item["TipoAlvo"] for item in corpo["itens"]} <= {"ATIVO", "COLUNA"}
    assert {item["TipoEvento"] for item in corpo["itens"]} <= {
        "CRIACAO", "ALTERACAO", "REMOCAO", "RESTAURACAO",
    }
    assert len({item["EventoId"] for item in corpo["itens"]}) == corpo["total"]
    for item in corpo["itens"]:
        digest = item["EventoId"].rsplit(":", 1)[1]
        assert len(digest) == 64
        int(digest, 16)
    assert [item["RegistradoEm"] for item in corpo["itens"]] == sorted(
        (item["RegistradoEm"] for item in corpo["itens"]), reverse=True,
    )
    assert "Hash" not in str(corpo)

    criado = next(item for item in corpo["itens"]
                  if item["Origem"] == "CATALOGO"
                  and item["TipoAlvo"] == "ATIVO"
                  and item["TipoEvento"] == "CRIACAO")
    assert criado["ColunasIniciais"] == 4
    assert criado["Alteracoes"] == []
    sem_predecessor = next(
        item for item in corpo["itens"]
        if item["NomeAlvo"] == "coluna_predecessor_expurgado"
    )
    assert sem_predecessor["TipoEvento"] == "ALTERACAO"
    assert sem_predecessor["Alteracoes"] == []
    # As quatro colunas da primeira coleta pertencem ao evento-base; somente a
    # coluna surgida na segunda coleta ganha um evento individual de criacao.
    criacoes_coluna = [item["NomeAlvo"] for item in corpo["itens"]
                       if item["Origem"] == "CATALOGO"
                       and item["TipoAlvo"] == "COLUNA"
                       and item["TipoEvento"] == "CRIACAO"]
    assert criacoes_coluna == ["coluna_adicionada_depois"]
    criada_depois = next(item for item in corpo["itens"]
                         if item["NomeAlvo"] == "coluna_adicionada_depois"
                         and item["Origem"] == "CATALOGO"
                         and item["TipoEvento"] == "CRIACAO")
    assert any(alt == {
        "Campo": "TipoCompleto", "Rotulo": "Tipo da coluna",
        "Antes": None, "Depois": "datetime2(7)",
    } for alt in criada_depois["Alteracoes"])

    marcacao_criada = next(
        item for item in corpo["itens"]
        if item["Origem"] == "LGPD" and item["TipoAlvo"] == "ATIVO"
        and item["TipoEvento"] == "CRIACAO"
    )
    assert any(alt["Campo"] == "BaseLegal" and alt["Antes"] is None
               and alt["Depois"] == "Execucao de contrato"
               for alt in marcacao_criada["Alteracoes"])

    resize = next(
        item for item in corpo["itens"]
        if item["Origem"] == "CATALOGO" and item["TipoAlvo"] == "COLUNA"
        and item["TipoEvento"] == "ALTERACAO"
        and item["NomeAlvo"] == "descricao_registro"
        and any(alt["Campo"] == "TipoCompleto" for alt in item["Alteracoes"])
    )
    alteracao_tipo = next(alt for alt in resize["Alteracoes"]
                          if alt["Campo"] == "TipoCompleto")
    assert {alteracao_tipo["Antes"], alteracao_tipo["Depois"]} == {
        "nvarchar(200)", "nvarchar(400)",
    }
    assert set(alteracao_tipo) == {"Campo", "Rotulo", "Antes", "Depois"}

    definicao = next(
        alt
        for item in corpo["itens"]
        for alt in item["Alteracoes"]
        if alt["Campo"] == "DefinicaoModulo"
    )
    assert definicao["Antes"] != definicao["Depois"]

    assert any(
        alteracao["Campo"] == "Descricao"
        and alteracao["Antes"] != alteracao["Depois"]
        and alteracao["Antes"].lower() == alteracao["Depois"].lower()
        for item in corpo["itens"]
        for alteracao in item["Alteracoes"]
        if isinstance(alteracao["Antes"], str) and isinstance(alteracao["Depois"], str)
    ), "alteracao somente de caixa nao pode sumir sob a collation CI do banco"


def test_diff_historico_nao_inventa_estado_anterior_apos_retencao():
    assert rotas_modulo._alteracoes_historico({
        "Origem": "CATALOGO",
        "TipoAlvo": "COLUNA",
        "TipoEvento": "ALTERACAO",
        "EstadoAntes": None,
        "EstadoDepois": '{"NomeColuna":"sobrevivente","EstaPresente":true}',
        "DefinicaoAlterada": False,
    }) == []


def test_historico_v2_pagina_filtra_origem_e_valida_tipo():
    objeto_id = _objeto_da_suite("FonteDados")
    primeira = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "todas", "pagina": 1, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    segunda = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "todas", "pagina": 2, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    repetida = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "todas", "pagina": 1, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    assert primeira.status_code == segunda.status_code == repetida.status_code == 200
    assert primeira.json()["total"] == segunda.json()["total"]
    assert primeira.json()["itens"] == repetida.json()["itens"]
    assert {item["EventoId"] for item in primeira.json()["itens"]}.isdisjoint(
        item["EventoId"] for item in segunda.json()["itens"]
    )
    fora = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "todas", "pagina": 999, "tamanho": 2},
        headers=DEV_VIEWER,
    )
    assert fora.status_code == 200
    assert fora.json()["total"] == primeira.json()["total"]
    assert fora.json()["pagina"] == 999 and fora.json()["itens"] == []

    catalogo = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "catalogo", "tamanho": 500}, headers=DEV_VIEWER,
    )
    lgpd = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "lgpd", "tamanho": 500}, headers=DEV_VIEWER,
    )
    assert catalogo.status_code == lgpd.status_code == 200
    assert catalogo.json()["filtro"] == "catalogo"
    assert lgpd.json()["filtro"] == "lgpd"
    assert all(item["Origem"] == "CATALOGO" for item in catalogo.json()["itens"])
    assert all(item["Origem"] == "LGPD" for item in lgpd.json()["itens"])
    assert primeira.json()["total"] == catalogo.json()["total"] + lgpd.json()["total"]
    assert any(item["TipoEvento"] == "ALTERACAO" for item in lgpd.json()["itens"])
    # Ator continua visivel a VIEWER, como no contrato vigente de classificacao.
    assert {item["Autor"] for item in lgpd.json()["itens"]} >= {
        "curador@teste", "revisor@teste",
    }
    assert cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "seguranca"}, headers=DEV_VIEWER,
    ).status_code == 422
    assert cliente.get(
        "/api/catalogo/ativos/999999999/historico", headers=DEV_VIEWER,
    ).status_code == 404


def test_tombstone_so_abre_visao_geral_e_historico():
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute(
            "SELECT ObjetoId FROM pub.vAtivoCabecalho WHERE NomeObjeto = N'ObjetoInativo'"
        )
        objeto_id = int(cur.fetchone().ObjetoId)

    geral = cliente.get(f"/api/catalogo/ativos/{objeto_id}", headers=DEV_VIEWER)
    assert geral.status_code == 200, geral.text
    assert geral.json()["EstaNoCatalogo"] is False
    assert geral.json()["qtde_colunas"] == 0
    assert geral.json()["qtde_indices"] == 0
    assert geral.json()["qtde_restricoes"] == 0
    assert geral.json()["perfil"] is None

    historico = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tamanho": 500}, headers=DEV_VIEWER,
    )
    assert historico.status_code == 200, historico.text
    assert historico.json()["objeto"]["EstaNoCatalogo"] is False
    assert any(item["TipoAlvo"] == "ATIVO" and item["TipoEvento"] == "REMOCAO"
               for item in historico.json()["itens"])

    for aba in (
        "colunas", "estrutura", "classificacao", "linhagem", "linhagem-grafo",
        "impacto", "acessos",
    ):
        r = cliente.get(f"/api/catalogo/ativos/{objeto_id}/{aba}", headers=DEV_VIEWER)
        assert r.status_code == 404, f"subaba {aba} ressuscitou tombstone: {r.text}"


def test_historico_preserva_marca_de_coluna_inativa_e_ignora_legado_vazio():
    objeto_id = _objeto_da_suite("FonteDados")
    r = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/historico",
        params={"tipo": "lgpd", "tamanho": 500}, headers=DEV_VIEWER,
    )
    assert r.status_code == 200, r.text
    marca_inativa = [item for item in r.json()["itens"]
                     if item["NomeAlvo"] == "coluna_inativa"]
    assert {item["TipoEvento"] for item in marca_inativa} == {
        "CRIACAO", "REMOCAO", "RESTAURACAO",
    }
    remocao = next(item for item in marca_inativa if item["TipoEvento"] == "REMOCAO")
    assert any(alt["Campo"] == "Observacoes"
               and alt["Antes"] == "seed-alvo-inativo-coluna"
               and alt["Depois"] is None for alt in remocao["Alteracoes"])

    outro_id = _objeto_da_suite("FonteDados.coluna_outro")
    legado = cliente.get(
        f"/api/catalogo/ativos/{outro_id}/historico",
        params={"tipo": "lgpd", "tamanho": 500}, headers=DEV_VIEWER,
    )
    assert legado.status_code == 200, legado.text
    assert legado.json()["total"] == 0
    assert legado.json()["itens"] == []

    catalogo_sem_intermediarios = cliente.get(
        f"/api/catalogo/ativos/{outro_id}/historico",
        params={"tipo": "catalogo", "tamanho": 500}, headers=DEV_VIEWER,
    )
    assert catalogo_sem_intermediarios.status_code == 200
    assert catalogo_sem_intermediarios.json()["total"] == 1
    assert [item["TipoEvento"]
            for item in catalogo_sem_intermediarios.json()["itens"]] == ["CRIACAO"]


def test_operacao_backup_visivel():
    """A16: a saude de backup por banco - o seed nao tem historico de backup, entao
    o banco da semente aparece com a bandeira SemBackup (a ausencia E o dado)."""
    r = cliente.get("/api/operacao/backup", headers=DEV_VIEWER)
    assert r.status_code == 200
    itens = r.json()["itens"]
    assert len(itens) >= 1
    banco = next(i for i in itens if i["NomeBanco"] == "SuiteBanco")
    assert banco["SemBackup"], "banco sem historico tem que carregar a bandeira"
    for chave in (
        "UltimoFullEm", "UltimoDiffEm", "UltimoLogEm", "DiasSemFull",
        "TipoFonte", "NomeServidor",
    ):
        assert chave in banco


def test_operacao_saude_cruza_fontes_ativas_com_seis_escopos_sem_misturar_homonimas():
    """W11.1: ausencia de execucao e dado; nome de fonte nao e identidade."""
    from conftest import TEST_DB, _connect

    codigos = {
        "CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL",
    }
    with _fonte_homonima_temporaria() as ids:
        fonte_homonima_id = ids[0]
        r = cliente.get("/api/operacao/saude", headers=DEV_VIEWER)

        # Fonte inativa nao pertence a matriz operacional corrente, ainda que
        # seu historico continue preservado em ctrl.ExecucaoColeta.
        conexao = _connect(TEST_DB)
        try:
            cur = conexao.cursor()
            execucao_aberta_id: int | None = None
            try:
                cur.execute("""
                    INSERT INTO ctrl.ExecucaoColeta
                        (FonteId, Dominio, Status, NomeColetor, IniciadoEm)
                    OUTPUT inserted.ExecucaoId
                    VALUES (?, 'CATALOGO', 'EXECUTANDO', N'teste-saude', SYSUTCDATETIME())
                """, fonte_homonima_id)
                execucao_aberta_id = int(cur.fetchone()[0])
                em_andamento = cliente.get("/api/operacao/saude", headers=DEV_VIEWER)
                linha_aberta = next(
                    item for item in em_andamento.json()["itens"]
                    if item["FonteId"] == fonte_homonima_id and item["Dominio"] == "CATALOGO"
                )
            finally:
                if execucao_aberta_id is not None:
                    cur.execute(
                        "DELETE FROM ctrl.ExecucaoColeta WHERE ExecucaoId = ?", execucao_aberta_id,
                    )
            assert linha_aberta["UltimoStatus"] == "EXECUTANDO"
            assert linha_aberta["Total7d"] == linha_aberta["Sucesso7d"] == 0

            cur.execute(
                "UPDATE ctrl.Fonte SET EstaAtiva = 0 WHERE FonteId = ?", fonte_homonima_id,
            )
            inativa = cliente.get("/api/operacao/saude", headers=DEV_VIEWER)
            assert all(item["FonteId"] != fonte_homonima_id for item in inativa.json()["itens"])
        finally:
            conexao.close()

    assert r.status_code == 200, r.text
    corpo = r.json()
    assert corpo["versao_contrato"] == 2
    assert app.openapi()["paths"]["/api/operacao/saude"]["get"]["responses"]["200"][
        "content"
    ]["application/json"]["schema"]["$ref"].endswith("/RespostaSaudeColeta")
    assert "versao_contrato" in app.openapi()["components"]["schemas"][
        "RespostaSaudeColeta"
    ]["required"]

    # Apenas a matriz atual deve existir na instalação direta.
    conexao = _connect(TEST_DB)
    try:
        cur = conexao.cursor()
        assert cur.execute("SELECT OBJECT_ID('pub.vSaudeMatriz','V')").fetchval() is None
        assert cur.execute("SELECT OBJECT_ID('pub.vSaudeMatrizV2','V')").fetchval() is not None
    finally:
        conexao.close()

    homonimas = [item for item in corpo["itens"] if item["NomeFonte"] == "suite-base"]
    por_fonte: dict[int, list[dict]] = {}
    for item in homonimas:
        por_fonte.setdefault(item["FonteId"], []).append(item)

    fonte_base_id = next(item["FonteId"] for item in homonimas if item["NomeServidor"] == "suite-host,1433")
    assert set(por_fonte) == {fonte_base_id, fonte_homonima_id}
    assert all({item["Dominio"] for item in itens} == codigos for itens in por_fonte.values())
    assert all(len(itens) == 6 for itens in por_fonte.values())
    assert all(item["UltimoStatus"] is None for item in por_fonte[fonte_homonima_id])

    catalogo = next(item for item in por_fonte[fonte_base_id] if item["Dominio"] == "CATALOGO")
    assert catalogo["UltimoStatus"] == "CONCLUIDO"
    assert catalogo["TipoFonte"] == "SQLSERVER"
    assert catalogo["Total7d"] == catalogo["Sucesso7d"] >= 1
    assert all(item["Dominio"] not in {
        "DETECCAO_PII", "EXPURGO", "EXPORT_LEDGER", "DIGEST_LEDGER",
    } for item in corpo["itens"])


def test_operacao_backup_log_sem_full_nao_aparece_em_dia():
    """W11.1: LOG e diferencial isolados nao substituem um completo restauravel."""
    from conftest import TEST_DB, _connect

    conexao = _connect(TEST_DB)
    historico_ids: list[int] = []
    try:
        cur = conexao.cursor()
        cur.execute("""
            DECLARE @BancoId INT, @ExecucaoId BIGINT;
            SELECT TOP (1) @BancoId = BancoDadosId
            FROM cat.BancoDados WHERE NomeBanco = N'SuiteBanco';
            SELECT TOP (1) @ExecucaoId = ExecucaoId
            FROM ctrl.ExecucaoColeta ORDER BY ExecucaoId;
            INSERT INTO oper.HistoricoBackup
                (BancoDadosId, ExecucaoId, TipoBackup, InicioBackup, FimBackup, TamanhoBackupKB)
            OUTPUT inserted.HistoricoBackupId
            VALUES
                (@BancoId, @ExecucaoId, 'L', DATEADD(MINUTE, -5, SYSUTCDATETIME()),
                 SYSUTCDATETIME(), 128),
                (@BancoId, @ExecucaoId, 'I', DATEADD(MINUTE, -10, SYSUTCDATETIME()),
                 DATEADD(MINUTE, -9, SYSUTCDATETIME()), 512);
        """)
        historico_ids = [int(linha[0]) for linha in cur.fetchall()]
        r = cliente.get("/api/operacao/backup", headers=DEV_VIEWER)
        assert r.status_code == 200, r.text
        banco = next(i for i in r.json()["itens"] if i["NomeBanco"] == "SuiteBanco")
        assert banco["UltimoLogEm"] is not None
        assert banco["UltimoDiffEm"] is not None
        assert banco["UltimoFullEm"] is None
        assert banco["DiasSemFull"] is None
        assert banco["SemBackup"]
    finally:
        if historico_ids:
            placeholders = ",".join("?" for _ in historico_ids)
            conexao.cursor().execute(
                f"DELETE FROM oper.HistoricoBackup WHERE HistoricoBackupId IN ({placeholders})",
                *historico_ids,
            )
        conexao.close()


def test_lgpd_seguranca_operacao():
    assert cliente.get("/api/lgpd/colunas-sensiveis?tamanho=5", headers=DEV_VIEWER).status_code == 200
    assert cliente.get("/api/seguranca/matriz?tamanho=5", headers=DEV_VIEWER).status_code == 200
    assert cliente.get("/api/seguranca/alto-privilegio", headers=DEV_VIEWER).status_code == 200
    assert cliente.get("/api/operacao/crescimento?granularidade=hora", headers=DEV_VIEWER).status_code == 404


def test_permissoes_de_servidor():
    """docs/13: matriz de permissoes de NIVEL SERVIDOR (ponto cego resolvido)."""
    r = cliente.get("/api/seguranca/permissoes-servidor", headers=DEV_VIEWER)
    assert r.status_code == 200
    if r.json()["itens"]:
        chaves = r.json()["itens"][0]
        for c in ("NomeConcedido", "NomePermissao", "EstadoPermissao", "NomeSecuravel"):
            assert c in chaves
    # filtro por permissao crítica
    assert cliente.get("/api/seguranca/permissoes-servidor?permissao=CONTROL SERVER",
                       headers=DEV_VIEWER).status_code == 200


def test_rbac_admin_only():
    """Hierarquia: viewer NAO acessa admin; admin acessa (e o JIT espelhou os usuarios)."""
    assert cliente.get("/api/admin/usuarios", headers=DEV_VIEWER).status_code == 403
    r = cliente.get("/api/admin/usuarios", headers=DEV_ADMIN)
    assert r.status_code == 200
    emails = [u["Email"] for u in r.json()["itens"]]
    assert "viewer@teste" in emails and "admin@teste" in emails  # JIT provisionou


def test_curadoria_fila_e_padroes():
    """F2: fila de curadoria legivel por qualquer papel; filtros funcionam."""
    r = cliente.get("/api/lgpd/curadoria?tamanho=5", headers=DEV_VIEWER)
    assert r.status_code == 200
    corpo = r.json()
    assert "total" in corpo and len(corpo["itens"]) <= 5
    if corpo["itens"]:
        assert corpo["itens"][0]["StatusRevisao"] == "PENDENTE"  # default da fila
    assert cliente.get("/api/lgpd/curadoria?status=TODOS&tamanho=5", headers=DEV_VIEWER).status_code == 200
    assert cliente.get("/api/lgpd/curadoria/padroes", headers=DEV_VIEWER).status_code == 200


def test_curadoria_revisar_rbac_e_validacao():
    """F2: escrita exige CURADOR+; ids inexistentes viram ignorados (sem erro)."""
    corpo = {"candidato_ids": [999999999], "decisao": "CONFIRMADO"}
    assert cliente.post("/api/lgpd/curadoria/revisar", json=corpo, headers=DEV_VIEWER).status_code == 403
    r = cliente.post("/api/lgpd/curadoria/revisar", json=corpo, headers=DEV_CURADOR)
    assert r.status_code == 200
    assert r.json() == {"revisados": 0, "ignorados": 1, "marcadas_auto": 0}
    assert cliente.post("/api/lgpd/curadoria/revisar",
                        json={"candidato_ids": [1], "decisao": "TALVEZ"},
                        headers=DEV_CURADOR).status_code == 422
    assert cliente.post("/api/lgpd/curadoria/revisar",
                        json={"candidato_ids": [], "decisao": "CONFIRMADO"},
                        headers=DEV_CURADOR).status_code == 422


def test_marcacao_upsert_idempotente_e_trilha_auditoria():
    """F2: retry do mesmo upsert nao cria nova versao nem auditoria."""
    fila = cliente.get("/api/lgpd/curadoria?status=TODOS&tamanho=1", headers=DEV_CURADOR).json()
    if not fila["itens"]:
        pytest.skip("fila de curadoria vazia no banco do lab")
    coluna_id = fila["itens"][0]["ColunaId"]
    versao_inicial = _versao_marcacao("coluna", coluna_id)
    corpo = {"versao_esperada": versao_inicial,
             "categoria_lgpd": "SENSIVEL", "responsavel_dado": "curador@teste",
             "observacoes": "teste-automatizado-f2"}
    assert cliente.put(f"/api/lgpd/marcacoes/coluna/{coluna_id}", json=corpo,
                       headers=DEV_VIEWER).status_code == 403
    assert cliente.put(f"/api/lgpd/marcacoes/coluna/{coluna_id}", json=corpo,
                       headers=DEV_OPERADOR).status_code == 403
    from govweb.db import cursor
    with cursor() as cur:
        cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao "
            "WHERE Acao = 'MARCAR_COLUNA' AND EntidadeId = ?", str(coluna_id),
        )
        auditorias_antes = int(cur.fetchone()[0])

    primeira = cliente.put(f"/api/lgpd/marcacoes/coluna/{coluna_id}", json=corpo,
                           headers=DEV_CURADOR)
    assert primeira.status_code == 200 and primeira.json()["alterado"] is True
    assert primeira.json()["versao_marcacao"] != versao_inicial
    with cursor() as cur:
        cur.execute(
            "SELECT AtualizadoEm FROM clsf.MarcacaoCatalogo WHERE ColunaId = ?", coluna_id,
        )
        atualizado_apos_primeira = cur.fetchone().AtualizadoEm
        cur.execute(
            "SELECT COUNT(*) FROM clsf.MarcacaoCatalogo_Historico WHERE ColunaId = ?",
            coluna_id,
        )
        versoes_apos_primeira = int(cur.fetchone()[0])

    repetida = cliente.put(f"/api/lgpd/marcacoes/coluna/{coluna_id}", json=corpo,
                           headers=DEV_CURADOR)
    assert repetida.status_code == 200 and repetida.json()["alterado"] is False
    assert repetida.json()["versao_marcacao"] == primeira.json()["versao_marcacao"]
    with cursor() as cur:
        cur.execute(
            "SELECT AtualizadoEm FROM clsf.MarcacaoCatalogo WHERE ColunaId = ?", coluna_id,
        )
        atualizado_apos_repetida = cur.fetchone().AtualizadoEm
        cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao "
            "WHERE Acao = 'MARCAR_COLUNA' AND EntidadeId = ?", str(coluna_id),
        )
        auditorias_depois = int(cur.fetchone()[0])
        cur.execute(
            "SELECT COUNT(*) FROM clsf.MarcacaoCatalogo_Historico WHERE ColunaId = ?",
            coluna_id,
        )
        versoes_apos_repetida = int(cur.fetchone()[0])
    assert atualizado_apos_repetida == atualizado_apos_primeira
    assert versoes_apos_repetida == versoes_apos_primeira
    assert auditorias_depois == auditorias_antes + 1
    assert cliente.put("/api/lgpd/marcacoes/coluna/999999999", json=corpo,
                       headers=DEV_CURADOR).status_code == 404

    auditoria = cliente.get("/api/admin/auditoria?tamanho=20", headers=DEV_ADMIN).json()
    acoes = [a["Acao"] for a in auditoria["itens"]]
    assert "MARCAR_COLUNA" in acoes


def test_gestao_rbac_403_para_nao_admin():
    """F3 (criterio de pronto): viewer E curador recebem 403 nos endpoints de gestao."""
    corpo = {"nome_fonte": "x", "nome_servidor": "y"}
    for headers in (DEV_VIEWER, DEV_CURADOR):
        assert cliente.post("/api/gestao/fontes", json=corpo, headers=headers).status_code == 403
        assert cliente.get("/api/gestao/parametros/retencao", headers=headers).status_code == 403
        assert cliente.post("/api/gestao/solicitacoes",
                            json={"fonte_id": 1, "dominios": ["CATALOGO"]},
                            headers=headers).status_code == 403


def _aprovar_servidor(servidor: str, credencial_id: int | None = None) -> None:
    """Simula o veredito OK do COLETOR para (servidor, credencial): o gate do
    cadastro exige um TESTE_CONEXAO CONSUMIDA 'OK:%' recente. A suite nao pode
    conectar em alvos fake - injeta o resultado direto na fila, como o scheduler
    faria (usr_farol_web tem INSERT na SolicitacaoExecucao)."""
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute(
            "INSERT INTO ctrl.SolicitacaoExecucao (Dominio, SolicitadoPor, Status, "
            "ConsumidaEm, ResultadoResumo, ServidorAlvo, CredencialId) "
            "VALUES ('TESTE_CONEXAO', 'suite@teste', 'CONSUMIDA', SYSUTCDATETIME(), "
            "'OK: simulado pela suite', ?, ?)",
            servidor, credencial_id,
        )


def _detalhe_fonte(fonte_id: int) -> dict:
    resposta = cliente.get(f"/api/fontes/{fonte_id}", headers=DEV_ADMIN)
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def _versao_fonte(fonte_id: int) -> str:
    versao = _detalhe_fonte(fonte_id)["versao_fonte"]
    assert re.fullmatch(r"f1:[0-9a-fA-F]{16}", versao)
    return versao


def _editar_fonte(fonte_id: int, corpo: dict, *, headers: dict | None = None):
    """PUT fiel ao contrato CAS: a versao vem sempre da ficha autoritativa."""
    return cliente.put(
        f"/api/gestao/fontes/{fonte_id}",
        json={**corpo, "versao_esperada": _versao_fonte(fonte_id)},
        headers=headers or DEV_ADMIN,
    )


@contextmanager
def _batimento_scheduler_temporario(idade_segundos: int | None, *, coleta_viva: bool = False):
    """Isola o sinal da faixa interativa e restaura qualquer estado anterior.

    `None` representa scheduler ausente; um inteiro cria uma replica cuja ultima
    volta interativa ocorreu ha essa quantidade de segundos. `coleta_viva=True`
    mantem apenas os sinais generico/cheio frescos para provar que eles nao
    mascaram a morte do consumidor interativo.
    """
    from conftest import TEST_DB, _connect

    conexao = _connect(TEST_DB)
    cur = conexao.cursor()
    cur.execute(
        "SELECT Nome, UltimoTickEm, UltimoTickCheioEm, "
        "UltimoTickInterativoEm, VersaoColetor "
        "FROM ctrl.BatimentoColetor WHERE Nome LIKE 'scheduler%'"
    )
    anteriores = list(cur.fetchall())
    cur.execute("DELETE FROM ctrl.BatimentoColetor WHERE Nome LIKE 'scheduler%'")
    if idade_segundos is not None or coleta_viva:
        if idade_segundos is None:
            cur.execute(
                "INSERT INTO ctrl.BatimentoColetor "
                "(Nome, UltimoTickEm, UltimoTickCheioEm, "
                "UltimoTickInterativoEm, VersaoColetor) "
                "VALUES ('scheduler:suite-api', SYSUTCDATETIME(), "
                "SYSUTCDATETIME(), NULL, 'suite')"
            )
        else:
            cur.execute(
                "INSERT INTO ctrl.BatimentoColetor "
                "(Nome, UltimoTickEm, UltimoTickCheioEm, "
                "UltimoTickInterativoEm, VersaoColetor) "
                "VALUES ('scheduler:suite-api', SYSUTCDATETIME(), NULL, "
                "DATEADD(SECOND, ?, SYSUTCDATETIME()), 'suite')",
                -idade_segundos,
            )
    try:
        yield
    finally:
        cur.execute("DELETE FROM ctrl.BatimentoColetor WHERE Nome LIKE 'scheduler%'")
        for linha in anteriores:
            cur.execute(
                "INSERT INTO ctrl.BatimentoColetor "
                "(Nome, UltimoTickEm, UltimoTickCheioEm, UltimoTickInterativoEm, VersaoColetor) "
                "VALUES (?,?,?,?,?)",
                linha.Nome, linha.UltimoTickEm, linha.UltimoTickCheioEm,
                linha.UltimoTickInterativoEm, linha.VersaoColetor,
            )
        conexao.close()


@pytest.mark.parametrize("idade_legado", [0, 600], ids=["legado_fresco", "legado_antigo"])
@pytest.mark.parametrize("replica_real", [False, True], ids=["so_legado", "com_replica"])
def test_resumo_scheduler_ignora_batimento_legado(idade_legado, replica_real):
    from conftest import TEST_DB, _connect

    with _batimento_scheduler_temporario(0 if replica_real else None):
        with closing(_connect(TEST_DB)) as conexao:
            conexao.cursor().execute(
                "INSERT ctrl.BatimentoColetor "
                "(Nome,UltimoTickEm,UltimoTickCheioEm,UltimoTickInterativoEm) "
                "VALUES ('scheduler',DATEADD(SECOND,?,SYSUTCDATETIME()),"
                "DATEADD(SECOND,?,SYSUTCDATETIME()),DATEADD(SECOND,?,SYSUTCDATETIME()))",
                -idade_legado, -idade_legado, -idade_legado,
            )
        resposta = cliente.get("/api/insights/resumo", headers=DEV_ADMIN)
        assert resposta.status_code == 200, resposta.text
        estado = resposta.json()["scheduler"]
        assert estado["replicas_vivas"] == int(replica_real)
        assert estado["replicas_paradas"] == 0
        assert estado["sem_batimento"] is not replica_real
        # A replica desta fixture nao tem tick cheio. O legado nao pode
        # fornecer esse sinal nem mascarar a faixa de coleta parada.
        assert estado["ultimo_tick_cheio"] is None
        assert estado["coleta_parada"] is True
        if not replica_real:
            assert estado["ultimo_tick"] is None
            assert estado["atraso_seg"] is None


def _quantidade_pre_testes(servidor: str) -> int:
    from conftest import TEST_DB, _connect

    conexao = _connect(TEST_DB)
    try:
        cur = conexao.cursor()
        cur.execute(
            "SELECT COUNT(*) FROM ctrl.SolicitacaoExecucao "
            "WHERE Dominio='TESTE_CONEXAO' AND ServidorAlvo=?",
            servidor,
        )
        return int(cur.fetchone()[0])
    finally:
        conexao.close()


def _quantidade_auditorias_fonte(fonte_id: int, acao: str = "EDITAR_FONTE") -> int:
    from conftest import TEST_DB, _connect

    conexao = _connect(TEST_DB)
    try:
        cur = conexao.cursor()
        cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao "
            "WHERE Acao=? AND Entidade='ctrl.Fonte' AND EntidadeId=?",
            acao, str(fonte_id),
        )
        return int(cur.fetchone()[0])
    finally:
        conexao.close()


def _fonte_de_teste_f3() -> int:
    """Cria (ou reusa) a fonte de teste da gestao - ATIVA (sob demanda recusa
    fonte inativa desde docs/13) e com servidor fake, sem agenda (nunca coleta
    sozinha; solicitacao avulsa falha rapido no alvo fake, ruido aceitavel)."""
    corpo = {"tipo_fonte": "SQLSERVER", "nome_fonte": "teste-f3-ui",
             "nome_servidor": "servidor-fake-f3,1433", "ambiente": "DEV", "esta_ativa": True}
    _aprovar_servidor("servidor-fake-f3,1433")     # gate: cadastro exige teste OK
    r = cliente.post("/api/gestao/fontes", json=corpo, headers=DEV_ADMIN)
    if r.status_code == 201:
        return r.json()["FonteId"]
    assert r.status_code == 409  # rerun da suite: ja existe
    fontes = cliente.get("/api/fontes", headers=DEV_ADMIN).json()["itens"]
    fonte_id = next(f["FonteId"] for f in fontes if f["NomeFonte"] == "teste-f3-ui")
    # rerun de suite antiga pode te-la deixado inativa - reativa p/ o dedupe
    _aprovar_servidor("servidor-fake-f3,1433")
    resposta = _editar_fonte(fonte_id, corpo)
    assert resposta.status_code == 200, resposta.text
    return fonte_id


def test_gestao_fonte_criar_editar():
    fonte_id = _fonte_de_teste_f3()
    corpo = {"tipo_fonte": "SQLSERVER", "nome_fonte": "teste-f3-ui",
             "nome_servidor": "servidor-fake-f3,1433", "ambiente": "DEV",
             "descricao": "editada pela suite", "esta_ativa": False}
    r = _editar_fonte(fonte_id, corpo)
    assert r.status_code == 200 and r.json()["Descricao"] == "editada pela suite"
    assert cliente.put(
        "/api/gestao/fontes/999999999",
        json={**corpo, "versao_esperada": "f1:0000000000000000"},
        headers=DEV_ADMIN,
    ).status_code == 404
    assert cliente.post("/api/gestao/fontes", json={**corpo, "ambiente": "XPTO"},
                        headers=DEV_ADMIN).status_code == 422
    # regra do produto: servidor SEMPRE FQDN,porta - instancia nomeada e sem porta caem
    assert cliente.post("/api/gestao/fontes",
                        json={**corpo, "nome_fonte": "x", "nome_servidor": "host\\INSTANCIA"},
                        headers=DEV_ADMIN).status_code == 422
    assert cliente.post("/api/gestao/fontes",
                        json={**corpo, "nome_fonte": "x", "nome_servidor": "so-o-host"},
                        headers=DEV_ADMIN).status_code == 422
    # O modelo nao promete engines que o coletor ainda nao executa.
    assert cliente.post("/api/gestao/fontes",
                        json={**corpo, "tipo_fonte": "POSTGRES", "nome_fonte": "engine-futuro"},
                        headers=DEV_ADMIN).status_code == 422


def test_onboarding_normaliza_fonte_grupo_ambiente_e_credencial():
    sufixo = uuid.uuid4().hex[:8]
    sigla = f"N{sufixo[:6]}".upper()
    ambiente = cliente.post(
        "/api/gestao/ambientes",
        json={"sigla": f"  {sigla.lower()}  ", "nome": "  Ambiente normalizado  "},
        headers=DEV_ADMIN,
    )
    assert ambiente.status_code == 201, ambiente.text
    assert ambiente.json()["Sigla"] == sigla
    assert ambiente.json()["Nome"] == "Ambiente normalizado"

    nome_grupo = f"grupo-normalizado-{sufixo}"
    grupo = cliente.post(
        "/api/gestao/colecoes",
        json={"nome": f"  {nome_grupo}  ", "descricao": "  Grupo da suite  "},
        headers=DEV_ADMIN,
    )
    assert grupo.status_code == 201, grupo.text
    assert grupo.json()["Nome"] == nome_grupo
    assert grupo.json()["Descricao"] == "Grupo da suite"

    nome_credencial = f"cred-normalizada-{sufixo}"
    credencial = cliente.post(
        "/api/gestao/credenciais",
        json={
            "nome_credencial": f"  {nome_credencial}  ",
            "tipo_fonte": "  sqlserver  ",
            "tipo_autenticacao": "  senha  ",
            "origem_segredo": "  metastore  ",
            # Identificador externo nao e normalizado: use exatamente o valor
            # que a fonte reconhece; somente nomes humanos e codigos sao trimados.
            "usuario_sql": "usr_normalizado",
            "segredo": "senha-da-suite",
            "descricao": "  Credencial da suite  ",
        },
        headers=DEV_ADMIN,
    )
    assert credencial.status_code == 201, credencial.text
    cred = credencial.json()
    assert cred["NomeCredencial"] == nome_credencial
    assert cred["TipoFonte"] == "SQLSERVER"
    assert cred["TipoAutenticacao"] == "SENHA"
    assert cred["OrigemSegredo"] == "METASTORE"
    assert cred["UsuarioSql"] == "usr_normalizado"
    assert cred["Descricao"] == "Credencial da suite"

    servidor = f"norm-{sufixo}.suite.local,1433"
    _aprovar_servidor(servidor, cred["CredencialId"])
    nome_fonte = f"fonte-normalizada-{sufixo}"
    fonte = cliente.post(
        "/api/gestao/fontes",
        json={
            "tipo_fonte": "  sqlserver  ",
            "hospedagem": "  gerenciado  ",
            "nome_fonte": f"  {nome_fonte}  ",
            "nome_servidor": f"  {servidor}  ",
            "ambiente": f"  {sigla.lower()}  ",
            "descricao": "  Fonte da suite  ",
            "esta_ativa": False,
            "colecao_id": grupo.json()["ColecaoId"],
            "credencial_id": cred["CredencialId"],
        },
        headers=DEV_ADMIN,
    )
    assert fonte.status_code == 201, fonte.text
    criada = fonte.json()
    assert criada["TipoFonte"] == "SQLSERVER"
    assert criada["Hospedagem"] == "GERENCIADO"
    assert criada["NomeFonte"] == nome_fonte
    assert criada["NomeServidor"] == servidor
    assert criada["Ambiente"] == sigla
    assert criada["Descricao"] == "Fonte da suite"
    assert criada["ColecaoId"] == grupo.json()["ColecaoId"]
    assert criada["CredencialId"] == cred["CredencialId"]
    assert re.fullmatch(r"f1:[0-9A-F]{16}", criada["versao_fonte"])

    ficha = _detalhe_fonte(criada["FonteId"])
    assert ficha["versao_fonte"] == criada["versao_fonte"]
    assert ficha["credencial"]["CredencialId"] == cred["CredencialId"]


def test_onboarding_recusa_obrigatorios_vazios_depois_do_trim():
    casos = [
        (
            "/api/gestao/ambientes",
            {"sigla": "VAZIO", "nome": "   "},
            "body.nome",
        ),
        (
            "/api/gestao/colecoes",
            {"nome": "   "},
            "body.nome",
        ),
        (
            "/api/gestao/credenciais",
            {
                "nome_credencial": "   ", "tipo_autenticacao": "SENHA",
                "usuario_sql": "usr", "segredo": "senha",
            },
            "body.nome_credencial",
        ),
        (
            "/api/gestao/fontes",
            {
                "nome_fonte": "   ", "nome_servidor": "vazio.suite.local,1433",
                "ambiente": "DEV",
            },
            "body.nome_fonte",
        ),
    ]
    for rota, corpo, campo in casos:
        resposta = cliente.post(rota, json=corpo, headers=DEV_ADMIN)
        assert resposta.status_code == 422, (rota, resposta.text)
        assert any(erro["campo"] == campo for erro in resposta.json().get("erros", [])), resposta.text


def test_edicao_fonte_exige_token_e_impede_sobrescrita_concorrente():
    sufixo = uuid.uuid4().hex[:8]
    servidor = f"cas-{sufixo}.suite.local,1433"
    _aprovar_servidor(servidor)
    corpo = {
        "tipo_fonte": "SQLSERVER",
        "hospedagem": "VM",
        "nome_fonte": f"fonte-cas-{sufixo}",
        "nome_servidor": servidor,
        "ambiente": "DEV",
        "descricao": "estado inicial",
        "esta_ativa": False,
        "colecao_id": None,
        "credencial_id": None,
    }
    criacao = cliente.post("/api/gestao/fontes", json=corpo, headers=DEV_ADMIN)
    assert criacao.status_code == 201, criacao.text
    fonte_id = criacao.json()["FonteId"]
    versao_a = criacao.json()["versao_fonte"]
    assert re.fullmatch(r"f1:[0-9A-F]{16}", versao_a)

    sem_versao = cliente.put(
        f"/api/gestao/fontes/{fonte_id}", json=corpo, headers=DEV_ADMIN,
    )
    assert sem_versao.status_code == 422
    assert any(
        erro["campo"] == "body.versao_esperada"
        for erro in sem_versao.json().get("erros", [])
    )
    invalida = cliente.put(
        f"/api/gestao/fontes/{fonte_id}",
        json={**corpo, "versao_esperada": "f1:nao-e-hex"},
        headers=DEV_ADMIN,
    )
    assert invalida.status_code == 422

    auditorias_antes = _quantidade_auditorias_fonte(fonte_id)
    primeira = cliente.put(
        f"/api/gestao/fontes/{fonte_id}",
        json={
            **corpo,
            "descricao": "salvo pela sessao A",
            "versao_esperada": "f1:" + versao_a[3:].lower(),
        },
        headers=DEV_ADMIN,
    )
    assert primeira.status_code == 200, primeira.text
    versao_b = primeira.json()["versao_fonte"]
    assert re.fullmatch(r"f1:[0-9A-F]{16}", versao_b)
    assert versao_b != versao_a

    concorrente = cliente.put(
        f"/api/gestao/fontes/{fonte_id}",
        json={**corpo, "descricao": "sobrescrita pela sessao B", "versao_esperada": versao_a},
        headers=DEV_ADMIN,
    )
    assert concorrente.status_code == 409, concorrente.text
    assert concorrente.json()["codigo"] == "FONTE_VERSAO_DIVERGENTE"
    assert "alterada desde a leitura" in concorrente.json()["detail"]
    ficha = _detalhe_fonte(fonte_id)
    assert ficha["Descricao"] == "salvo pela sessao A"
    assert ficha["versao_fonte"] == versao_b
    assert _quantidade_auditorias_fonte(fonte_id) == auditorias_antes + 1


def test_ambientes_listagem():
    """Lista publica (todos os papeis) que alimenta dropdown e badges. PRD nasce
    produtivo; DEV/HMG nao - e isso que dirige o destaque de producao na UI."""
    r = cliente.get("/api/ambientes", headers=DEV_VIEWER)
    assert r.status_code == 200
    por_sigla = {a["Sigla"]: a for a in r.json()["itens"]}
    assert {"DEV", "HMG", "PRD"} <= set(por_sigla)
    assert por_sigla["PRD"]["EhProducao"] and not por_sigla["DEV"]["EhProducao"]


def test_gestao_ambiente_crud_e_rbac():
    novo = {"sigla": "SUITE", "nome": "Ambiente da suite", "eh_producao": False,
            "ordem": 500, "ativo": True}
    # viewer nao gerencia ambientes (rota /gestao e ADMIN-only)
    assert cliente.post("/api/gestao/ambientes", json=novo, headers=DEV_VIEWER).status_code == 403
    # admin cria (201) ou reusa em rerun (409)
    assert cliente.post("/api/gestao/ambientes", json=novo, headers=DEV_ADMIN).status_code in (201, 409)
    # edita: vira produtivo (o unico bit de semantica que o sistema interpreta)
    r = cliente.put("/api/gestao/ambientes/SUITE", json={**novo, "eh_producao": True}, headers=DEV_ADMIN)
    assert r.status_code == 200 and r.json()["EhProducao"]
    # sigla mal-formada (espaco) -> 422
    assert cliente.post("/api/gestao/ambientes", json={**novo, "sigla": "in valido"},
                        headers=DEV_ADMIN).status_code == 422
    # editar sigla inexistente -> 404
    assert cliente.put("/api/gestao/ambientes/NAOEXISTE", json=novo, headers=DEV_ADMIN).status_code == 404


def test_mutacao_e_auditoria_fazem_rollback_juntas(monkeypatch):
    """Se a trilha falhar, a entidade de negocio nao pode ficar persistida."""
    from govweb import auditoria

    original = auditoria.registrar

    def falhar_na_auditoria(*args, **kwargs):
        if args[1] == "CRIAR_AMBIENTE":
            raise RuntimeError("falha de auditoria simulada")
        return original(*args, **kwargs)

    corpo = {"sigla": "TXAUDIT", "nome": "Rollback da auditoria", "ordem": 701, "ativo": True}
    with monkeypatch.context() as contexto:
        contexto.setattr(auditoria, "registrar", falhar_na_auditoria)
        resposta = cliente.post("/api/gestao/ambientes", json=corpo, headers=DEV_ADMIN)
        assert resposta.status_code == 500

    ambientes = cliente.get("/api/ambientes", headers=DEV_ADMIN).json()["itens"]
    assert all(item["Sigla"] != "TXAUDIT" for item in ambientes)


def _janela_de_teste() -> int:
    """Cria (ou reusa) uma janela BRT para os testes de agenda."""
    corpo = {"nome": "SUITE janela", "expressao_cron": "0 2 * * *", "fuso_horario": "America/Sao_Paulo"}
    r = cliente.post("/api/gestao/janelas", json=corpo, headers=DEV_ADMIN)
    if r.status_code == 201:
        return r.json()["JanelaId"]
    janelas = cliente.get("/api/janelas", headers=DEV_ADMIN).json()["itens"]
    return next(j["JanelaId"] for j in janelas if j["Nome"] == "SUITE janela")


def test_papel_operador_opera_mas_nao_administra():
    """OPERADOR (paralelo ao CURADOR, 2026-07-26): opera a coleta, mas segredos/
    parametros/padroes sao ADMIN. E CURADOR nao opera (papeis nao se contem)."""
    amb = {"sigla": "OPS", "nome": "Operador teste", "eh_producao": False, "ordem": 600, "ativo": True}
    # OPERA: cria ambiente (201 ou 409 em rerun) + LE a lista de credenciais (p/ associar)
    assert cliente.post("/api/gestao/ambientes", json=amb, headers=DEV_OPERADOR).status_code in (201, 409)
    assert cliente.get("/api/gestao/credenciais", headers=DEV_OPERADOR).status_code == 200
    # NAO administra: criar credencial (segredo) / parametro / padrao PII -> 403
    cred = {"nome_credencial": "op-nao-pode", "tipo_autenticacao": "SENHA", "usuario_sql": "x", "segredo": "y"}
    assert cliente.post("/api/gestao/credenciais", json=cred, headers=DEV_OPERADOR).status_code == 403
    assert cliente.put("/api/gestao/parametros/sistema/SoftDeleteLimiarPct",
                       json={"valor": "20"}, headers=DEV_OPERADOR).status_code == 403
    assert cliente.post("/api/gestao/padroes-pii", json={"nome_padrao": "z", "regex": "z"},
                        headers=DEV_OPERADOR).status_code == 403
    # PARALELO: CURADOR nao opera (nao esta em {OPERADOR, ADMIN}); VIEWER menos ainda
    assert cliente.post("/api/gestao/ambientes", json=amb, headers=DEV_CURADOR).status_code == 403
    assert cliente.post("/api/gestao/ambientes", json=amb, headers=DEV_VIEWER).status_code == 403


def test_gestao_janelas_crud_e_preview_tz():
    corpo = {"nome": "SUITE janela", "expressao_cron": "0 2 * * *", "fuso_horario": "America/Sao_Paulo"}
    # VIEWER/CURADOR nao leem a configuracao operacional nem gerenciam janelas.
    assert cliente.get("/api/janelas", headers=DEV_VIEWER).status_code == 403
    assert cliente.get("/api/janelas", headers=DEV_CURADOR).status_code == 403
    assert cliente.get("/api/janelas", headers=DEV_OPERADOR).status_code == 200
    assert cliente.post("/api/gestao/janelas/testar-cron", headers=DEV_VIEWER,
                        json={"expressao_cron": "0 2 * * *", "fuso_horario": "UTC"}).status_code == 403
    assert cliente.post("/api/gestao/janelas/testar-cron", headers=DEV_CURADOR,
                        json={"expressao_cron": "0 2 * * *", "fuso_horario": "UTC"}).status_code == 403
    assert cliente.post("/api/gestao/janelas", json=corpo, headers=DEV_VIEWER).status_code == 403
    # preview mostra os dois referenciais (local + UTC)
    prev = cliente.post("/api/gestao/janelas/testar-cron", headers=DEV_ADMIN,
                        json={"expressao_cron": "0 2 * * *", "fuso_horario": "America/Sao_Paulo"})
    assert prev.status_code == 200 and len(prev.json()["proximos"]) == 5
    assert "UTC" in prev.json()["proximos"][0] and "America/Sao_Paulo" in prev.json()["proximos"][0]
    # fuso invalido -> 422 (nao e IANA)
    assert cliente.post("/api/gestao/janelas/testar-cron", headers=DEV_ADMIN,
                        json={"expressao_cron": "0 2 * * *", "fuso_horario": "Marte/Olympus"}).status_code == 422
    # cron invalido -> 422
    assert cliente.post("/api/gestao/janelas", headers=DEV_ADMIN,
                        json={**corpo, "nome": "x", "expressao_cron": "99 99 * * *"}).status_code == 422
    assert cliente.post(
        "/api/gestao/janelas/testar-cron",
        headers=DEV_ADMIN,
        json={"expressao_cron": "0 0 31 2 *", "fuso_horario": "UTC"},
    ).status_code == 422
    jid = _janela_de_teste()
    janela = next(
        item for item in cliente.get("/api/janelas", headers=DEV_ADMIN).json()["itens"]
        if item["JanelaId"] == jid
    )
    assert re.fullmatch(r"j1:[0-9A-F]{16}", janela["versao_janela"])
    assert cliente.put(f"/api/gestao/janelas/{jid}", json={
                           **corpo,
                           "descricao": "editada",
                           "versao_esperada": janela["versao_janela"],
                       },
                       headers=DEV_ADMIN).status_code == 200


def test_gestao_agenda_usa_janela():
    jid = _janela_de_teste()
    fonte_id = _fonte_de_teste_f3()
    # coerencia fonte x dominio (rotina interna nao leva fonte)
    assert cliente.post("/api/gestao/agendas", headers=DEV_ADMIN,
                        json={"fonte_id": None, "dominio": "CATALOGO", "janela_id": jid}).status_code == 422
    # janela inexistente -> 404
    assert cliente.post("/api/gestao/agendas", headers=DEV_ADMIN,
                        json={"fonte_id": fonte_id, "dominio": "CATALOGO", "janela_id": 999999}).status_code == 404
    # cria de verdade (ou 409 em rerun: UQ fonte+dominio)
    r = cliente.post("/api/gestao/agendas", headers=DEV_ADMIN,
                     json={"fonte_id": fonte_id, "dominio": "CATALOGO", "janela_id": jid})
    assert r.status_code in (201, 409)
    # a janela agora conta UsadaPor>=1 (raio de explosao) e a agenda expoe a janela
    janelas = {j["JanelaId"]: j for j in cliente.get("/api/janelas", headers=DEV_ADMIN).json()["itens"]}
    assert janelas[jid]["UsadaPor"] >= 1
    ags = cliente.get("/api/agendas", headers=DEV_ADMIN).json()["itens"]
    a = next(x for x in ags if x["FonteId"] == fonte_id and x["Dominio"] == "CATALOGO")
    assert a["NomeJanela"] == "SUITE janela" and a["FusoHorario"] == "America/Sao_Paulo"
    assert "JanelaAtiva" in a


def test_criar_agenda_retorna_identificador_e_audita():
    from conftest import TEST_DB, _connect

    sufixo = uuid.uuid4().hex[:8]
    conexao = _connect(TEST_DB)
    cur = conexao.cursor()
    fonte_id = int(cur.execute(
        "INSERT INTO ctrl.Fonte "
        "(TipoFonte, NomeFonte, NomeServidor, Ambiente, EstaAtiva) "
        "OUTPUT INSERTED.FonteId VALUES ('SQLSERVER', ?, ?, 'DEV', 1)",
        f"fonte-agenda-{sufixo}", f"agenda-{sufixo}.suite.local,1433",
    ).fetchone()[0])
    agenda_id = None
    try:
        resposta = cliente.post(
            "/api/gestao/agendas",
            headers=DEV_OPERADOR,
            json={
                "fonte_id": fonte_id,
                "dominio": "LINHAGEM",
                "janela_id": _janela_de_teste(),
            },
        )
        assert resposta.status_code == 201, resposta.text
        agenda_id = int(resposta.json()["AgendaId"])
        cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao "
            "WHERE Acao='CRIAR_AGENDA' AND Entidade='ctrl.Agenda' AND EntidadeId=?",
            str(agenda_id),
        )
        assert int(cur.fetchone()[0]) == 1
    finally:
        if agenda_id is not None:
            cur.execute(
                "DELETE FROM web.AuditoriaAcao "
                "WHERE Entidade='ctrl.Agenda' AND EntidadeId=?",
                str(agenda_id),
            )
            cur.execute("DELETE FROM ctrl.Agenda WHERE AgendaId=?", agenda_id)
        cur.execute("DELETE FROM ctrl.Fonte WHERE FonteId=?", fonte_id)
        conexao.close()


def test_agenda_put_cas_preserva_identidade_cursor_e_auditoria():
    """Dois editores com a mesma fotografia: somente o primeiro confirma."""
    from conftest import TEST_DB, _connect

    sufixo = uuid.uuid4().hex[:8]
    conexao = _connect(TEST_DB)
    cur = conexao.cursor()
    fonte_id = int(cur.execute(
        "INSERT INTO ctrl.Fonte "
        "(TipoFonte, NomeFonte, NomeServidor, Ambiente, EstaAtiva) "
        "OUTPUT INSERTED.FonteId VALUES ('SQLSERVER', ?, ?, 'DEV', 1)",
        f"fonte-cas-agenda-{sufixo}", f"cas-agenda-{sufixo}.suite.local,1433",
    ).fetchone()[0])
    agenda_id = None
    try:
        criada = cliente.post(
            "/api/gestao/agendas",
            headers=DEV_OPERADOR,
            json={
                "fonte_id": fonte_id,
                "dominio": "OPERACIONAL",
                "janela_id": _janela_de_teste(),
            },
        )
        assert criada.status_code == 201, criada.text
        agenda = criada.json()
        agenda_id = int(agenda["AgendaId"])
        token_lido_por_a_e_b = agenda["versao_agenda"]
        assert re.fullmatch(r"a1:[0-9A-F]{16}", token_lido_por_a_e_b)

        cursor_operacional = dt.datetime(2026, 9, 5, 15, 30)
        cur.execute(
            "UPDATE ctrl.Agenda SET UltimaExecucaoEm=? WHERE AgendaId=?",
            cursor_operacional,
            agenda_id,
        )
        token_apos_cursor = next(
            item["versao_agenda"]
            for item in cliente.get("/api/agendas", headers=DEV_VIEWER).json()["itens"]
            if item["AgendaId"] == agenda_id
        )
        assert token_apos_cursor == token_lido_por_a_e_b

        # A identidade nao existe no contrato de edicao; campos extras falham fechados.
        identidade_mutavel = cliente.put(
            f"/api/gestao/agendas/{agenda_id}",
            headers=DEV_OPERADOR,
            json={
                "fonte_id": fonte_id,
                "dominio": "CATALOGO",
                "janela_id": agenda["JanelaId"],
                "esta_ativa": True,
                "observacao": None,
                "versao_esperada": token_lido_por_a_e_b,
            },
        )
        assert identidade_mutavel.status_code == 422

        payload = {
            "janela_id": agenda["JanelaId"],
            "esta_ativa": False,
            "observacao": "confirmada pelo editor A",
            "versao_esperada": token_lido_por_a_e_b.lower(),
        }
        primeira = cliente.put(
            f"/api/gestao/agendas/{agenda_id}", json=payload, headers=DEV_OPERADOR,
        )
        assert primeira.status_code == 200, primeira.text
        assert primeira.json()["versao_agenda"] != token_lido_por_a_e_b

        segunda = cliente.put(
            f"/api/gestao/agendas/{agenda_id}",
            json={**payload, "observacao": "tentativa obsoleta do editor B"},
            headers=DEV_OPERADOR,
        )
        assert segunda.status_code == 409, segunda.text
        assert segunda.json()["codigo"] == "AGENDA_VERSAO_DIVERGENTE"

        cur.execute(
            "SELECT UltimaExecucaoEm FROM ctrl.Agenda WHERE AgendaId=?",
            agenda_id,
        )
        assert cur.fetchone()[0] == cursor_operacional
        cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao "
            "WHERE Acao='EDITAR_AGENDA' AND EntidadeId=?",
            str(agenda_id),
        )
        assert int(cur.fetchone()[0]) == 1
    finally:
        if agenda_id is not None:
            cur.execute(
                "DELETE FROM web.AuditoriaAcao "
                "WHERE Entidade='ctrl.Agenda' AND EntidadeId=?",
                str(agenda_id),
            )
            cur.execute("DELETE FROM ctrl.Agenda WHERE AgendaId=?", agenda_id)
        cur.execute("DELETE FROM ctrl.Fonte WHERE FonteId=?", fonte_id)
        conexao.close()


def test_janela_put_cas_confere_impacto_incluindo_agenda_inativa():
    """A confirmacao e um numero exato, protegido junto da edicao da Janela."""
    from conftest import TEST_DB, _connect

    sufixo = uuid.uuid4().hex[:8]
    criada = cliente.post(
        "/api/gestao/janelas",
        headers=DEV_OPERADOR,
        json={
            "nome": f"janela-impacto-{sufixo}",
            "expressao_cron": "0 3 * * *",
            "fuso_horario": "UTC",
        },
    )
    assert criada.status_code == 201, criada.text
    janela = criada.json()
    janela_id = int(janela["JanelaId"])

    conexao = _connect(TEST_DB)
    cur = conexao.cursor()
    fonte_id = int(cur.execute(
        "INSERT INTO ctrl.Fonte "
        "(TipoFonte, NomeFonte, NomeServidor, Ambiente, EstaAtiva) "
        "OUTPUT INSERTED.FonteId VALUES ('SQLSERVER', ?, ?, 'DEV', 1)",
        f"fonte-impacto-{sufixo}", f"impacto-{sufixo}.suite.local,1433",
    ).fetchone()[0])
    agenda_ids: list[int] = []
    try:
        for dominio, ativa in (("CATALOGO", True), ("QUALIDADE", False)):
            resposta = cliente.post(
                "/api/gestao/agendas",
                headers=DEV_OPERADOR,
                json={
                    "fonte_id": fonte_id,
                    "dominio": dominio,
                    "janela_id": janela_id,
                    "esta_ativa": ativa,
                },
            )
            assert resposta.status_code == 201, resposta.text
            agenda_ids.append(int(resposta.json()["AgendaId"]))

        corpo_operacional = {
            "nome": janela["Nome"],
            "expressao_cron": "*/10 * * * *",
            "fuso_horario": janela["FusoHorario"],
            "descricao": janela["Descricao"],
            "ativo": bool(janela["Ativo"]),
            "versao_esperada": janela["versao_janela"],
        }
        sem_impacto = cliente.put(
            f"/api/gestao/janelas/{janela_id}",
            json=corpo_operacional,
            headers=DEV_OPERADOR,
        )
        assert sem_impacto.status_code == 422

        impacto_obsoleto = cliente.put(
            f"/api/gestao/janelas/{janela_id}",
            json={**corpo_operacional, "impacto_esperado": 1},
            headers=DEV_OPERADOR,
        )
        assert impacto_obsoleto.status_code == 409, impacto_obsoleto.text
        assert impacto_obsoleto.json()["codigo"] == "JANELA_IMPACTO_DIVERGENTE"
        assert impacto_obsoleto.json()["impacto_atual"] == 2

        primeira = cliente.put(
            f"/api/gestao/janelas/{janela_id}",
            json={**corpo_operacional, "impacto_esperado": 2},
            headers=DEV_OPERADOR,
        )
        assert primeira.status_code == 200, primeira.text
        assert primeira.json()["versao_janela"] != janela["versao_janela"]

        obsoleta = cliente.put(
            f"/api/gestao/janelas/{janela_id}",
            json={**corpo_operacional, "impacto_esperado": 2},
            headers=DEV_OPERADOR,
        )
        assert obsoleta.status_code == 409
        assert obsoleta.json()["codigo"] == "JANELA_VERSAO_DIVERGENTE"

        # Nome/descricao nao mudam a operacao e dispensam confirmacao de impacto.
        atual = primeira.json()
        metadado = cliente.put(
            f"/api/gestao/janelas/{janela_id}",
            json={
                "nome": atual["Nome"],
                "expressao_cron": atual["ExpressaoCron"],
                "fuso_horario": atual["FusoHorario"],
                "descricao": "descricao sem efeito operacional",
                "ativo": bool(atual["Ativo"]),
                "versao_esperada": atual["versao_janela"],
            },
            headers=DEV_OPERADOR,
        )
        assert metadado.status_code == 200, metadado.text

        cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao "
            "WHERE Acao='EDITAR_JANELA' AND EntidadeId=?",
            str(janela_id),
        )
        assert int(cur.fetchone()[0]) == 2
    finally:
        for agenda_id in agenda_ids:
            cur.execute(
                "DELETE FROM web.AuditoriaAcao "
                "WHERE Entidade='ctrl.Agenda' AND EntidadeId=?",
                str(agenda_id),
            )
        if agenda_ids:
            marcadores = ",".join("?" for _ in agenda_ids)
            cur.execute(
                f"DELETE FROM ctrl.Agenda WHERE AgendaId IN ({marcadores})",
                *agenda_ids,
            )
        cur.execute("DELETE FROM ctrl.Fonte WHERE FonteId=?", fonte_id)
        cur.execute(
            "DELETE FROM web.AuditoriaAcao "
            "WHERE Entidade='ctrl.Janela' AND EntidadeId=?",
            str(janela_id),
        )
        cur.execute("DELETE FROM ctrl.Janela WHERE JanelaId=?", janela_id)
        conexao.close()


def test_agenda_janela_traduzem_somente_erros_sql_de_unicidade():
    from govweb.rotas_gestao import _integridade_duplicada

    assert _integridade_duplicada(pyodbc.IntegrityError("23000", "erro SQL (2601)"))
    assert _integridade_duplicada(pyodbc.IntegrityError("23000", "erro SQL (2627)"))
    assert not _integridade_duplicada(pyodbc.IntegrityError("23000", "erro SQL (547)"))


def test_openapi_separa_criacao_e_edicao_de_agenda_e_janela():
    spec = app.openapi()

    def contrato(caminho: str, metodo: str) -> dict:
        schema = spec["paths"][caminho][metodo]["requestBody"]["content"][
            "application/json"
        ]["schema"]
        referencia = schema["$ref"].rsplit("/", 1)[-1]
        return spec["components"]["schemas"][referencia]

    criar_agenda = contrato("/api/gestao/agendas", "post")
    editar_agenda = contrato("/api/gestao/agendas/{agenda_id}", "put")
    assert "versao_esperada" not in criar_agenda["properties"]
    assert "versao_esperada" in editar_agenda["required"]
    assert {"fonte_id", "dominio"}.isdisjoint(editar_agenda["properties"])

    criar_janela = contrato("/api/gestao/janelas", "post")
    editar_janela = contrato("/api/gestao/janelas/{janela_id}", "put")
    assert "versao_esperada" not in criar_janela["properties"]
    assert "versao_esperada" in editar_janela["required"]
    assert "impacto_esperado" in editar_janela["properties"]


def test_gestao_parametros_editar_e_reverter():
    """Edita retencao e parametro de sistema e REVERTE - estado do lab fica intacto."""
    sistema = cliente.get("/api/gestao/parametros/sistema", headers=DEV_ADMIN).json()["itens"]
    limiar = next(i for i in sistema if i["Nome"] == "SoftDeleteLimiarPct")
    r = cliente.put("/api/gestao/parametros/sistema/SoftDeleteLimiarPct",
                    json={"valor": "25"}, headers=DEV_ADMIN)
    assert r.status_code == 200 and r.json()["Valor"] == "25"
    cliente.put("/api/gestao/parametros/sistema/SoftDeleteLimiarPct",
                json={"valor": limiar["Valor"]}, headers=DEV_ADMIN)  # reverte

    retencoes = cliente.get("/api/gestao/parametros/retencao", headers=DEV_ADMIN).json()["itens"]
    alvo = next(i for i in retencoes if i["Alvo"] == "oper.UsoIndice")
    r = cliente.put(f"/api/gestao/parametros/retencao/{alvo['ParametroRetencaoId']}",
                    json={"dias_detalhe": alvo["DiasDetalhe"] + 1,
                          "dias_agregado": alvo["DiasAgregado"],
                          "esta_ativo": bool(alvo["EstaAtivo"]),
                          "observacao": alvo["Observacao"]}, headers=DEV_ADMIN)
    assert r.status_code == 200 and r.json()["DiasDetalhe"] == alvo["DiasDetalhe"] + 1
    cliente.put(f"/api/gestao/parametros/retencao/{alvo['ParametroRetencaoId']}",
                json={"dias_detalhe": alvo["DiasDetalhe"], "dias_agregado": alvo["DiasAgregado"],
                      "esta_ativo": bool(alvo["EstaAtivo"]), "observacao": alvo["Observacao"]},
                headers=DEV_ADMIN)  # reverte
    assert cliente.put("/api/gestao/parametros/sistema/NaoExiste",
                       json={"valor": "1"}, headers=DEV_ADMIN).status_code == 404


def test_gestao_padrao_pii_regex_invalida_nao_entra():
    """F3 (criterio de pronto): regex invalida e rejeitada ANTES de salvar."""
    r = cliente.post("/api/gestao/padroes-pii/testar",
                     json={"regex": "cpf|cnpj"}, headers=DEV_ADMIN)
    assert r.status_code == 200 and r.json()["colunas_afetadas"] >= 0
    assert cliente.post("/api/gestao/padroes-pii/testar",
                        json={"regex": "([aberta"}, headers=DEV_ADMIN).status_code == 422
    assert cliente.post("/api/gestao/padroes-pii",
                        json={"nome_padrao": "teste_f3_invalido", "regex": "([aberta"},
                        headers=DEV_ADMIN).status_code == 422
    padroes = cliente.get("/api/gestao/padroes-pii", headers=DEV_ADMIN).json()["itens"]
    assert all(p["NomePadrao"] != "teste_f3_invalido" for p in padroes)  # nao entrou


def test_gestao_solicitar_execucao_com_dedupe():
    """Pedido sob demanda entra PENDENTE; repetir o mesmo pedido vira ja_pendentes."""
    fonte_id = _fonte_de_teste_f3()
    r1 = cliente.post("/api/gestao/solicitacoes",
                      json={"fonte_id": fonte_id, "dominios": ["CATALOGO"]}, headers=DEV_ADMIN)
    assert r1.status_code == 201
    j1 = r1.json()
    assert len(j1["criadas"]) + len(j1["ja_pendentes"]) == 1
    r2 = cliente.post("/api/gestao/solicitacoes",
                      json={"fonte_id": fonte_id, "dominios": ["CATALOGO"]}, headers=DEV_ADMIN)
    assert r2.status_code == 201 and r2.json()["ja_pendentes"] == ["CATALOGO"]
    fila = cliente.get("/api/gestao/solicitacoes", headers=DEV_ADMIN).json()
    itens = fila["itens"]
    assert any(s["Dominio"] == "CATALOGO" and s["FonteId"] == fonte_id for s in itens)
    # docs/13: a fila agora informa o total (era TOP N sem dizer quantas existem)
    assert fila["total"] >= len(itens)
    assert cliente.post("/api/gestao/solicitacoes",
                        json={"fonte_id": 999999999, "dominios": ["CATALOGO"]},
                        headers=DEV_ADMIN).status_code == 404


def test_opcoes_execucao_separam_dominios_e_rotinas():
    r = cliente.get("/api/gestao/opcoes-execucao?tipo_fonte=sqlserver", headers=DEV_OPERADOR)
    assert r.status_code == 200, r.text
    corpo = r.json()
    assert corpo["tipo_fonte"] == "SQLSERVER"
    assert [item["codigo"] for item in corpo["dominios_coleta"]] == [
        "CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL"
    ]
    assert corpo["dominios_coleta"][0]["rotulo"] == "Catálogo"
    assert all(item["rotulo"] and item["descricao"] for item in corpo["dominios_coleta"])
    assert [item["codigo"] for item in corpo["rotinas_internas"]] == [
        "EXPURGO", "EXPORT_LEDGER", "DIGEST_LEDGER"
    ]
    derivada = corpo["rotinas_derivadas"]
    assert len(derivada) == 1 and derivada[0]["codigo"] == "DETECCAO_PII"
    assert derivada[0]["requer_fonte"] is True
    assert derivada[0]["consulta_alvo"] is False
    assert derivada[0]["agendavel"] is False
    assert derivada[0]["requer_catalogo_publicado"] is True
    assert cliente.get("/api/gestao/opcoes-execucao?tipo_fonte=ORACLE",
                       headers=DEV_OPERADOR).status_code == 422


def test_solicitacao_aceita_multiplos_harvests_e_recusa_categorias_mistas():
    fonte_id = _fonte_de_teste_f3()
    valido = cliente.post(
        "/api/gestao/solicitacoes",
        json={"fonte_id": fonte_id, "dominios": ["seguranca", "qualidade"]},
        headers=DEV_OPERADOR,
    )
    assert valido.status_code == 201, valido.text
    assert {item["dominio"] for item in valido.json()["criadas"]} | set(
        valido.json()["ja_pendentes"]
    ) == {"SEGURANCA", "QUALIDADE"}

    invalidos = [
        {"fonte_id": fonte_id, "dominios": ["CATALOGO", "DETECCAO_PII"]},
        {"fonte_id": fonte_id, "dominios": ["DETECCAO_PII", "EXPURGO"]},
        {"fonte_id": fonte_id, "dominios": ["CATALOGO", "EXPURGO"]},
        {"fonte_id": None, "dominios": ["EXPURGO", "EXPORT_LEDGER"]},
        {"fonte_id": fonte_id, "dominios": ["CATALOGO", "CATALOGO"]},
    ]
    for corpo in invalidos:
        r = cliente.post("/api/gestao/solicitacoes", json=corpo, headers=DEV_OPERADOR)
        assert r.status_code == 422, (corpo, r.text)


def test_deteccao_pii_exige_catalogo_publicado():
    fonte_sem_catalogo = _fonte_de_teste_f3()
    detalhe = cliente.get(f"/api/fontes/{fonte_sem_catalogo}", headers=DEV_OPERADOR).json()
    assert detalhe["instancia"] is None, "a pre-condicao deste teste e uma fonte ainda sem catalogo"
    r = cliente.post(
        "/api/gestao/solicitacoes",
        json={"fonte_id": fonte_sem_catalogo, "dominios": ["DETECCAO_PII"]},
        headers=DEV_OPERADOR,
    )
    assert r.status_code == 422, r.text
    assert "catalogo publicado" in r.json()["detail"]


def test_openapi_tipifica_contratos_de_solicitacao():
    paths = app.openapi()["paths"]
    assert paths["/api/gestao/opcoes-execucao"]["get"]["responses"]["200"]["content"][
        "application/json"
    ]["schema"]["$ref"].endswith("/RespostaOpcoesExecucao")
    assert paths["/api/gestao/solicitacoes"]["get"]["responses"]["200"]["content"][
        "application/json"
    ]["schema"]["$ref"].endswith("/RespostaListaSolicitacoes")
    assert paths["/api/gestao/solicitacoes"]["post"]["responses"]["201"]["content"][
        "application/json"
    ]["schema"]["$ref"].endswith("/RespostaSolicitarExecucao")
    assert paths["/api/gestao/solicitacoes/{solicitacao_id}"]["get"]["responses"]["200"][
        "content"
    ]["application/json"]["schema"]["$ref"].endswith("/DetalheSolicitacao")


def test_teste_conexao_so_pre_cadastro():
    """Decisao do time (2026-07-21, 2a rodada): TESTE_CONEXAO nao e solicitavel
    por fonte nem agendavel - o UNICO caminho e o pre-teste do cadastro
    (/fontes/testar-conexao). O detalhe da fonte expoe o REGISTRO do teste que
    validou o cadastro (por servidor)."""
    fonte_id = _fonte_de_teste_f3()
    for corpo in ({"fonte_id": fonte_id, "dominios": ["TESTE_CONEXAO"]},
                  {"dominios": ["TESTE_CONEXAO"]}):
        assert cliente.post("/api/gestao/solicitacoes", json=corpo,
                            headers=DEV_ADMIN).status_code == 422
    assert cliente.post("/api/gestao/agendas",
                        json={"fonte_id": fonte_id, "dominio": "TESTE_CONEXAO",
                              "expressao_cron": "0 * * * *"},
                        headers=DEV_ADMIN).status_code == 422
    detalhe = cliente.get(f"/api/fontes/{fonte_id}", headers=DEV_VIEWER).json()
    tc = detalhe["teste_conexao"]
    # o registro vem do pre-teste aprovado pelo helper (_aprovar_servidor)
    assert tc is not None and (tc["ResultadoResumo"] or "").startswith("OK:")


# ============================ CREDENCIAIS (sql/17) =============================
def test_credencial_crud_sem_vazar_segredo():
    """Cria/edita/lista credencial; o SEGREDO nunca aparece em nenhuma resposta.
    Nome FIXO: rerun da suite reusa (409) em vez de acumular credenciais."""
    nome = "cred-suite-ui"
    corpo_novo = {"nome_credencial": nome, "tipo_autenticacao": "SENHA",
                  "usuario_sql": "usr_alvo", "segredo": "S3nh@Secreta!"}
    r = cliente.post("/api/gestao/credenciais", json=corpo_novo, headers=DEV_ADMIN)
    assert r.status_code in (201, 409)             # 409 = rerun: ja existe
    if r.status_code == 201:
        assert r.json()["UsuarioSql"] == "usr_alvo" and "SegredoCifrado" not in r.json()
        assert "S3nh@Secreta!" not in r.text
    # duplicar SEMPRE recusa
    assert cliente.post("/api/gestao/credenciais", json=corpo_novo,
                        headers=DEV_ADMIN).status_code == 409

    listagem = cliente.get("/api/gestao/credenciais", headers=DEV_ADMIN)
    cred = next(c for c in listagem.json()["itens"] if c["NomeCredencial"] == nome)
    cid = cred["CredencialId"]
    assert "S3nh@Secreta!" not in listagem.text and "SegredoCifrado" not in listagem.text

    # edicao SEM segredo mantem a senha (so metadados mudam)
    r2 = cliente.put(f"/api/gestao/credenciais/{cid}",
                     json={"nome_credencial": nome, "tipo_autenticacao": "SENHA",
                           "usuario_sql": "usr_alvo", "descricao": "editada pela suite",
                           "versao_esperada": cred["versao_credencial"]},
                     headers=DEV_ADMIN)
    assert r2.status_code == 200 and r2.json()["Descricao"] == "editada pela suite", r2.text
    assert "S3nh@Secreta!" not in r2.text
    # viewer nao acessa gestao
    assert cliente.get("/api/gestao/credenciais", headers=DEV_VIEWER).status_code == 403


def test_credencial_validacoes_por_forma():
    """A21: a validacao passou a olhar a COMBINACAO dos dois eixos (como
    autenticar x onde o segredo mora), nao um enum que misturava os dois."""
    base = {"nome_credencial": "cred-invalida-suite"}
    cofre = {"origem_segredo": "COFRE_EXTERNO", "provedor": "AZURE"}
    casos = [
        {**base, "tipo_fonte": "POSTGRES", "tipo_autenticacao": "SENHA",
         "usuario_sql": "u", "segredo": "s"},                                 # engine nao suportado
        {**base, "tipo_autenticacao": "XPTO"},                                   # tipo desconhecido
        {**base, "tipo_autenticacao": "SENHA", "origem_segredo": "XPTO"},        # origem desconhecida
        {**base, "tipo_autenticacao": "SENHA", "usuario_sql": "u"},              # sem senha
        {**base, "tipo_autenticacao": "SENHA", "segredo": "s"},                  # sem usuario
        {**base, "tipo_autenticacao": "SENHA", **cofre,
         "uri_cofre": "https://v.exemplo.com", "nome_segredo": "cs",
         "segredo": "nao-pode"},                                                 # cofre nao guarda segredo aqui
        {**base, "tipo_autenticacao": "SENHA", **cofre,
         "uri_cofre": "http://inseguro", "nome_segredo": "cs"},                  # http
        {**base, "tipo_autenticacao": "SENHA", **cofre,
         "uri_cofre": "https://v.exemplo.com", "nome_segredo": "cs"},            # host arbitrario
        {**base, "tipo_autenticacao": "SENHA", **cofre,
         "uri_cofre": "https://v.vault.azure.net.atacante.invalid",
         "nome_segredo": "cs"},                                                    # sufixo forjado
        {**base, "tipo_autenticacao": "SENHA", "origem_segredo": "COFRE_EXTERNO",
         "provedor": "AWS", "uri_cofre": "https://v.vault.azure.net",
         "nome_segredo": "cs"},                                                    # adapter ausente
        {**base, "tipo_autenticacao": "SENHA", "origem_segredo": "COFRE_EXTERNO",
         "uri_cofre": "https://v.exemplo.com", "nome_segredo": "cs"},            # cofre sem provedor
        {**base, "tipo_autenticacao": "IDENTIDADE_FEDERADA", "provedor": "AZURE",
         "identidade_cliente": "nao-e-guid",
         "identidade_tenant": "11111111-1111-1111-1111-111111111111",
         "segredo": "s"},                                                        # GUID invalido
        {**base, "tipo_autenticacao": "IDENTIDADE_FEDERADA", "origem_segredo": "NENHUM",
         "provedor": "AZURE"},                                                   # forma ainda nao suportada
        {**base, "tipo_autenticacao": "SENHA", **cofre, "provedor": "NAO_EXISTE",
         "uri_cofre": "https://v.exemplo.com", "nome_segredo": "cs"},            # provedor nao cadastrado
    ]
    for caso in casos:
        assert cliente.post("/api/gestao/credenciais", json=caso,
                            headers=DEV_ADMIN).status_code == 422, caso


def test_provedores_cadastraveis():
    """A21: de quem e a infraestrutura vira CADASTRO (como ambiente), nao um
    enum no codigo - o produto nao decide em que nuvem o cliente roda."""
    r = cliente.get("/api/gestao/provedores", headers=DEV_ADMIN)
    assert r.status_code == 200
    codigos = {p["Codigo"] for p in r.json()["itens"]}
    assert {"AZURE", "AWS", "GCP", "OUTRO"} <= codigos, codigos
    # criar: ADMIN sim, operador nao
    novo = {"codigo": "ORACLE_CLOUD", "nome": "Oracle Cloud Infrastructure"}
    assert cliente.post("/api/gestao/provedores", json=novo,
                        headers=DEV_OPERADOR).status_code == 403
    assert cliente.post("/api/gestao/provedores", json=novo,
                        headers=DEV_ADMIN).status_code in (201, 409)
    assert cliente.post("/api/gestao/provedores", json={"codigo": "in valido", "nome": "x"},
                        headers=DEV_ADMIN).status_code == 422


def test_gate_cadastro_exige_teste_ok():
    """Pedido do time (2026-07-21): fonte que nao conecta NAO nasce. Sem veredito
    OK do coletor para (servidor, credencial), o POST/PUT e recusado.
    O 422 aborta ANTES do INSERT - nada acumula no banco entre rodadas."""
    import uuid
    # POST sem teste OK -> recusado (e nada e criado)
    corpo_novo = {"tipo_fonte": "SQLSERVER", "nome_fonte": "nunca-nasce",
                  "nome_servidor": f"gate-post-{uuid.uuid4().hex[:8]},1433",
                  "ambiente": "DEV", "esta_ativa": False}
    r = cliente.post("/api/gestao/fontes", json=corpo_novo, headers=DEV_ADMIN)
    assert r.status_code == 422 and "nao validada" in r.json()["detail"].lower()

    # na fonte fixa da suite: editar SEM mudar servidor/credencial nao re-exige teste
    fonte_id = _fonte_de_teste_f3()
    base = {"tipo_fonte": "SQLSERVER", "nome_fonte": "teste-f3-ui",
            "nome_servidor": "servidor-fake-f3,1433", "ambiente": "DEV", "esta_ativa": False}
    assert _editar_fonte(
        fonte_id, {**base, "descricao": "so metadado"},
    ).status_code == 200

    # mudar o servidor SEM teste novo -> recusado; com teste OK -> aceito
    outro = f"gate-put-{uuid.uuid4().hex[:8]},1433"
    assert _editar_fonte(
        fonte_id, {**base, "nome_servidor": outro},
    ).status_code == 422
    _aprovar_servidor(outro)
    assert _editar_fonte(
        fonte_id, {**base, "nome_servidor": outro},
    ).status_code == 200

    # restaura o servidor original da fonte da suite (aprovando de novo)
    _aprovar_servidor("servidor-fake-f3,1433")
    assert _editar_fonte(fonte_id, base).status_code == 200


@pytest.mark.parametrize("idade_segundos", [None, 3600], ids=["ausente", "atrasado"])
def test_pre_teste_nao_enfileira_sem_scheduler_interativo_vivo(idade_segundos):
    servidor = f"indisponivel-{uuid.uuid4().hex[:8]}.suite.local,1433"
    antes = _quantidade_pre_testes(servidor)

    with _batimento_scheduler_temporario(idade_segundos):
        resposta = cliente.post(
            "/api/gestao/fontes/testar-conexao",
            json={"nome_servidor": servidor},
            headers=DEV_ADMIN,
        )

    assert resposta.status_code == 503, resposta.text
    assert resposta.json()["detail"] == "Servico temporariamente indisponivel"
    assert resposta.headers["Retry-After"].isdigit()
    assert int(resposta.headers["Retry-After"]) >= 1
    assert _quantidade_pre_testes(servidor) == antes


def test_pre_teste_nao_aceita_coleta_viva_com_faixa_interativa_morta():
    servidor = f"somente-coleta-{uuid.uuid4().hex[:8]}.suite.local,1433"
    antes = _quantidade_pre_testes(servidor)

    with _batimento_scheduler_temporario(None, coleta_viva=True):
        resposta = cliente.post(
            "/api/gestao/fontes/testar-conexao",
            json={"nome_servidor": servidor},
            headers=DEV_ADMIN,
        )

    assert resposta.status_code == 503, resposta.text
    assert _quantidade_pre_testes(servidor) == antes


def test_pre_teste_de_conexao_enfileira_e_dedupa_com_batimento_interativo():
    """POST /fontes/testar-conexao: valida FQDN, enfileira por SERVIDOR (fonte
    ainda nao existe) e pedido repetido devolve a MESMA solicitacao pendente.
    UltimoTickCheioEm fica nulo: so UltimoTickInterativoEm governa esta faixa."""
    with _batimento_scheduler_temporario(0):
        assert cliente.post(
            "/api/gestao/fontes/testar-conexao",
            json={"nome_servidor": "sem-porta"},
            headers=DEV_ADMIN,
        ).status_code == 422
        servidor = f"pre-{uuid.uuid4().hex[:8]}.suite.local,1433"
        r1 = cliente.post(
            "/api/gestao/fontes/testar-conexao",
            json={"nome_servidor": servidor},
            headers=DEV_ADMIN,
        )
        assert r1.status_code == 201, r1.text
        sid = r1.json()["solicitacao_id"]
        sol = cliente.get(f"/api/gestao/solicitacoes/{sid}", headers=DEV_ADMIN).json()
        assert sol["ServidorAlvo"] == servidor
        assert sol["Status"] == "PENDENTE"
        r2 = cliente.post("/api/gestao/fontes/testar-conexao",
                          json={"nome_servidor": servidor}, headers=DEV_ADMIN)
        assert r2.status_code == 201 and r2.json()["solicitacao_id"] == sid
    assert cliente.get("/api/gestao/solicitacoes/999999999",
                       headers=DEV_ADMIN).status_code == 404


# ============================ LGPD (docs/13, bloco B) ==========================
def _coluna_real() -> int:
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute("SELECT TOP 1 ColunaId FROM pub.vCatalogoDados "
                    "WHERE ColunaId IS NOT NULL ORDER BY ColunaId")
        linha = cur.fetchone()
        assert linha is not None, "catalogo vazio - rode uma coleta antes da suite"
        return int(linha.ColunaId)


def test_marcacao_parcial_preserva_campos():
    """PUT PARCIAL (docs/13): reabrir a marcacao p/ ajustar um campo NAO pode
    zerar politica de retencao/observacoes silenciosamente."""
    cid = _coluna_real()
    versao = _versao_marcacao("coluna", cid)
    r = cliente.put(f"/api/lgpd/marcacoes/coluna/{cid}",
                    json={"versao_esperada": versao,
                          "categoria_lgpd": "PESSOAL", "base_legal": "Execucao de contrato",
                          "politica_retencao": "5 anos", "observacoes": "marcada pela suite"},
                    headers=DEV_ADMIN)
    assert r.status_code == 200
    # corpo PARCIAL: so a base legal muda
    r2 = cliente.put(f"/api/lgpd/marcacoes/coluna/{cid}",
                     json={"versao_esperada": r.json()["versao_marcacao"],
                           "base_legal": "Legitimo interesse"}, headers=DEV_ADMIN)
    assert r2.status_code == 200
    from govweb.db import cursor
    with cursor() as cur:
        cur.execute("SELECT CategoriaLgpd, BaseLegal, PoliticaRetencao, Observacoes "
                    "FROM clsf.MarcacaoCatalogo WHERE ColunaId = ?", cid)
        m = cur.fetchone()
    assert m.BaseLegal == "Legitimo interesse"
    assert m.PoliticaRetencao == "5 anos" and m.Observacoes == "marcada pela suite"
    assert m.CategoriaLgpd == "PESSOAL"


def test_base_legal_controlada_preserva_valor_legado():
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute(
            "SELECT TOP (1) ColunaId FROM pub.vCatalogoDados "
            "WHERE NomeObjeto = N'FonteDados' AND NomeColuna = N'cpf_cliente'"
        )
        cid = int(cur.fetchone().ColunaId)
        # Precondicao explicita: outros testes da suite tambem exercitam essa
        # coluna. O caso legado nao pode depender da ordem de execucao.
        cur.execute(
            "UPDATE clsf.MarcacaoCatalogo "
            "SET CategoriaLgpd = N'SENSIVEL', BaseLegal = N'Protecao da vida' "
            "WHERE ColunaId = ?", cid,
        )
    versao = _versao_marcacao("coluna", cid)

    legado = cliente.put(
        f"/api/lgpd/marcacoes/coluna/{cid}",
        json={"versao_esperada": versao, "base_legal": "Protecao da vida"},
        headers=DEV_ADMIN,
    )
    assert legado.status_code == 200 and legado.json()["alterado"] is False

    inventada = cliente.put(
        f"/api/lgpd/marcacoes/coluna/{cid}",
        json={"versao_esperada": versao,
              "base_legal": "Base improvisada pela API"}, headers=DEV_ADMIN,
    )
    assert inventada.status_code == 422

    controlada = cliente.put(
        f"/api/lgpd/marcacoes/coluna/{cid}",
        json={"versao_esperada": versao,
              "base_legal": "Protecao da vida (dados sensiveis)"}, headers=DEV_ADMIN,
    )
    assert controlada.status_code == 200 and controlada.json()["alterado"] is True

    variante = cliente.put(
        f"/api/lgpd/marcacoes/coluna/{cid}",
        json={"versao_esperada": controlada.json()["versao_marcacao"],
              "base_legal": "PROTEÇÃO DA VIDA (DADOS SENSÍVEIS)"}, headers=DEV_ADMIN,
    )
    assert variante.status_code == 200
    assert variante.json()["base_legal"] == "Protecao da vida (dados sensiveis)"
    assert variante.json()["alterado"] is False


def test_marcacao_recusa_corpo_vazio_e_linha_sem_significado():
    """Uma marcacao sem nenhum valor nao pode virar cobertura oficial nem
    montar um UPDATE invalido. Espacos tambem contam como ausencia de valor."""
    from govweb.db import cursor

    cid = _coluna_real()
    estado_valido = {
        "versao_esperada": _versao_marcacao("coluna", cid),
        "categoria_lgpd": "PESSOAL",
        "base_legal": "Legitimo interesse",
        "politica_retencao": "5 anos",
        "observacoes": "marcada pela suite",
    }
    preparada = cliente.put(
        f"/api/lgpd/marcacoes/coluna/{cid}", json=estado_valido, headers=DEV_ADMIN
    )
    assert preparada.status_code == 200, preparada.text
    with cursor() as cur:
        cur.execute("SELECT TOP 1 ObjetoId FROM pub.vCatalogoDados ORDER BY ObjetoId")
        objeto_id = int(cur.fetchone().ObjetoId)
        cur.execute(
            "SELECT TOP 1 catalogo.ColunaId FROM pub.vCatalogoDados AS catalogo "
            "WHERE catalogo.ColunaId IS NOT NULL AND NOT EXISTS ("
            "SELECT 1 FROM clsf.MarcacaoCatalogo AS marcacao "
            "WHERE marcacao.ColunaId = catalogo.ColunaId) ORDER BY catalogo.ColunaId"
        )
        coluna_sem_marcacao = cur.fetchone()
    assert coluna_sem_marcacao is not None, "seed deve manter uma coluna sem marcacao"
    versao_objeto = _versao_marcacao("objeto", objeto_id)

    assert cliente.put(
        f"/api/lgpd/marcacoes/coluna/{cid}",
        json={"versao_esperada": preparada.json()["versao_marcacao"]},
        headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.put(
        f"/api/lgpd/marcacoes/objeto/{objeto_id}",
        json={"versao_esperada": versao_objeto}, headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.put(
        f"/api/lgpd/marcacoes/coluna/{int(coluna_sem_marcacao.ColunaId)}",
        json={"versao_esperada": None, "observacoes": "   "}, headers=DEV_ADMIN,
    ).status_code == 422

    limpar_tudo = {
        "versao_esperada": preparada.json()["versao_marcacao"],
        "categoria_lgpd": None,
        "dominio_dado": None,
        "base_legal": None,
        "responsavel_dado": None,
        "politica_retencao": None,
        "observacoes": None,
    }
    assert cliente.put(
        f"/api/lgpd/marcacoes/coluna/{cid}", json=limpar_tudo, headers=DEV_ADMIN
    ).status_code == 422
    with cursor() as cur:
        cur.execute(
            "SELECT CategoriaLgpd, BaseLegal, PoliticaRetencao, Observacoes "
            "FROM clsf.MarcacaoCatalogo WHERE ColunaId = ?", cid,
        )
        preservada = cur.fetchone()
    assert preservada.CategoriaLgpd == "PESSOAL"
    assert preservada.BaseLegal == "Legitimo interesse"
    assert preservada.PoliticaRetencao == "5 anos"
    assert preservada.Observacoes == "marcada pela suite"


def test_marcacao_recusa_alvo_que_nao_esta_mais_publicado():
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute(
            "SELECT ColunaId FROM clsf.MarcacaoCatalogo "
            "WHERE Observacoes = N'seed-alvo-inativo-coluna'"
        )
        coluna_id = int(cur.fetchone().ColunaId)
        cur.execute(
            "SELECT ObjetoId FROM clsf.MarcacaoCatalogo "
            "WHERE Observacoes = N'seed-alvo-inativo-objeto'"
        )
        objeto_id = int(cur.fetchone().ObjetoId)

    assert cliente.put(
        f"/api/lgpd/marcacoes/coluna/{coluna_id}",
        json={"versao_esperada": None, "observacoes": "salvamento atrasado"},
        headers=DEV_ADMIN,
    ).status_code == 404
    assert cliente.put(
        f"/api/lgpd/marcacoes/objeto/{objeto_id}",
        json={"versao_esperada": None, "observacoes": "salvamento atrasado"},
        headers=DEV_ADMIN,
    ).status_code == 404


def test_marcacao_por_objeto_e_lote():
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute("SELECT TOP 1 ObjetoId FROM pub.vCatalogoDados ORDER BY ObjetoId")
        objeto_id = int(cur.fetchone().ObjetoId)
        cur.execute("SELECT TOP 2 ColunaId FROM pub.vCatalogoDados "
                    "WHERE ColunaId IS NOT NULL ORDER BY ColunaId DESC")
        colunas = [int(r.ColunaId) for r in cur.fetchall()]
    estado_objeto = cliente.get(f"/api/lgpd/marcacoes/objeto/{objeto_id}", headers=DEV_ADMIN).json()
    versao_objeto = estado_objeto["versao_marcacao"]
    geracao_objeto = estado_objeto["recurso_banco_id"]
    r = cliente.put(f"/api/lgpd/marcacoes/objeto/{objeto_id}",
                    json={"versao_esperada": versao_objeto,
                          "recurso_banco_id_esperado": geracao_objeto,
                          "dominio_dado": "Governanca"}, headers=DEV_ADMIN)
    assert r.status_code == 200 and r.json()["objeto_id"] == objeto_id
    estados = cliente.post("/api/lgpd/marcacoes/lote/estado",
                           json={"coluna_ids": colunas}, headers=DEV_ADMIN).json()["itens"]
    versoes = {str(item["alvo_id"]): item["versao_marcacao"] for item in estados}
    geracoes = {str(item["alvo_id"]): item["recurso_banco_id"] for item in estados}
    r2 = cliente.post("/api/lgpd/marcacoes/lote",
                      json={"coluna_ids": colunas, "versoes_esperadas": versoes, "recursos_banco_esperados": geracoes,
                            "responsavel_dado": "steward@teste"},
                      headers=DEV_ADMIN)
    assert r2.status_code == 200 and r2.json()["marcadas"] == len(colunas)
    repetido = cliente.post("/api/lgpd/marcacoes/lote",
                            json={"coluna_ids": colunas, "versoes_esperadas": versoes, "recursos_banco_esperados": geracoes,
                                  "responsavel_dado": "steward@teste"},
                            headers=DEV_ADMIN)
    assert repetido.status_code == 200
    assert repetido.json()["marcadas"] == len(colunas)
    assert repetido.json()["alteradas"] == 0
    assert repetido.json()["inalteradas"] == len(colunas)
    # lote sem nenhum campo -> 422
    assert cliente.post("/api/lgpd/marcacoes/lote",
                        json={"coluna_ids": colunas, "versoes_esperadas": versoes},
                        headers=DEV_ADMIN).status_code == 422


def test_marcacao_lote_e_atomica():
    """AP15: uma coluna invalida no meio do lote aborta o lote INTEIRO - antes,
    as colunas anteriores ficavam gravadas, o usuario recebia erro (achando que
    nada foi feito) e a auditoria nunca rodava. Ou tudo entra, ou nada entra."""
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute("SELECT TOP 1 ColunaId FROM pub.vCatalogoDados "
                    "WHERE ColunaId IS NOT NULL ORDER BY ColunaId")
        coluna_valida = int(cur.fetchone().ColunaId)

    versoes = _versoes_lote([coluna_valida])
    versoes["999999999"] = None
    r = cliente.post("/api/lgpd/marcacoes/lote",
                      json={"coluna_ids": [coluna_valida, 999999999],
                            "versoes_esperadas": versoes,
                            "observacoes": "lote-atomico-ap15"},
                     headers=DEV_ADMIN)
    assert r.status_code == 404, "coluna inexistente tem que abortar o lote"

    # a marca do lote abortado NAO pode existir em lugar nenhum - nem na coluna
    # valida que veio ANTES da invalida (era exatamente o vazamento do bug)
    with cursor() as cur:
        cur.execute("SELECT COUNT(*) AS N FROM clsf.MarcacaoCatalogo "
                    "WHERE Observacoes = 'lote-atomico-ap15'")
        assert cur.fetchone().N == 0,             "o rollback tem que desfazer a coluna valida do lote abortado (atomicidade)"


def test_reabertura_exige_admin_e_motivo():
    assert cliente.post("/api/lgpd/curadoria/reabrir",
                        json={"candidato_ids": [1], "motivo": "engano na triagem"},
                        headers=DEV_CURADOR).status_code == 403
    assert cliente.post("/api/lgpd/curadoria/reabrir",
                        json={"candidato_ids": [1], "motivo": "x"},
                        headers=DEV_ADMIN).status_code == 422   # motivo curto (min 5)
    r = cliente.post("/api/lgpd/curadoria/reabrir",
                     json={"candidato_ids": [999999999], "motivo": "teste de reabertura"},
                     headers=DEV_ADMIN)
    assert r.status_code == 200 and r.json()["reabertos"] == 0  # id inexistente: no-op


def test_bases_legais_e_cobertura():
    r = cliente.get("/api/lgpd/referencias/bases-legais", headers=DEV_VIEWER)
    assert r.status_code == 200
    nomes = [b["Nome"] for b in r.json()["itens"]]
    assert "Execucao de contrato" in nomes and len(nomes) >= 18
    r2 = cliente.get("/api/lgpd/cobertura", headers=DEV_VIEWER)
    assert r2.status_code == 200
    if r2.json()["itens"]:
        chaves = r2.json()["itens"][0]
        for c in ("ColunasTotais", "ComCategoriaLgpd", "ComBaseLegal", "ConfirmadasSemMarcacao"):
            assert c in chaves


def test_estado_marcacao_coluna_objeto_lote_e_rbac():
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute("SELECT TOP 1 ColunaId, ObjetoId FROM pub.vCatalogoDados "
                    "WHERE ColunaId IS NOT NULL ORDER BY ColunaId")
        linha = cur.fetchone()
    coluna_id, objeto_id = int(linha.ColunaId), int(linha.ObjetoId)

    for caminho in (
        f"/api/lgpd/marcacoes/coluna/{coluna_id}",
        f"/api/lgpd/marcacoes/objeto/{objeto_id}",
    ):
        assert cliente.get(caminho, headers=DEV_VIEWER).status_code == 403
        assert cliente.get(caminho, headers=DEV_OPERADOR).status_code == 403

    estado_coluna = _estado_marcacao("coluna", coluna_id)
    estado_objeto = _estado_marcacao("objeto", objeto_id)
    campos = {"categoria_lgpd", "dominio_dado", "base_legal", "responsavel_dado",
              "politica_retencao", "observacoes"}
    assert estado_coluna["tipo_alvo"] == "COLUNA" and estado_coluna["alvo_id"] == coluna_id
    assert estado_objeto["tipo_alvo"] == "OBJETO" and estado_objeto["alvo_id"] == objeto_id
    assert set(estado_coluna["marcacao"]) == campos
    assert set(estado_objeto["marcacao"]) == campos
    for estado in (estado_coluna, estado_objeto):
        token = estado["versao_marcacao"]
        assert token is None or re.fullmatch(r"l1:[0-9]+:[0-9]+", token)

    lote = cliente.post(
        "/api/lgpd/marcacoes/lote/estado",
        json={"coluna_ids": [coluna_id, coluna_id]}, headers=DEV_CURADOR,
    )
    assert lote.status_code == 200 and len(lote.json()["itens"]) == 1
    assert lote.json()["itens"][0] == estado_coluna
    assert cliente.post(
        "/api/lgpd/marcacoes/lote/estado",
        json={"coluna_ids": [coluna_id]}, headers=DEV_VIEWER,
    ).status_code == 403
    assert cliente.get(
        "/api/lgpd/marcacoes/coluna/999999999", headers=DEV_CURADOR,
    ).status_code == 404
    assert cliente.get(
        "/api/lgpd/marcacoes/objeto/999999999", headers=DEV_CURADOR,
    ).status_code == 404


def test_marcacao_coluna_e_objeto_recusam_cliente_desatualizado():
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute("SELECT TOP 1 ColunaId, ObjetoId FROM pub.vCatalogoDados "
                    "WHERE ColunaId IS NOT NULL ORDER BY ColunaId")
        linha = cur.fetchone()
    alvos = (("coluna", int(linha.ColunaId)), ("objeto", int(linha.ObjetoId)))

    for tipo_alvo, alvo_id in alvos:
        estado = _estado_marcacao(tipo_alvo, alvo_id)
        if estado["versao_marcacao"] is None:
            preparada = cliente.put(
                f"/api/lgpd/marcacoes/{tipo_alvo}/{alvo_id}",
                json={"versao_esperada": None,
                      "observacoes": f"preparo-concorrencia-{tipo_alvo}"},
                headers=DEV_ADMIN,
            )
            assert preparada.status_code == 200, preparada.text
            estado = _estado_marcacao(tipo_alvo, alvo_id)

        versao_lida_por_a_e_b = estado["versao_marcacao"]
        primeira = cliente.put(
            f"/api/lgpd/marcacoes/{tipo_alvo}/{alvo_id}",
            json={"versao_esperada": versao_lida_por_a_e_b,
                  "observacoes": f"gravada-pelo-cliente-a-{tipo_alvo}"},
            headers=DEV_ADMIN,
        )
        assert primeira.status_code == 200 and primeira.json()["alterado"] is True

        conflito = cliente.put(
            f"/api/lgpd/marcacoes/{tipo_alvo}/{alvo_id}",
            json={"versao_esperada": versao_lida_por_a_e_b,
                  "observacoes": f"tentativa-do-cliente-b-{tipo_alvo}"},
            headers={**DEV_CURADOR, "X-Request-ID": f"w105-conflito-{tipo_alvo}"},
        )
        assert conflito.status_code == 409
        assert conflito.json()["correlacao_id"] == f"w105-conflito-{tipo_alvo}"
        atual = _estado_marcacao(tipo_alvo, alvo_id)
        assert atual["marcacao"]["observacoes"] == f"gravada-pelo-cliente-a-{tipo_alvo}"
        assert atual["versao_marcacao"] == primeira.json()["versao_marcacao"]


def test_insercao_concorrente_com_ausencia_lida_recusa_segundo_cliente():
    with _fonte_homonima_privacidade_temporaria() as dados:
        coluna_id = dados["ColunaId"]
        assert _versao_marcacao("coluna", coluna_id) is None

        primeira = cliente.put(
            f"/api/lgpd/marcacoes/coluna/{coluna_id}",
            json={"versao_esperada": None, "observacoes": "insercao-cliente-a-w105"},
            headers=DEV_ADMIN,
        )
        assert primeira.status_code == 200 and primeira.json()["alterado"] is True
        assert primeira.json()["versao_marcacao"] is not None

        segunda = cliente.put(
            f"/api/lgpd/marcacoes/coluna/{coluna_id}",
            json={"versao_esperada": None, "observacoes": "insercao-cliente-b-w105"},
            headers=DEV_CURADOR,
        )
        assert segunda.status_code == 409
        repetida = cliente.put(
            f"/api/lgpd/marcacoes/coluna/{coluna_id}",
            json={"versao_esperada": None, "observacoes": "insercao-cliente-a-w105"},
            headers=DEV_ADMIN,
        )
        assert repetida.status_code == 200 and repetida.json()["alterado"] is False
        assert repetida.json()["versao_marcacao"] == primeira.json()["versao_marcacao"]


def test_marcacao_lote_conflitante_reverte_tudo_e_exige_mapa_exato():
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute("SELECT TOP 2 ColunaId FROM pub.vCatalogoDados "
                    "WHERE ColunaId IS NOT NULL ORDER BY ColunaId")
        ids = [int(linha.ColunaId) for linha in cur.fetchall()]
    assert len(ids) == 2
    versoes = _versoes_lote(ids)
    antes_primeira = _estado_marcacao("coluna", ids[0])

    segunda_alterada = cliente.put(
        f"/api/lgpd/marcacoes/coluna/{ids[1]}",
        json={"versao_esperada": versoes[str(ids[1])],
              "observacoes": "mudanca-concorrente-fora-do-lote-w105"},
        headers=DEV_ADMIN,
    )
    assert segunda_alterada.status_code == 200 and segunda_alterada.json()["alterado"] is True

    with cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM clsf.MarcacaoCatalogo_Historico WHERE ColunaId = ?", ids[0])
        historico_antes = int(cur.fetchone()[0])
        cur.execute("SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Acao = 'MARCAR_LOTE'")
        auditorias_antes = int(cur.fetchone()[0])

    conflito = cliente.post(
        "/api/lgpd/marcacoes/lote",
        json={"coluna_ids": ids, "versoes_esperadas": versoes,
              "politica_retencao": "politica-que-deve-ser-revertida-w105"},
        headers=DEV_ADMIN,
    )
    assert conflito.status_code == 409
    assert _estado_marcacao("coluna", ids[0])["marcacao"] == antes_primeira["marcacao"]
    with cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM clsf.MarcacaoCatalogo_Historico WHERE ColunaId = ?", ids[0])
        assert int(cur.fetchone()[0]) == historico_antes
        cur.execute("SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Acao = 'MARCAR_LOTE'")
        assert int(cur.fetchone()[0]) == auditorias_antes

    atual = _versoes_lote([ids[0]])
    payload = {"coluna_ids": [ids[0]], "observacoes": "validacao-mapa-w105"}
    assert cliente.post(
        "/api/lgpd/marcacoes/lote", json=payload, headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.post(
        "/api/lgpd/marcacoes/lote",
        json={**payload, "versoes_esperadas": {}}, headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.post(
        "/api/lgpd/marcacoes/lote",
        json={**payload, "versoes_esperadas": {**atual, "999999999": None}},
        headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.post(
        "/api/lgpd/marcacoes/lote",
        json={**payload, "versoes_esperadas": {str(ids[0]): "invalida"}},
        headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.post(
        "/api/lgpd/marcacoes/lote",
        json={**payload, "versoes_esperadas": {str(ids[0]): "l1:" + "9" * 5000 + ":0"}},
        headers=DEV_ADMIN,
    ).status_code == 422


def test_confirmacao_por_proc_invalida_token_da_marcacao():
    from govweb.db import cursor

    with cursor() as cur:
        cur.execute(
            "SELECT TOP 1 CandidatoPiiId, ColunaId, StatusRevisao "
            "FROM pub.vFilaCuradoriaPii WHERE CategoriaLgpd IS NOT NULL "
            "ORDER BY CandidatoPiiId"
        )
        candidato = cur.fetchone()
    assert candidato is not None
    candidato_id, coluna_id = int(candidato.CandidatoPiiId), int(candidato.ColunaId)
    if candidato.StatusRevisao != "PENDENTE":
        reaberta = cliente.post(
            "/api/lgpd/curadoria/reabrir",
            json={"candidato_ids": [candidato_id], "motivo": "preparo concorrencia w105"},
            headers=DEV_ADMIN,
        )
        assert reaberta.status_code == 200 and reaberta.json()["reabertos"] == 1

    preparada = cliente.put(
        f"/api/lgpd/marcacoes/coluna/{coluna_id}",
        json={"versao_esperada": _versao_marcacao("coluna", coluna_id),
              "categoria_lgpd": None, "observacoes": "preparo-proc-w105"},
        headers=DEV_ADMIN,
    )
    assert preparada.status_code == 200
    token_antes_proc = preparada.json()["versao_marcacao"]

    confirmada = cliente.post(
        "/api/lgpd/curadoria/revisar",
        json={"candidato_ids": [candidato_id], "decisao": "CONFIRMADO"},
        headers=DEV_CURADOR,
    )
    assert confirmada.status_code == 200 and confirmada.json()["revisados"] == 1
    token_depois_proc = _versao_marcacao("coluna", coluna_id)
    assert token_depois_proc != token_antes_proc

    conflito = cliente.put(
        f"/api/lgpd/marcacoes/coluna/{coluna_id}",
        json={"versao_esperada": token_antes_proc,
              "responsavel_dado": "nao-pode-sobrescrever@teste"},
        headers=DEV_CURADOR,
    )
    assert conflito.status_code == 409


def test_marcacao_exige_token_valido_e_documenta_conflito_no_openapi():
    coluna_id = _coluna_real()
    caminho = f"/api/lgpd/marcacoes/coluna/{coluna_id}"
    bigint_excedido = 9_223_372_036_854_775_808
    assert cliente.get(
        f"/api/lgpd/marcacoes/coluna/{bigint_excedido}", headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.post(
        "/api/lgpd/marcacoes/lote/estado",
        json={"coluna_ids": [0]}, headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.post(
        "/api/lgpd/marcacoes/lote/estado",
        json={"coluna_ids": [bigint_excedido]}, headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.post(
        "/api/lgpd/marcacoes/lote",
        json={"coluna_ids": [coluna_id], "observacoes": "mapa-grande",
              "versoes_esperadas": {str(indice): None for indice in range(1, 502)}},
        headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.put(
        caminho, json={"observacoes": "sem-token"}, headers=DEV_ADMIN,
    ).status_code == 422
    assert cliente.put(
        caminho,
        json={"versao_esperada": "l1:01:2", "observacoes": "token-nao-canonico"},
        headers=DEV_ADMIN,
    ).status_code == 422

    schema = app.openapi()
    for rota in (
        "/api/lgpd/marcacoes/coluna/{coluna_id}",
        "/api/lgpd/marcacoes/objeto/{objeto_id}",
        "/api/lgpd/marcacoes/lote",
    ):
        metodo = "post" if rota.endswith("lote") else "put"
        assert "409" in schema["paths"][rota][metodo]["responses"]


def test_ids_da_fila_para_selecao_total():
    r = cliente.get("/api/lgpd/curadoria/ids?status=PENDENTE", headers=DEV_CURADOR)
    assert r.status_code == 200
    corpo = r.json()
    assert corpo["teto"] == 500 and len(corpo["itens"]) <= 500
    if corpo["itens"]:
        assert {"CandidatoPiiId", "ColunaId"} <= set(corpo["itens"][0].keys())


def _primeiro_esquema_da_arvore() -> tuple[int, str, str, str]:
    for fonte in cliente.get("/api/catalogo/arvore", headers=DEV_VIEWER).json()["itens"]:
        params_fonte = {"fonte_id": fonte["FonteId"]}
        bancos = cliente.get(
            "/api/catalogo/arvore", params=params_fonte, headers=DEV_VIEWER,
        ).json()["itens"]
        for banco in bancos:
            esquemas = cliente.get(
                "/api/catalogo/arvore",
                params={**params_fonte, "banco": banco["Nome"]}, headers=DEV_VIEWER,
            ).json()["itens"]
            if esquemas:
                return fonte["FonteId"], fonte["Nome"], banco["Nome"], esquemas[0]["Nome"]
    pytest.fail("catalogo vazio")


def _objeto_da_suite(nome: str) -> int:
    fonte_id = _fonte_suite_da_arvore()["FonteId"]
    r = cliente.get(
        "/api/catalogo/arvore",
        params={"fonte_id": fonte_id, "banco": "SuiteBanco", "esquema": "dbo"},
        headers=DEV_VIEWER,
    )
    assert r.status_code == 200, r.text
    return next(item["ObjetoId"] for item in r.json()["itens"] if item["Nome"] == nome)


def test_diagrama_er_do_esquema():
    """F4: diagrama traz tabelas com colunas (flag PII) e arestas FK."""
    fonte_id, fonte, banco, esquema = _primeiro_esquema_da_arvore()
    r = cliente.get(
        "/api/catalogo/diagrama",
        params={"fonte_id": fonte_id, "banco": banco, "esquema": esquema},
        headers=DEV_VIEWER,
    )
    assert r.status_code == 200
    corpo = r.json()
    legado = cliente.get(
        "/api/catalogo/diagrama",
        params={"fonte": fonte, "banco": banco, "esquema": esquema},
        headers=DEV_VIEWER,
    )
    assert legado.status_code == 200 and legado.json() == corpo
    assert "tabelas" in corpo and "arestas" in corpo and "pii" in corpo
    if corpo["tabelas"]:
        tabela = next((t for t in corpo["tabelas"] if not t["externa"]), corpo["tabelas"][0])
        assert "colunas" in tabela and "NomeObjeto" in tabela
        for coluna in tabela["colunas"][:3]:
            assert "ehPii" in coluna and "TipoCompleto" in coluna
    for aresta in corpo["arestas"][:3]:
        assert "DeObjetoId" in aresta and "ParaObjetoId" in aresta


def test_linhagem_direta_tem_contrato_direcao_ordem_e_404():
    objeto_id = _objeto_da_suite("FonteDados")
    r = cliente.get(f"/api/catalogo/ativos/{objeto_id}/linhagem", headers=DEV_VIEWER)
    assert r.status_code == 200, r.text
    corpo = r.json()
    assert set(corpo) == {
        "objeto", "depende_de", "usado_por", "total_depende_de", "total_usado_por",
        "limite", "truncado_depende_de", "truncado_usado_por",
    }
    assert corpo["objeto"]["ObjetoId"] == objeto_id
    assert corpo["total_depende_de"] == len(corpo["depende_de"]) == 7
    assert corpo["total_usado_por"] == len(corpo["usado_por"]) == 1
    assert corpo["limite"] == 500
    assert corpo["truncado_depende_de"] is False
    assert corpo["truncado_usado_por"] is False

    campos = {
        "NomeFonte", "ServidorOrigem", "BancoOrigem", "EsquemaOrigem",
        "ObjetoOrigem", "ObjetoOrigemId", "ServidorDestino", "BancoDestino",
        "EsquemaDestino", "ObjetoDestino", "ObjetoDestinoId", "EstaResolvida",
        "EstaNoCatalogo", "EhCrossDatabase", "EhCrossServer", "EhAmbigua",
        "ClasseDependencia",
    }
    assert all(set(item) == campos for item in corpo["depende_de"] + corpo["usado_por"])
    assert [item["ObjetoDestino"] for item in corpo["depende_de"]] == [
        "CadastroRemoto", "CadastroRemoto", "IdentificadorSentinela",
        "IdentificadorSentinela", "ObjetoInativo", "FonteDados.coluna_outro",
        "ObjetoSobEsquemaInativo",
    ]
    assert [item["EsquemaDestino"] for item in corpo["depende_de"]] == [
        "comercial", "financeiro", None, "?", "arquivado", "dbo", "zz_inativo",
    ]
    for nome_inativo in ("ObjetoInativo", "ObjetoSobEsquemaInativo"):
        inativo = next(
            item for item in corpo["depende_de"] if item["ObjetoDestino"] == nome_inativo
        )
        assert inativo["EstaResolvida"] == 1
        assert inativo["EstaNoCatalogo"] == 0 and inativo["ObjetoDestinoId"] is None
    local = next(
        item for item in corpo["depende_de"] if item["ObjetoDestino"] == "FonteDados.coluna_outro"
    )
    assert local["EstaNoCatalogo"] == 1
    assert local["ObjetoDestinoId"] == _objeto_da_suite("FonteDados.coluna_outro")
    assert local["EhCrossDatabase"] == local["EhCrossServer"] == 0
    consumidor = corpo["usado_por"][0]
    assert consumidor["ObjetoOrigem"] == "RelatorioDados"
    assert consumidor["ObjetoOrigemId"] == _objeto_da_suite("RelatorioDados")
    assert consumidor["ObjetoDestinoId"] == objeto_id and consumidor["EstaNoCatalogo"] == 1

    fanout_id = _objeto_da_suite("ZFanoutLinhagem")
    fanout = cliente.get(
        f"/api/catalogo/ativos/{fanout_id}/linhagem", headers=DEV_VIEWER,
    )
    assert fanout.status_code == 200, fanout.text
    assert fanout.json()["total_depende_de"] == 510
    assert len(fanout.json()["depende_de"]) == fanout.json()["limite"] == 500
    assert fanout.json()["truncado_depende_de"] is True
    assert cliente.get(
        "/api/catalogo/ativos/999999999/linhagem", headers=DEV_VIEWER,
    ).status_code == 404


def test_linhagem_direta_teto_exato_usa_uma_unica_statement():
    """Total e itens pertencem ao mesmo snapshot; 500 linhas ainda nao truncam."""
    campos = [
        "NomeFonte", "ServidorOrigem", "BancoOrigem", "EsquemaOrigem",
        "ObjetoOrigem", "ObjetoOrigemId", "ServidorDestino", "BancoDestino",
        "EsquemaDestino", "ObjetoDestino", "ObjetoDestinoId", "EstaResolvida",
        "EhCrossDatabase", "EhCrossServer", "EhAmbigua", "ClasseDependencia",
        "EstaNoCatalogo", "TotalRelacoes",
    ]

    class CursorFake:
        def __init__(self):
            self.description = [(nome,) for nome in campos]
            self.execucoes = 0

        def execute(self, sql, *params):
            self.execucoes += 1
            assert "COUNT_BIG(*) OVER()" in sql
            assert params == (123,)

        def fetchall(self):
            return [
                ("fonte", "srv", "db", "dbo", "raiz", 123,
                 "srv", "db", "dbo", f"destino-{indice:03d}", indice + 1,
                 1, 0, 0, 0, "OBJETO_SQL", 1, 500)
                for indice in range(500)
            ]

    cur = CursorFake()
    itens, total = rotas_modulo._relacoes_diretas(
        cur, "ObjetoOrigemId", 123,
        "ServidorDestino, BancoDestino, EsquemaDestino, ObjetoDestino, ObjetoDestinoId",
        usuario=USUARIO_VIEWER_DIRETO,
    )
    assert cur.execucoes == 1
    assert len(itens) == total == 500
    assert all("TotalRelacoes" not in item for item in itens)


def test_linhagem_grafo_ego_identidade_externa_e_teto_real():
    """Ego-network preserva niveis, identidade externa e o teto da resposta."""
    objeto_id = _objeto_da_suite("FonteDados")
    r = cliente.get(f"/api/catalogo/ativos/{objeto_id}/linhagem-grafo?niveis=2",
                    headers=DEV_VIEWER)
    assert r.status_code == 200
    corpo = r.json()
    assert corpo["raiz"] == str(objeto_id)
    assert corpo["niveis"] == 2 and corpo["limite"] == 150
    assert corpo["truncado"] is False
    assert any(n["id"] == corpo["raiz"] for n in corpo["nos"])
    nomes = {n["Nome"] for n in corpo["nos"]}
    assert {
        "FonteDados", "FonteDados.coluna_outro", "OrigemDados",
        "RelatorioDados", "ObjetoInativo", "ObjetoSobEsquemaInativo",
        "IdentificadorSentinela",
    } <= nomes
    for nome_local in ("FonteDados", "FonteDados.coluna_outro", "OrigemDados", "RelatorioDados"):
        no_local = next(n for n in corpo["nos"] if n["Nome"] == nome_local)
        assert no_local["Externo"] is False
        assert no_local["id"] == str(_objeto_da_suite(nome_local))
    externos = [n for n in corpo["nos"] if n["Externo"]]
    assert len(externos) == 6
    assert len({n["id"] for n in externos}) == 6
    sentinelas = [n for n in externos if n["Nome"] == "IdentificadorSentinela"]
    assert len(sentinelas) == 2
    assert {n["Esquema"] for n in sentinelas} == {None, "?"}
    assert len({n["id"] for n in sentinelas}) == 2
    ids = {n["id"] for n in corpo["nos"]}
    for aresta in corpo["arestas"]:
        assert aresta["de"] in ids and aresta["para"] in ids
        assert isinstance(aresta["classes"], list)
    assert any(aresta["ambigua"] is True for aresta in corpo["arestas"])

    fanout_id = _objeto_da_suite("ZFanoutLinhagem")
    fanout = cliente.get(
        f"/api/catalogo/ativos/{fanout_id}/linhagem-grafo?niveis=1", headers=DEV_VIEWER,
    )
    assert fanout.status_code == 200, fanout.text
    grafo_fanout = fanout.json()
    assert grafo_fanout["truncado"] is True
    assert len(grafo_fanout["nos"]) == grafo_fanout["limite"] == 150
    assert all(
        aresta["de"] in {no["id"] for no in grafo_fanout["nos"]}
        and aresta["para"] in {no["id"] for no in grafo_fanout["nos"]}
        for aresta in grafo_fanout["arestas"]
    )
    assert cliente.get("/api/catalogo/ativos/999999999/linhagem-grafo",
                       headers=DEV_VIEWER).status_code == 404


@pytest.mark.parametrize(("quantidade", "espera_truncado"), [(149, False), (150, True)])
def test_linhagem_grafo_teto_de_nos_distingue_exato_de_excedente(
    monkeypatch, quantidade, espera_truncado,
):
    """A 149a folha cabe; a 150a excede o budget sem saturar o TOP 151."""
    colunas = [
        "ObjetoOrigemId", "ObjetoOrigem", "ServidorOrigem", "BancoOrigem",
        "EsquemaOrigem", "ObjetoDestinoId", "ObjetoDestino", "ServidorDestino",
        "BancoDestino", "EsquemaDestino", "EhCrossDatabase", "EhCrossServer",
        "EhAmbigua", "ClasseDependencia", "EstaNoCatalogo",
    ]

    class Raiz:
        NomeObjeto = "Raiz"
        NomeServidor = "srv"
        NomeBanco = "db"
        NomeEsquema = "dbo"

    class CursorFake:
        def __init__(self):
            self.description = [(nome,) for nome in colunas]
            self.modo = ""
            self.entregou_primeiro_nivel = False

        def execute(self, sql, *_params):
            if "FROM pub.vAtivoCabecalho WHERE" in sql:
                self.modo = "fonte"
                return self
            if "FROM ctrl.Fonte" in sql:
                self.modo = "ambiente"
                return self
            if "FROM pub.vCatalogoDados" in sql:
                self.modo = "raiz"
            elif "ObjetoOrigemId IN" in sql and not self.entregou_primeiro_nivel:
                self.modo = "primeiro_nivel"
                self.entregou_primeiro_nivel = True
            else:
                self.modo = "vazio"

        def fetchone(self):
            if self.modo == "fonte":
                return SimpleNamespace(FonteId=7, RecursoBancoId=None)
            if self.modo == "ambiente":
                return SimpleNamespace(FonteId=7, Ambiente="DEV")
            return Raiz() if self.modo == "raiz" else None

        def fetchall(self):
            if self.modo != "primeiro_nivel":
                return []
            return [
                (1, "Raiz", "srv", "db", "dbo", indice + 2,
                 f"Folha {indice:03d}", "srv", "db", "dbo", 0, 0, 0,
                 "OBJETO_SQL", 1)
                for indice in range(quantidade)
            ]

    @contextmanager
    def cursor_fake():
        yield CursorFake()

    monkeypatch.setattr(rotas_modulo, "leitura_snapshot", cursor_fake)
    corpo = rotas_modulo.ativo_linhagem_grafo(1, niveis=2, usuario=USUARIO_VIEWER_DIRETO)
    assert len(corpo["nos"]) == corpo["limite"] == 150
    assert len(corpo["arestas"]) == 149
    assert corpo["truncado"] is espera_truncado


@pytest.mark.parametrize(
    ("quantidade_upstream", "quantidade_downstream", "prefixo_lado_curto"),
    [(151, 3, "Consumidor"), (3, 151, "Origem")],
)
def test_linhagem_grafo_distribui_teto_entre_os_dois_sentidos(
    monkeypatch, quantidade_upstream, quantidade_downstream, prefixo_lado_curto,
):
    """Um fan-out unilateral nao pode expulsar todo o outro lado do ego-network."""
    colunas = [
        "ObjetoOrigemId", "ObjetoOrigem", "ServidorOrigem", "BancoOrigem",
        "EsquemaOrigem", "ObjetoDestinoId", "ObjetoDestino", "ServidorDestino",
        "BancoDestino", "EsquemaDestino", "EhCrossDatabase", "EhCrossServer",
        "EhAmbigua", "ClasseDependencia", "EstaNoCatalogo",
    ]

    class Raiz:
        NomeObjeto = "Raiz"
        NomeServidor = "srv"
        NomeBanco = "db"
        NomeEsquema = "dbo"

    class CursorFake:
        def __init__(self):
            self.description = [(nome,) for nome in colunas]
            self.modo = ""

        def execute(self, sql, *_params):
            if "FROM pub.vAtivoCabecalho WHERE" in sql:
                self.modo = "fonte"
                return self
            if "FROM ctrl.Fonte" in sql:
                self.modo = "ambiente"
                return self
            if "FROM pub.vCatalogoDados" in sql:
                self.modo = "raiz"
            elif "ObjetoOrigemId IN" in sql:
                self.modo = "upstream"
            else:
                self.modo = "downstream"

        def fetchone(self):
            if self.modo == "fonte":
                return SimpleNamespace(FonteId=7, RecursoBancoId=None)
            if self.modo == "ambiente":
                return SimpleNamespace(FonteId=7, Ambiente="DEV")
            return Raiz() if self.modo == "raiz" else None

        def fetchall(self):
            if self.modo == "upstream":
                return [
                    (1, "Raiz", "srv", "db", "dbo", indice + 2,
                     f"Origem {indice:03d}", "srv", "db", "dbo", 0, 0, 0,
                     "OBJETO_SQL", 1)
                    for indice in range(quantidade_upstream)
                ]
            if self.modo == "downstream":
                return [
                    (indice + 1002, f"Consumidor {indice:03d}", "srv", "db", "dbo",
                     1, "Raiz", "srv", "db", "dbo", 0, 0, 0, "OBJETO_SQL", 1)
                    for indice in range(quantidade_downstream)
                ]
            return []

    @contextmanager
    def cursor_fake():
        yield CursorFake()

    monkeypatch.setattr(rotas_modulo, "leitura_snapshot", cursor_fake)
    corpo = rotas_modulo.ativo_linhagem_grafo(1, niveis=1, usuario=USUARIO_VIEWER_DIRETO)
    nomes = {no["Nome"] for no in corpo["nos"]}
    assert {f"{prefixo_lado_curto} {indice:03d}" for indice in range(3)} <= nomes
    assert len(corpo["nos"]) == corpo["limite"] == 150
    assert len(corpo["arestas"]) == 149
    assert corpo["truncado"] is True
    assert all(
        aresta["de"] in {no["id"] for no in corpo["nos"]}
        and aresta["para"] in {no["id"] for no in corpo["nos"]}
        for aresta in corpo["arestas"]
    )


def test_linhagem_grafo_saturacao_de_relacoes_declara_recorte_generico(monkeypatch):
    """O flag tambem cobre arestas omitidas, mesmo sem atingir 150 nos."""
    colunas = [
        "ObjetoOrigemId", "ObjetoOrigem", "ServidorOrigem", "BancoOrigem",
        "EsquemaOrigem", "ObjetoDestinoId", "ObjetoDestino", "ServidorDestino",
        "BancoDestino", "EsquemaDestino", "EhCrossDatabase", "EhCrossServer",
        "EhAmbigua", "ClasseDependencia", "EstaNoCatalogo",
    ]

    class Raiz:
        NomeObjeto = "Raiz"
        NomeServidor = "srv"
        NomeBanco = "db"
        NomeEsquema = "dbo"

    class CursorFake:
        def __init__(self):
            self.description = [(nome,) for nome in colunas]
            self.modo = ""

        def execute(self, sql, *_params):
            if "FROM pub.vAtivoCabecalho WHERE" in sql:
                self.modo = "fonte"
                return self
            if "FROM ctrl.Fonte" in sql:
                self.modo = "ambiente"
                return self
            if "FROM pub.vCatalogoDados" in sql:
                self.modo = "raiz"
            elif "ObjetoOrigemId IN" in sql:
                self.modo = "upstream"
            else:
                self.modo = "vazio"

        def fetchone(self):
            if self.modo == "fonte":
                return SimpleNamespace(FonteId=7, RecursoBancoId=None)
            if self.modo == "ambiente":
                return SimpleNamespace(FonteId=7, Ambiente="DEV")
            return Raiz() if self.modo == "raiz" else None

        def fetchall(self):
            if self.modo != "upstream":
                return []
            return [
                (1, "Raiz", "srv", "db", "dbo", 2, "Origem", "srv", "db",
                 "dbo", 0, 0, 0, f"CLASSE_{indice:03d}", 1)
                for indice in range(151)
            ]

    @contextmanager
    def cursor_fake():
        yield CursorFake()

    monkeypatch.setattr(rotas_modulo, "leitura_snapshot", cursor_fake)
    corpo = rotas_modulo.ativo_linhagem_grafo(1, niveis=1, usuario=USUARIO_VIEWER_DIRETO)
    assert len(corpo["nos"]) == 2
    assert len(corpo["arestas"]) == 1
    assert len(corpo["arestas"][0]["classes"]) == 151
    assert corpo["truncado"] is True


def test_ativo_impacto_fechamento_e_csv(monkeypatch):
    """Analise de impacto (docs/13): fechamento transitivo por direcao + CSV."""
    objeto_id = _objeto_da_suite("FonteDados")
    for direcao in ("downstream", "upstream"):
        r = cliente.get(f"/api/catalogo/ativos/{objeto_id}/impacto?direcao={direcao}&profundidade=3",
                        headers=DEV_VIEWER)
        assert r.status_code == 200
        j = r.json()
        assert j["direcao"] == direcao and isinstance(j["itens"], list)
        assert j["total"] == len(j["itens"]) and isinstance(j["truncado"], bool)
        assert all(it.get("ObjetoId") != objeto_id for it in j["itens"])   # raiz nunca no proprio fecho
    upstream_1 = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/impacto?direcao=upstream&profundidade=1",
        headers=DEV_VIEWER,
    ).json()
    assert {item["NomeObjeto"] for item in upstream_1["itens"]} == {
        "CadastroRemoto", "FonteDados.coluna_outro", "IdentificadorSentinela",
        "ObjetoInativo", "ObjetoSobEsquemaInativo",
    }
    assert len([item for item in upstream_1["itens"] if item["NomeObjeto"] == "CadastroRemoto"]) == 2
    assert len([
        item for item in upstream_1["itens"] if item["NomeObjeto"] == "IdentificadorSentinela"
    ]) == 2
    assert any(item["EhAmbigua"] == 1 for item in upstream_1["itens"])
    upstream_2 = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/impacto?direcao=upstream&profundidade=2",
        headers=DEV_VIEWER,
    ).json()
    assert any(item["NomeObjeto"] == "OrigemDados" and item["Nivel"] == 2
               for item in upstream_2["itens"])
    downstream = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/impacto?direcao=downstream&profundidade=1",
        headers=DEV_VIEWER,
    ).json()
    assert [(item["NomeObjeto"], item["Nivel"]) for item in downstream["itens"]] == [
        ("RelatorioDados", 1),
    ]
    assert cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/impacto?direcao=lateral",
        headers=DEV_VIEWER,
    ).status_code == 422
    # CSV: content-type + cabecalho com Nivel (apos o BOM)
    csv_resposta = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/impacto/csv?direcao=downstream",
        headers=DEV_VIEWER,
    )
    assert csv_resposta.status_code == 200 and "text/csv" in csv_resposta.headers["content-type"]
    assert csv_resposta.text.splitlines()[0].lstrip("﻿").startswith('"Nivel"')
    assert '"NomeServidor"' in csv_resposta.text.splitlines()[0]
    assert '"ClassesDependencia"' in csv_resposta.text.splitlines()[0]

    colunas_impacto = [
        "ObjetoId", "NomeObjeto", "NomeServidor", "NomeBanco", "NomeEsquema",
        "EstaResolvida", "EstaNoCatalogo", "EhCrossDatabase", "EhCrossServer",
        "EhAmbigua", "ClasseDependencia",
    ]

    class CursorClassesFake:
        description = [(nome,) for nome in colunas_impacto]

        def execute(self, _sql, *_params):
            return None

        def fetchall(self):
            return [
                (42, "ConsumidorMisto", "srv", "db", "dbo", 1, 1, 0, 0, 0,
                 "OBJETO_SQL"),
                (42, "ConsumidorMisto", "srv", "db", "dbo", 1, 1, 0, 0, 0,
                 "ETL_EXTERNO"),
            ]

    itens_mistos, truncado_misto = _fechamento_impacto(
        CursorClassesFake(), objeto_id, "downstream", 1, usuario=USUARIO_VIEWER_DIRETO,
    )
    assert truncado_misto is False
    assert itens_mistos[0]["ClasseDependencia"] == "MISTA"
    assert itens_mistos[0]["ClassesDependencia"] == ["ETL_EXTERNO", "OBJETO_SQL"]
    monkeypatch.setattr(
        rotas_modulo, "_fechamento_impacto",
        lambda _cur, _objeto_id, _direcao, _profundidade, *, usuario, exportacao=False: (itens_mistos, False),
    )
    csv_misto = cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/impacto/csv?direcao=downstream",
        headers=DEV_VIEWER,
    )
    assert csv_misto.status_code == 200
    linhas_csv = list(csv.DictReader(
        io.StringIO(csv_misto.text.lstrip("﻿")), delimiter=";",
    ))
    assert linhas_csv[0]["ClasseDependencia"] == "MISTA"
    assert linhas_csv[0]["ClassesDependencia"] == "ETL_EXTERNO; OBJETO_SQL"
    assert cliente.get(
        f"/api/catalogo/ativos/{objeto_id}/impacto/csv?direcao=lateral",
        headers=DEV_VIEWER,
    ).status_code == 422
    assert cliente.get("/api/catalogo/ativos/999999999/impacto", headers=DEV_VIEWER).status_code == 404


@pytest.mark.parametrize(("quantidade", "espera_truncado"), [(2000, False), (2001, True)])
def test_fechamento_impacto_distingue_teto_exato_de_excedente(quantidade, espera_truncado):
    """O item 2000 cabe; somente um candidato efetivo adicional caracteriza corte."""
    colunas = [
        "ObjetoId", "NomeObjeto", "NomeServidor", "NomeBanco", "NomeEsquema",
        "EstaResolvida", "EstaNoCatalogo", "EhCrossDatabase", "EhCrossServer",
        "EhAmbigua", "ClasseDependencia",
    ]

    class CursorFake:
        def __init__(self):
            self.description = [(nome,) for nome in colunas]
            self.chamadas = 0
            self.linhas = []

        def execute(self, _sql, *_params):
            self.chamadas += 1
            self.linhas = [
                (indice + 2, f"Ativo {indice:04d}", "srv", "db", "dbo",
                 1, 1, 0, 0, 0, "OBJETO_SQL")
                for indice in range(quantidade)
            ] if self.chamadas == 1 else []

        def fetchall(self):
            return self.linhas

    itens, truncado = _fechamento_impacto(CursorFake(), 1, "downstream", 2, usuario=USUARIO_VIEWER_DIRETO)
    assert len(itens) == min(quantidade, 2000)
    assert truncado is espera_truncado


def test_insights_tendencias():
    r = cliente.get("/api/insights/tendencias?dias=30", headers=DEV_VIEWER)
    assert r.status_code == 200
    corpo = r.json()
    for chave in ("execucoes", "descartes", "crescimento"):
        assert chave in corpo


def test_busca_ranking_prefixo_primeiro():
    """F4: resultado que COMECA com o termo vem antes do que so contem."""
    r = cliente.get("/api/catalogo/busca?q=Fon&tamanho=20", headers=DEV_VIEWER)
    assert r.status_code == 200
    itens = r.json()["itens"]
    if len(itens) >= 2:
        ranks = [i["Rank"] for i in itens]
        assert ranks == sorted(ranks)  # ordenacao respeitada


def test_colecoes_arvore_crud_e_anticiclo():
    """Mapa de Dados estilo Purview: colecoes hierarquicas com anti-ciclo."""
    # produto nasce vazio: nao ha colecao semeada - a suite cria a propria raiz
    r0 = cliente.post("/api/gestao/colecoes", json={"nome": "raiz-teste"}, headers=DEV_ADMIN)
    if r0.status_code == 409:  # rerun da suite
        colecoes = cliente.get("/api/colecoes", headers=DEV_ADMIN).json()["itens"]
        raiz = next(c for c in colecoes if c["Nome"] == "raiz-teste")
    else:
        assert r0.status_code == 201
        raiz = r0.json()

    assert cliente.post("/api/gestao/colecoes",
                        json={"nome": "x", "colecao_pai_id": raiz["ColecaoId"]},
                        headers=DEV_VIEWER).status_code == 403  # RBAC

    r = cliente.post("/api/gestao/colecoes",
                     json={"nome": "teste-colecao-a", "colecao_pai_id": raiz["ColecaoId"]},
                     headers=DEV_ADMIN)
    if r.status_code == 409:  # rerun da suite
        colecoes = cliente.get("/api/colecoes", headers=DEV_ADMIN).json()["itens"]
        a = next(c for c in colecoes if c["Nome"] == "teste-colecao-a")
    else:
        assert r.status_code == 201
        a = r.json()
    r2 = cliente.post("/api/gestao/colecoes",
                      json={"nome": "teste-colecao-b", "colecao_pai_id": a["ColecaoId"]},
                      headers=DEV_ADMIN)
    if r2.status_code == 409:
        colecoes = cliente.get("/api/colecoes", headers=DEV_ADMIN).json()["itens"]
        b = next(c for c in colecoes if c["Nome"] == "teste-colecao-b")
    else:
        b = r2.json()

    # anti-ciclo: mover A para debaixo de B (descendente de A) e recusado
    assert cliente.put(f"/api/gestao/colecoes/{a['ColecaoId']}",
                       json={"nome": "teste-colecao-a", "colecao_pai_id": b["ColecaoId"]},
                       headers=DEV_ADMIN).status_code == 422
    assert cliente.put(f"/api/gestao/colecoes/{a['ColecaoId']}",
                       json={"nome": "teste-colecao-a", "colecao_pai_id": a["ColecaoId"]},
                       headers=DEV_ADMIN).status_code == 422  # pai de si mesma

    # fonte aponta para colecao (e para inexistente e 422)
    fonte_id = _fonte_de_teste_f3()
    corpo = {"tipo_fonte": "SQLSERVER", "nome_fonte": "teste-f3-ui",
             "nome_servidor": "servidor-fake-f3,1433", "ambiente": "DEV",
             "esta_ativa": False, "colecao_id": a["ColecaoId"]}
    r3 = _editar_fonte(fonte_id, corpo)
    assert r3.status_code == 200 and r3.json()["ColecaoId"] == a["ColecaoId"]
    assert _editar_fonte(
        fonte_id, {**corpo, "colecao_id": 999999999},
    ).status_code == 422

    # DELETE (excecao pontual, decisao do time): SO colecao vazia; auditado
    rdel = cliente.post("/api/gestao/colecoes",
                        json={"nome": "teste-colecao-del", "colecao_pai_id": raiz["ColecaoId"]},
                        headers=DEV_ADMIN)
    vazia_id = (rdel.json()["ColecaoId"] if rdel.status_code == 201
                else next(c["ColecaoId"] for c in
                          cliente.get("/api/colecoes", headers=DEV_ADMIN).json()["itens"]
                          if c["Nome"] == "teste-colecao-del"))
    assert cliente.delete(f"/api/gestao/colecoes/{vazia_id}",
                          headers=DEV_VIEWER).status_code == 403       # RBAC
    assert cliente.delete(f"/api/gestao/colecoes/{a['ColecaoId']}",
                          headers=DEV_ADMIN).status_code == 409        # nao vazia (filha b + fonte)
    assert cliente.delete(f"/api/gestao/colecoes/{vazia_id}",
                          headers=DEV_ADMIN).status_code == 200        # vazia sai
    assert all(c["ColecaoId"] != vazia_id for c in
               cliente.get("/api/colecoes", headers=DEV_ADMIN).json()["itens"])
    assert cliente.delete(f"/api/gestao/colecoes/{vazia_id}",
                          headers=DEV_ADMIN).status_code == 404        # ja nao existe


def test_bases_legais_crud_e_rbac():
    """clsf.ReferenciaBaseLegal so tinha GET: sem escrita, o cliente ficava preso as 18
    hipoteses da LGPD e nenhuma base setorial do regulador entrava - e sem base legal nao ha
    RoPA nem a evidencia do art. 6 X, o entregavel final para a ANPD (2026-08-12)."""
    nome = "Suite - base legal de teste"
    corpo = {"nome": nome, "artigo": "art. 7 II", "descricao": "criada pela suite", "esta_ativo": True}

    assert cliente.post("/api/gestao/bases-legais", json=corpo,
                        headers=DEV_OPERADOR).status_code == 403       # vocabulario juridico = ADMIN
    # cria (201) ou reusa em rerun (409) - sem DELETE por design, a suite nao limpa
    assert cliente.post("/api/gestao/bases-legais", json=corpo,
                        headers=DEV_ADMIN).status_code in (201, 409)
    assert cliente.post("/api/gestao/bases-legais", json=corpo,
                        headers=DEV_ADMIN).status_code == 409          # Nome e unico
    base_id = next(b["BaseLegalId"] for b in
                   cliente.get("/api/gestao/bases-legais", headers=DEV_ADMIN).json()["itens"]
                   if b["Nome"] == nome)

    # reativa (o rerun encontra a base desativada pelo fim do teste anterior)
    assert cliente.put(f"/api/gestao/bases-legais/{base_id}", json=corpo,
                       headers=DEV_ADMIN).status_code == 200

    # a nova base chega ao select da marcacao (a rota que o modal consome)
    assert any(b["Nome"] == nome for b in
               cliente.get("/api/lgpd/referencias/bases-legais", headers=DEV_CURADOR).json()["itens"])

    # desativar tira da lista de escolha SEM apagar (marcacao ja feita referencia o nome)
    assert cliente.put(f"/api/gestao/bases-legais/{base_id}", json={**corpo, "esta_ativo": False},
                       headers=DEV_ADMIN).status_code == 200
    assert all(b["Nome"] != nome for b in
               cliente.get("/api/lgpd/referencias/bases-legais", headers=DEV_CURADOR).json()["itens"])
    assert any(b["BaseLegalId"] == base_id for b in
               cliente.get("/api/gestao/bases-legais", headers=DEV_ADMIN).json()["itens"])

    assert cliente.put("/api/gestao/bases-legais/999999", json=corpo,
                       headers=DEV_ADMIN).status_code == 404


def test_vocabulario_lgpd_disponivel_de_fabrica():
    """As 18 hipoteses dos arts. 7 e 11 vem do sql/19 (produto), nao do seed opt-in:
    o select de base legal precisa ter conteudo numa instalacao limpa."""
    itens = cliente.get("/api/lgpd/referencias/bases-legais", headers=DEV_VIEWER).json()["itens"]
    assert len(itens) >= 18
    assert {"art. 7 I", "art. 11 I"} <= {b["Artigo"] for b in itens}


def test_correlacao_id_em_toda_resposta():
    r = cliente.get("/api/health")
    assert r.headers.get("X-Request-ID")


def test_papel_dev_invalido_rejeitado():
    r = cliente.get("/api/insights/resumo", headers={"X-Dev-Papel": "HACKER"})
    assert r.status_code == 401


# ============================ CONTRATO OPENAPI =================================
# Ate 2026-08-12 o Swagger era um LISTADOR DE ROTAS: zero tags, zero summary, zero
# responses em 72 operacoes - todas caiam numa unica secao "default" e os codigos
# que a API de fato devolve (401/403/404/409/422) eram invisiveis. Estes testes
# impedem a regressao: o contrato so piora se alguem QUISER.

def _spec() -> dict:
    from govweb.main import app
    return app.openapi()


def test_openapi_tem_metadados_de_produto():
    """Sem isto o Swagger abre como 'govweb-api 0.1.0' e nada mais - o integrador
    nao descobre nem como autenticar."""
    info = _spec()["info"]
    assert "Farol" in info["title"]
    assert info.get("summary")
    d = info.get("description", "")
    for esperado in ("Autenticacao", "Papeis", "Paginacao", "X-Request-ID"):
        assert esperado in d, f"a descricao da API perdeu a secao {esperado}"


def test_toda_operacao_tem_tag():
    """A secao 'default' e o sintoma de rota sem tag: 73 operacoes numa lista unica."""
    sem_tag = [
        f"{metodo.upper()} {rota}"
        for rota, ops in _spec()["paths"].items()
        for metodo, op in ops.items()
        if not op.get("tags") or op["tags"] == ["default"]
    ]
    assert not sem_tag, f"operacoes sem tag de area: {sem_tag}"


def test_erros_declarados_nas_rotas_de_escrita():
    """A API devolve 401/403/404/409/422 o tempo todo; o Swagger mostrava so o 200."""
    paths = _spec()["paths"]
    op = paths["/api/gestao/fontes"]["post"]
    for codigo in ("401", "403", "422", "409", "500"):
        assert codigo in op["responses"], f"POST /gestao/fontes nao declara {codigo}"


def test_openapi_422_reflete_o_envelope_real():
    """O FastAPI nativo documentava `detail` como lista, enquanto as regras de
    negocio devolviam texto. O handler comum torna texto obrigatorio e deixa os
    erros por campo opcionais, exatamente como a resposta real."""
    spec = _spec()
    resposta = spec["paths"]["/api/gestao/fontes"]["post"]["responses"]["422"]
    schema = resposta["content"]["application/json"]["schema"]
    assert schema["$ref"].endswith("/ErroDetalhe")
    assert "X-Request-ID" in resposta["headers"]

    envelope = spec["components"]["schemas"]["ErroDetalhe"]
    assert {"detail", "correlacao_id"} <= set(envelope["required"])
    assert envelope["properties"]["detail"]["type"] == "string"
    assert "erros" in envelope["properties"]
    assert any(
        alternativa.get("minimum") == 0
        for alternativa in envelope["properties"]["impacto_atual"]["anyOf"]
    )


def test_csv_declara_text_csv():
    """Os dois endpoints de exportacao declaravam application/json - o spec MENTIA
    sobre o content-type que a resposta de fato traz."""
    paths = _spec()["paths"]
    for rota in ("/api/seguranca/matriz/csv", "/api/catalogo/ativos/{objeto_id}/impacto/csv"):
        conteudo = paths[rota]["get"]["responses"]["200"]["content"]
        assert "text/csv" in conteudo, f"{rota} nao declara text/csv"


def test_csv_neutraliza_formula_sem_corromper_numero():
    from govweb.rotas import _csv_celula

    assert _csv_celula("=HYPERLINK(\"https://exemplo\")") == (
        '"\'=HYPERLINK(""https://exemplo"")"'
    )
    assert _csv_celula("  @SUM(1;1)").startswith('"\'  @')
    assert _csv_celula(-7) == '"-7"'


def test_regras_de_negocio_visiveis_no_contrato():
    """As regras que fazem a API recusar chamada (FQDN+porta, FK de ambiente) eram
    invisiveis: o integrador so descobria no 422."""
    corpo = _spec()["components"]["schemas"]["CorpoFonte"]["properties"]
    assert "FQDN,porta" in corpo["nome_servidor"]["description"]
    assert "ctrl.Ambiente" in corpo["ambiente"]["description"]


def test_todo_parametro_numerico_semeado_tem_regra_de_validacao():
    """AP26: parametro numerico que a UI edita sem regra de faixa e a receita do
    "a tela exibe um valor e o motor usa outro" - ADMIN grava lixo, TRY_CONVERT
    devolve NULL e o motor cai no default em silencio. Este teste reconcilia o
    mapa de validacao com os SEEDS: parametro novo sem regra quebra AQUI."""
    from govweb.db import cursor
    from govweb.rotas_gestao import _REGRAS_PARAMETRO_INT

    with cursor() as cur:
        cur.execute("SELECT Nome FROM ctrl.ParametroSistema "
                    "WHERE TRY_CONVERT(INT, Valor) IS NOT NULL")
        numericos = {r.Nome for r in cur.fetchall()}
    sem_regra = numericos - set(_REGRAS_PARAMETRO_INT)
    assert not sem_regra,         f"parametros numericos sem validacao de faixa na UI: {sorted(sem_regra)}"


def test_deteccao_pii_sob_demanda_mas_nunca_em_agenda():
    """A19: DETECCAO_PII e valido na fila sob demanda (aplicar padrao novo agora,
    lendo so o catalogo) e INVALIDO em agenda - toda CLASSIFICACAO ja detecta."""
    # O cenario exige uma fonte ativa COM catalogo publicado. Nao dependa da
    # primeira linha da listagem: testes anteriores criam fontes inativas e a
    # ordenacao por nome pode coloca-las antes da fixture autoritativa.
    fonte_id = _fonte_suite_da_arvore()["FonteId"]
    r = cliente.post("/api/gestao/solicitacoes",
                     json={"fonte_id": fonte_id, "dominios": ["DETECCAO_PII"]},
                     headers=DEV_OPERADOR)
    assert r.status_code in (200, 201, 202), r.text

    r2 = cliente.post("/api/gestao/agendas",
                      json={"fonte_id": fonte_id, "dominio": "DETECCAO_PII", "janela_id": 1},
                      headers=DEV_OPERADOR)
    assert r2.status_code == 422, "agendar a deteccao nao faz sentido - 422 esperado"
