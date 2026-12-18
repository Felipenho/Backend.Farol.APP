"""Testes puros da fronteira do pacote; não acessam o metastore."""
from __future__ import annotations

import io
import json
import zipfile
from collections import namedtuple
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from govweb import diagnostico
from govweb import rotas_diagnostico as rotas
from govweb.autorizacao import Atribuicao, Escopo, Politica
from govweb.identidade import Usuario
from govweb.seguranca import obter_usuario_atual


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Sobrepõe o fixture SQL global: este módulo é inteiramente unitário."""
    yield


AGORA = datetime(2026, 9, 13, 12, tzinfo=UTC)
SEGREDO = "Password=nao-exportar;UID=conta@empresa;Server=interno.example"
SELECAO = {"fonte_id": 1, "inicio": "2026-09-12T12:00:00Z", "fim": "2026-09-13T12:00:00Z"}


class Cursor:
    def __init__(self, respostas=()):
        self.respostas = list(respostas)
        self.chamadas = []
        self.registros = []
        self.rev = 1
        self.connection = type("Conexao", (), {"autocommit": False})()

    def execute(self, sql, *params):
        self.chamadas.append((sql, params))
        if self.respostas:
            self.registros = self.respostas.pop(0)
        elif "SELECT FonteId FROM pub.vExecucaoDetalhe" in sql:
            self.registros = [] if params[0] == 999 else [{"FonteId": None if params[0] == 998 else 1}]
        elif "SELECT FonteId, Ambiente FROM ctrl.Fonte" in sql:
            self.registros = [] if params[0] == 999 else [{"FonteId": params[0], "Ambiente": "HMG"}]
        elif "SELECT Revisao FROM web.PoliticaAcesso" in sql:
            self.registros = [{"Revisao": self.rev}]
        elif "FROM pub.vFonte WHERE" in sql:
            self.registros = [{"FonteId": 1, "NomeFonte": "Fonte UI", "Ambiente": "HMG",
                               "NomeServidor": "servidor UI", "TipoFonte": "SQLSERVER"}]
        else:
            raise AssertionError("Consulta inesperada: " + sql)
        return self

    @property
    def description(self):
        return [(k,) for k in self.registros[0]] if self.registros else []

    def fetchall(self):
        return [tuple(r.values()) for r in self.registros]

    def fetchone(self):
        if not self.registros:
            return None
        registro = self.registros[0]
        return namedtuple("Linha", registro.keys())(*registro.values())


def dados_seguro(monkeypatch, total=1, *, detalhes=True):
    linha = {"ExecucaoId": 1000, "Dominio": "CATALOGO", "Status": "CONCLUIDO",
             "IniciadoEm": AGORA, "EncerradoEm": AGORA, "DuracaoSegundos": 1,
             "LinhasColetadas": 100, "LinhasDescartadas": 3, "VersaoColetor": SEGREDO,
             "HeartbeatEm": AGORA, "Fase": "ENCERRADA", "TemErro": True, "MensagemErro": SEGREDO}
    cur = Cursor([
        [{**linha, "ExecucaoId": i+1000} for i in range(total)],
        [{"ExecucaoId": 1000, "NumeroErro": 229, "Quantidade": 2, "MensagemErro": SEGREDO}] if detalhes else [],
        [{"ExecucaoId": 1000, "Recebidas": 100, "Descartadas": 3, "Registros": 2, "Entidade": SEGREDO}],
        [{"ExecucaoId": 1000, "Motivo": SEGREDO, "Quantidade": 2, "Detalhe": SEGREDO}],
        [{"Dominio": "CATALOGO", "UltimoStatus": "CONCLUIDO", "UltimoInicioEm": AGORA,
          "UltimaDuracaoSeg": 1, "Total7d": 1, "Sucesso7d": 1, "UltimoErro": SEGREDO}],
        [{"Bancos": 3, "Acessiveis": 2, "NoCatalogo": 2}], [{"Quantidade": 2}],
        [{"Inventario": True, "IdentidadeBanco": True, "DetalheExecucao": True}],
    ])
    monkeypatch.setattr(diagnostico, "versoes_api", lambda: {"versao": "0.1.0", "revisao": None})
    return diagnostico.coletar(cur, rotas.SelecaoDiagnostico(**SELECAO), 1), cur


def usuario(*grants):
    return Usuario("test@example.invalid", "VIEWER", "pessoa:teste",
                   politica=Politica(1, True, tuple(grants)))


def grant(perfil="OPERADOR_COLETAS", tipo="FONTE", identificador=1, *, id=1):
    return Atribuicao(id, perfil, Escopo(tipo, **(
        {"fonte_id": identificador} if tipo == "FONTE" else
        {"recurso_banco_id": identificador} if tipo == "BANCO" else {})))


@pytest.fixture
def cenario(monkeypatch):
    cur = Cursor()
    auditorias = []
    doc, _ = dados_seguro(monkeypatch)

    @contextmanager
    def contexto():
        yield cur

    monkeypatch.setattr(rotas, "leitura_snapshot", contexto)
    monkeypatch.setattr(rotas, "transacao", contexto)
    monkeypatch.setattr(diagnostico, "coletar", lambda *a: doc)
    monkeypatch.setattr(rotas.auditoria, "registrar", lambda *a, **k: auditorias.append((a, k)))
    app = FastAPI()
    app.include_router(rotas.router, prefix="/api")
    app.dependency_overrides[obter_usuario_atual] = lambda: usuario(grant(), grant("EXPORTADOR", id=2))
    with TestClient(app) as client:
        yield app, client, cur, auditorias, doc


def previa(client, **params):
    resposta = client.get("/api/operacao/diagnostico/previa", params=params or {"fonte_id": 1, "dias": 7})
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def baixar(client, p):
    return client.post("/api/operacao/diagnostico/pacote", json={
        "selecao": p["selecao"], "assinatura_previa": p["assinatura_previa"]})


def test_allowlist_zip_sem_dados_brutos_mesmo_em_campos_conhecidos(monkeypatch):
    doc, _ = dados_seguro(monkeypatch)
    pacote = diagnostico.gerar_zip(doc, AGORA)
    with zipfile.ZipFile(io.BytesIO(pacote)) as arquivo:
        assert set(arquivo.namelist()) == {"relatorio.md", "diagnostico.json"}
        texto = "\n".join(arquivo.read(nome).decode() for nome in arquivo.namelist())
    for proibido in (SEGREDO, '"ExecucaoId"', '"FonteId"', '"MensagemErro"', '"Entidade"'):
        assert proibido not in texto
    assert doc["execucoes"][0]["versao_coletor"] is None
    assert doc["execucoes"][0]["execucao"] == "execucao-001"
    assert doc["descartes"][0]["motivo"] == "NAO_INFORMADO"
    assert doc["resumo"]["descartadas"] == 3 and doc["descartes"][0]["amostra_retida"] == 2


def test_limites_sao_explicitos_e_ids_consultados_limitados(monkeypatch):
    doc, cur = dados_seguro(monkeypatch, total=201)
    assert doc["resumo"]["execucoes"] == 200 and doc["resumo"]["limitado"]
    assert doc["secoes"][0]["limitado"]
    for sql, params in cur.chamadas:
        if "OPENJSON(?)" in sql:
            assert len(json.loads(params[1])) == 200


@pytest.mark.parametrize("params", [{}, {"fonte_id": 1, "execucao_id": 1}, {"execucao_id": 1, "dias": 7},
                                     {"fonte_id": 0}, {"fonte_id": 1, "dias": 31}, {"fonte_id": 1, "dias": 0}])
def test_filtro_invalido_nao_consulta_sql(cenario, params):
    _, client, cur, _, _ = cenario
    r = client.get("/api/operacao/diagnostico/previa", params=params)
    assert r.status_code == 422 and not cur.chamadas


@pytest.mark.parametrize("grants", [(), (grant("LEITOR_CATALOGO"),),
                                    (grant("LEITOR_CATALOGO", "BANCO"),), (grant(identificador=2),)])
def test_fonte_inteira_exigida_antes_de_totais(cenario, grants):
    app, client, cur, _, _ = cenario
    app.dependency_overrides[obter_usuario_atual] = lambda: usuario(*grants)
    r = client.get("/api/operacao/diagnostico/previa", params={"fonte_id": 1})
    assert r.status_code in {403, 404}
    assert len(cur.chamadas) == 1


def test_exportacao_exige_intersecao_na_mesma_fonte(cenario):
    app, client, cur, auditorias, _ = cenario
    app.dependency_overrides[obter_usuario_atual] = lambda: usuario(grant(), grant("EXPORTADOR", identificador=2, id=2))
    p = previa(client)
    assert not p["pode_baixar"]
    cur.chamadas.clear()
    assert baixar(client, p).status_code == 403
    assert len(cur.chamadas) == 1 and not auditorias


@pytest.mark.parametrize("execucao_id", [998, 999])
def test_execucao_interna_ou_inexistente_nao_gera_pacote(cenario, execucao_id):
    _, client, cur, _, _ = cenario
    r = client.get("/api/operacao/diagnostico/previa", params={"execucao_id": execucao_id})
    assert r.status_code == 404 and len(cur.chamadas) == 1


def test_download_auditado_so_apos_previa_compativel(cenario):
    _, client, cur, auditorias, _ = cenario
    p = previa(client, execucao_id=1000)
    assert p["selecao"] == {"fonte_id": None, "execucao_id": 1000, "inicio": None, "fim": None}
    r = baixar(client, p)
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    assert r.headers["cache-control"] == "no-store"
    assert auditorias[0][0][1] == "EXPORTAR_DIAGNOSTICO" and auditorias[0][1]["cur"] is cur
    assert b"Fonte UI" not in r.content


@pytest.mark.parametrize("mudanca", ["conteudo", "permissao"])
def test_mudanca_exige_nova_previa_sem_download(cenario, mudanca):
    _, client, cur, auditorias, doc = cenario
    p = previa(client)
    if mudanca == "conteudo":
        doc["resumo"]["execucoes"] += 1
    else:
        cur.rev = 2
    assert baixar(client, p).status_code == 409
    assert not auditorias


def test_falha_auditoria_nao_entrega_zip(cenario, monkeypatch):
    _, client, _, _, _ = cenario
    p = previa(client)

    def falhar(*a, **k):
        raise RuntimeError("indisponivel")

    monkeypatch.setattr(rotas.auditoria, "registrar", falhar)
    with pytest.raises(RuntimeError, match="indisponivel"):
        baixar(client, p)


@pytest.mark.parametrize("valor", ["senha.example", "0.1.0-token-secreto", "0.1.0\nsegredo", "1" * 100, None])
def test_versao_livre_nao_e_exportada(valor):
    assert diagnostico._versao(valor) is None


def test_build_so_exporta_revisao_hex(monkeypatch):
    monkeypatch.setenv("FAROL_REVISION", SEGREDO)
    assert diagnostico.versoes_api()["revisao"] is None


def test_selecao_exige_fuso_limite_e_rejeita_campos_extras():
    valido = {"fonte_id": 1, "inicio": "2026-09-01T00:00:00-03:00", "fim": "2026-09-02T00:00:00-03:00"}
    assert rotas.SelecaoDiagnostico(**valido).inicio.hour == 3
    for extra in ({"inicio": "2026-09-01T00:00:00"}, {"fim": "2026-11-01T00:00:00Z"},
                  {"fim": valido["inicio"]}, {"debug": True}, {"fonte_id": True}):
        with pytest.raises(ValidationError):
            rotas.SelecaoDiagnostico(**(valido | extra))


def test_serializacao_limitada_sem_arquivo_parcial(monkeypatch):
    monkeypatch.setattr(diagnostico, "MAX_BYTES_JSON", 1)
    with pytest.raises(ValueError, match="limite"):
        diagnostico.gerar_zip({"resumo": {}}, AGORA)


def test_erro_resumido_sem_ocorrencia_detalhada_nao_desaparece(monkeypatch):
    doc, _ = dados_seguro(monkeypatch, detalhes=False)
    assert doc["erros"] == [{"execucao": "execucao-001", "categoria": "RESUMO_SEM_CODIGO", "codigo": None, "quantidade": 1}]
    assert doc["resumo"]["erros"] == 1

def test_batimento_e_fase_avancam_sem_bloquear_previa_estavel(cenario):
    _, client, _, auditorias, doc = cenario
    p = previa(client)
    checksum_antes = diagnostico.assinatura(doc)
    doc["execucoes"][0].update(ultimo_batimento="2026-09-13T12:01:00+00:00", ultima_fase="RECONCILIACAO")
    assert diagnostico.assinatura(doc) != checksum_antes
    assert diagnostico.assinatura_previa(doc) == p["assinatura_previa"]
    r = baixar(client, p)
    assert r.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r.content)) as arquivo:
        final = json.loads(arquivo.read("diagnostico.json"))
    assert final["execucoes"][0]["ultima_fase"] == "RECONCILIACAO"
    assert auditorias[0][1]["depois"]["assinatura"] == diagnostico.assinatura(final)
    assert auditorias[0][1]["depois"]["assinatura_previa"] == p["assinatura_previa"]
