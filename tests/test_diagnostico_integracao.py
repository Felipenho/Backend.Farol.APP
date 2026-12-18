"""L2: consultas e download sob a identidade SQL mínima no banco descartável."""
from __future__ import annotations

import io
import json
import zipfile
from types import SimpleNamespace
from uuid import uuid4

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb.autorizacao import Atribuicao, Escopo, Politica
from govweb.identidade import Usuario
from govweb.main import app
from govweb.seguranca import obter_usuario_atual

BASE = "/api/operacao/diagnostico"
SEGREDO = "Password=SEGREDO-TESTE;Token=NAOEXPORTAR;Server=interno.invalid"


@pytest.fixture
def cenario(monkeypatch):
    conn = _connect(TEST_DB)
    cur = conn.cursor()
    prefixo = "diagnostico-" + uuid4().hex
    fontes, execucoes = [], []
    sujeito = "dev:" + uuid4().hex
    try:
        for i in range(2):
            fonte = int(cur.execute(
                "INSERT ctrl.Fonte(TipoFonte,Hospedagem,NomeFonte,NomeServidor,Ambiente) "
                "OUTPUT INSERTED.FonteId VALUES('SQLSERVER','VM',?,?,'HMG')",
                prefixo+str(i), prefixo+str(i)+".invalid,1433",
            ).fetchval())
            fontes.append(fonte)
            execucao = int(cur.execute(
                "INSERT ctrl.ExecucaoColeta(FonteId,Dominio,Status,IniciadoEm,EncerradoEm,"
                "LinhasColetadas,LinhasDescartadas,MensagemErro,VersaoColetor,Fase) "
                "OUTPUT INSERTED.ExecucaoId VALUES(?,'CATALOGO','PARCIAL',"
                "DATEADD(minute,-10,SYSUTCDATETIME()),DATEADD(minute,-9,SYSUTCDATETIME()),100,3,?,'0.1.0','ENCERRADA')",
                fonte, SEGREDO,
            ).fetchval())
            execucoes.append(execucao)
            cur.execute("INSERT ctrl.ErroColeta(ExecucaoId,Contexto,NumeroErro,MensagemErro) VALUES(?,?,229,?)",
                        execucao, SEGREDO, SEGREDO)
            cur.execute("INSERT ctrl.Reconciliacao(ExecucaoId,Entidade,LinhasRecebidas,LinhasDescartadas) "
                        "VALUES(?,'cat.Objeto',100,3)", execucao)
            cur.execute("INSERT ctrl.LinhaDescartada(ExecucaoId,Entidade,CodigoMotivo,NomeBanco,Detalhe) "
                        "VALUES(?,'cat.Objeto','SEM_BANCO',?,?)", execucao, SEGREDO, SEGREDO)
        def login(*pares):
            revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
            atribuicoes = tuple(Atribuicao(n, perfil, Escopo("FONTE", fonte_id=fonte))
                                for n, (perfil, fonte) in enumerate(pares, 1))
            user = Usuario(prefixo+"@invalid", "VIEWER", sujeito, politica=Politica(revisao, True, atribuicoes))
            monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: user)
        login(("OPERADOR_COLETAS", fontes[0]), ("EXPORTADOR", fontes[0]))
        with TestClient(app) as cliente:
            yield SimpleNamespace(cur=cur, fontes=fontes, execucoes=execucoes, cliente=cliente,
                                  login=login, prefixo=prefixo, sujeito=sujeito)
    finally:
        for execucao in execucoes:
            for tabela in ("ctrl.ErroColeta", "ctrl.Reconciliacao", "ctrl.LinhaDescartada"):
                cur.execute(f"DELETE {tabela} WHERE ExecucaoId=?", execucao)
            cur.execute("DELETE ctrl.ExecucaoColeta WHERE ExecucaoId=?", execucao)
        for fonte in fontes:
            cur.execute("DELETE ctrl.Fonte WHERE FonteId=?", fonte)
        # Auditoria é append-only; o banco inteiro é descartado ao fim da sessão.
        conn.close()


def _previa(c, **params):
    r = c.cliente.get(BASE+"/previa", params=params or {"fonte_id": c.fontes[0], "dias": 7})
    assert r.status_code == 200, r.text
    return r.json()


def _download(c, p):
    return c.cliente.post(BASE+"/pacote", json={
        "selecao": p["selecao"], "assinatura_previa": p["assinatura_previa"]})


def test_runtime_minimo_gera_pacote_e_audita_sem_texto_sensivel(cenario):
    c = cenario
    p = _previa(c)
    assert p["resumo"] == {"execucoes": 1, "erros": 1, "recebidas": 100, "descartadas": 3, "limitado": False}
    assert p["cobertura"]["inventario_observado"] is False
    assert p["cobertura"]["bancos_observados"] == 0
    assert p["pode_baixar"] is True
    r = _download(c, p)
    assert r.status_code == 200, r.text
    with zipfile.ZipFile(io.BytesIO(r.content)) as arquivo:
        doc = json.loads(arquivo.read("diagnostico.json"))
        texto = "\n".join(arquivo.read(nome).decode() for nome in arquivo.namelist())
    assert SEGREDO not in texto and c.prefixo not in texto and c.sujeito not in texto
    assert doc["execucoes"][0]["execucao"] == "execucao-001"
    assert doc["erros"] == [{"execucao": "execucao-001", "categoria": "CODIGO_SQL", "codigo": 229, "quantidade": 1}]
    assert doc["descartes"][0]["amostra_retida"] == 1
    linha = c.cur.execute(
        "SELECT Acao,DadosDepois FROM web.AuditoriaAcao WHERE SujeitoId=? ORDER BY RealizadoEm DESC",
        c.sujeito,
    ).fetchone()
    assert linha.Acao == "EXPORTAR_DIAGNOSTICO"
    assert json.loads(linha.DadosDepois)["execucoes"] == 1 and SEGREDO not in linha.DadosDepois


def test_outra_fonte_e_execucao_nao_vazam_contagens(cenario):
    c = cenario
    for filtro in ({"fonte_id": c.fontes[1]}, {"execucao_id": c.execucoes[1]}):
        r = c.cliente.get(BASE+"/previa", params=filtro)
        assert r.status_code in {403, 404}
        assert "resumo" not in r.text and c.prefixo not in r.text
    p = _previa(c, execucao_id=c.execucoes[0])
    assert p["resumo"]["execucoes"] == 1
    assert _download(c, p).status_code == 200


def test_exportar_em_outra_fonte_nao_amplia_leitura(cenario):
    c = cenario
    c.login(("OPERADOR_COLETAS", c.fontes[0]), ("EXPORTADOR", c.fontes[1]))
    p = _previa(c)
    assert not p["pode_baixar"]
    assert _download(c, p).status_code == 403


def test_novo_erro_apos_previa_bloqueia_zip(cenario):
    c = cenario
    p = _previa(c)
    c.cur.execute("INSERT ctrl.ErroColeta(ExecucaoId,NumeroErro,MensagemErro) VALUES(?,229,?)",
                  c.execucoes[0], SEGREDO)
    r = _download(c, p)
    assert r.status_code == 409 and r.headers.get("content-type") != "application/zip"
    assert "Atualize a prévia" in r.json()["detail"]
