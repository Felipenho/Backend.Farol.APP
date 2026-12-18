"""UX14: pagina fontes completas e bancos sem misturar identidade/recorte."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from test_multifonte import VIEWER
from test_multifonte import catalogo_em_ambientes as catalogo_em_ambientes
from test_multifonte import fontes_homonimas as fontes_homonimas

from govweb.main import app

BASE = "/api/operacao/saude"


@pytest.fixture
def saude_sintetica(catalogo_em_ambientes, fontes_homonimas):
    nome, fontes, ambientes = catalogo_em_ambientes
    _nome, _fontes, cur, conn = fontes_homonimas
    execucoes = []
    try:
        for n, (fonte, _e, _i, banco, *_resto) in enumerate(fontes):
            dominios = [("SEGURANCA", "FALHOU"), ("CLASSIFICACAO", "IGNORADO"),
                        ("LINHAGEM", "EXECUTANDO"), ("QUALIDADE", "PARCIAL")] if n == 0 else [
                (d, "CONCLUIDO") for d in ("SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL")]
            for dominio, status in dominios:
                row = cur.execute("""
                    SET NOCOUNT ON; DECLARE @E bigint;
                    EXEC ctrl.sp_IniciarExecucao @FonteId=?,@Dominio=?,
                        @NomeColetor='fixture-saude-paginada',@ExecucaoId=@E OUTPUT;
                    SELECT @E;
                """, fonte, dominio).fetchone()
                execucao = int(row[0])
                execucoes.append(execucao)
                while cur.nextset():
                    pass
                if status != "EXECUTANDO":
                    cur.execute("EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=?,@Status=?", execucao, status)
                    while cur.nextset():
                        pass
            cur.execute("""
                INSERT oper.HistoricoBackup (BancoDadosId,ExecucaoId,TipoBackup,InicioBackup,FimBackup,CapturadoEm)
                VALUES (?,?,'L',DATEADD(day,-2,SYSUTCDATETIME()),DATEADD(day,-2,SYSUTCDATETIME()),SYSUTCDATETIME());
                INSERT oper.HistoricoBackup (BancoDadosId,ExecucaoId,TipoBackup,InicioBackup,FimBackup,CapturadoEm)
                VALUES (?,?,'D','2020-01-01',CASE WHEN ?=1 THEN CONVERT(datetime2,'2020-01-01T01:00:00') END,SYSUTCDATETIME());
            """, banco, execucao, banco, execucao, n)
            while cur.nextset():
                pass
        conn.commit()
        for dados in fontes:
            assert cur.execute("SELECT COUNT(*) FROM oper.HistoricoBackup WHERE BancoDadosId=?", dados[3]).fetchone()[0] == 2
        conn.commit()
        yield nome, fontes, ambientes, cur, conn
    finally:
        conn.rollback()
        for dados in fontes:
            cur.execute("DELETE oper.HistoricoBackup WHERE BancoDadosId=?", dados[3])
        for execucao in execucoes:
            cur.execute("DELETE ctrl.ExecucaoColeta WHERE ExecucaoId=?", execucao)
        conn.commit()


def _get(cliente, caminho, **params):
    resposta = cliente.get(BASE + caminho, params=params, headers=VIEWER)
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def test_resumo_filtra_antes_total_e_matriz_preserva_seis_escopos(saude_sintetica):
    _nome, fontes, ambientes, _cur, _conn = saude_sintetica
    with TestClient(app) as cliente:
        for n, fonte in enumerate(fontes):
            resumo = _get(cliente, "/fontes", ambiente=ambientes[n].lower(), tamanho=1, pagina=9)
            assert resumo["total"] == 1 and resumo["pagina"] == 1 and resumo["pagina_ajustada"]
            item = resumo["itens"][0]
            assert item["FonteId"] == fonte[0] and item["Ambiente"] == ambientes[n]
            assert sum(item[c] for c in ("EscoposSemTentativa", "EscoposComProblema", "EscoposEmExecucao",
                                        "EscoposConcluidos", "EscoposIgnorados")) == 6
            matriz = _get(cliente, f"/fontes/{fonte[0]}/escopos", ambiente=ambientes[n])
            assert matriz["versao_contrato"] == 2 and len(matriz["itens"]) == 6
            assert {r["FonteId"] for r in matriz["itens"]} == {fonte[0]}
            assert [r["Dominio"] for r in matriz["itens"]] == [
                "CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL"]
            assert _get(cliente, "/fontes", fonte_id=fonte[0], ambiente=ambientes[1-n])["total"] == 0
            assert cliente.get(BASE + f"/fontes/{fonte[0]}/escopos", headers=VIEWER,
                               params={"ambiente": ambientes[1-n]}).status_code == 404


def test_situacao_e_contagens_descrevem_observacoes_sem_transformar_execucao_em_falha(saude_sintetica):
    _nome, fontes, ambientes, _cur, _conn = saude_sintetica
    with TestClient(app) as cliente:
        item = _get(cliente, "/fontes", ambiente=ambientes[0], situacao="atencao")["itens"][0]
        assert item["EscoposSemTentativa"] == 1 and item["EscoposComProblema"] == 2
        assert item["EscoposEmExecucao"] == 1 and item["EscoposIgnorados"] == 1
        assert _get(cliente, "/fontes", ambiente=ambientes[1], situacao="concluidas")["total"] == 1
        assert _get(cliente, "/fontes", ambiente=ambientes[1], situacao="atencao")["total"] == 0
        matriz = _get(cliente, f"/fontes/{fontes[0][0]}/escopos")["itens"]
        executando = next(r for r in matriz if r["Dominio"] == "LINHAGEM")
        assert executando["UltimoStatus"] == "EXECUTANDO" and executando["Total7d"] == 0
        for n, ambiente in enumerate(ambientes):
            contagens = _get(cliente, "/contagens", ambiente=ambiente)
            assert contagens == {"versao_contrato": 1, "fontes": 1, "fontes_atencao": 1-n,
                                 "bancos": 1, "bancos_sem_completo": 1-n}


def test_backups_separam_id_contexto_data_da_fonte_e_registro_utc(saude_sintetica):
    _nome, fontes, ambientes, _cur, _conn = saude_sintetica
    with TestClient(app) as cliente:
        for n, fonte in enumerate(fontes):
            resposta = _get(cliente, "/backups", ambiente=ambientes[n], tamanho=1)
            assert resposta["total"] == 1
            item = resposta["itens"][0]
            assert (item["FonteId"], item["BancoDadosId"]) == (fonte[0], fonte[3])
            assert item["NomeServidor"] == "instancia-compartilhada-a8"  # observado, nao cadastro
            assert item["UltimoRegistroEm"] and item["DiasDesdeRegistro"] == 0
            assert item["SemBackup"] is (n == 0)
            if n == 0:
                assert item["UltimoFullEm"] is None  # termino ausente nao e completo observado
            else:
                assert item["UltimoFullEm"].startswith("2020-01-01")
            assert _get(cliente, "/backups", ambiente=ambientes[n], situacao="sem_completo")["total"] == 1-n
            assert _get(cliente, "/backups", ambiente=ambientes[1-n], fonte_id=fonte[0])["total"] == 0


def test_fonte_inativa_sai_da_matriz_mas_banco_presente_permanece_consultavel(saude_sintetica):
    _nome, fontes, ambientes, cur, conn = saude_sintetica
    cur.execute("UPDATE ctrl.Fonte SET EstaAtiva=0 WHERE FonteId=?", fontes[0][0])
    conn.commit()
    with TestClient(app) as cliente:
        assert _get(cliente, "/fontes", ambiente=ambientes[0])["total"] == 0
        assert _get(cliente, "/backups", ambiente=ambientes[0])["total"] == 1
        assert cliente.get(BASE + f"/fontes/{fontes[0][0]}/escopos", headers=VIEWER).status_code == 404


@pytest.mark.parametrize("ambiente", ["", "   ", "inexistente", "a" * 21])
def test_filtro_invalido_nao_amplia_nenhuma_leitura(saude_sintetica, ambiente):
    with TestClient(app) as cliente:
        fonte = saude_sintetica[1][0][0]
        for caminho in ("/fontes", "/backups", "/contagens", f"/fontes/{fonte}/escopos"):
            assert cliente.get(BASE + caminho, params={"ambiente": ambiente}, headers=VIEWER).status_code == 422
