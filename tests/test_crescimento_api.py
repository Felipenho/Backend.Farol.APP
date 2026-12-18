"""UX11/12: SQL sintetico isolado, mesmas views e grants minimos da API."""
from __future__ import annotations

import json
import uuid
from contextlib import closing
from datetime import datetime, timedelta

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb.main import app

VIEWER = {"X-Dev-Email": "espaco@teste", "X-Dev-Papel": "VIEWER"}
RESUMO = "/api/operacao/crescimento/resumo"


@pytest.fixture
def espaco(monkeypatch):
    token = uuid.uuid4().hex[:12]
    ambientes = [f"EX{token}A", f"EX{token}B"]
    fontes = []
    with closing(_connect(TEST_DB)) as conn:
        conn.autocommit = False
        cur = conn.cursor()
        try:
            for n, ambiente in enumerate(ambientes):
                cur.execute("INSERT ctrl.Ambiente (Sigla,Nome,Ativo) VALUES (?,?,?)",
                            ambiente, f"Espaco sintetico {n}", 1 - n)
                row = cur.execute("""
                    SET NOCOUNT ON;
                    DECLARE @F int, @I int, @B int, @E bigint;
                    INSERT ctrl.Fonte (TipoFonte,NomeFonte,NomeServidor,Ambiente)
                    VALUES ('SQLSERVER',?,?,?);
                    SET @F=SCOPE_IDENTITY();
                    EXEC ctrl.sp_IniciarExecucao @FonteId=@F,@Dominio='OPERACIONAL',
                        @NomeColetor='fixture-espaco',@ExecucaoId=@E OUTPUT;
                    INSERT cat.Instancia (FonteId,NomeServidor,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId)
                    VALUES (@F,'servidor-observado-espaco',HASHBYTES('SHA2_256','I'),@E,@E);
                    SET @I=SCOPE_IDENTITY();
                    INSERT cat.BancoDados (InstanciaId,NomeBanco,GuidBanco,DataCriacao,HashLinha,
                        PrimeiraExecucaoId,UltimaExecucaoId)
                    VALUES (@I,'Banco_100%',NEWID(),'2020-01-01',HASHBYTES('SHA2_256','B'),@E,@E);
                    SET @B=SCOPE_IDENTITY();
                    EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=@E,@Status='CONCLUIDO';
                    SELECT @F,@I,@B,@E;
                """, f"fonte-espaco-{token}", f"{token}-{n},1433", ambiente).fetchone()
                fontes.append(tuple(int(x) for x in row))
                while cur.nextset():
                    pass
            conn.commit()
            capturado = cur.execute("SELECT SYSUTCDATETIME()").fetchone()[0]
            agora = capturado + timedelta(seconds=10)
            monkeypatch.setattr("govweb.rotas_crescimento._agora", lambda: agora)
            for n, (_f, _i, banco, execucao) in enumerate(fontes):
                for segundo, usado in ((1, 100 + n * 100), (2, 50 + n * 100)):
                    cur.execute("""
                        INSERT oper.TamanhoBanco
                          (BancoDadosId,ExecucaoId,ArquivoDadosKB,ArquivoLogKB,UsadoKB,LivreKB,CapturadoEm)
                        VALUES (?,?,307200,10240,?,?,?)
                    """, banco, execucao, usado * 1024, (300 - usado) * 1024,
                        capturado + timedelta(seconds=segundo))
            conn.commit()
            yield {"fontes": fontes, "ambientes": ambientes, "cur": cur, "conn": conn,
                   "capturado": capturado, "agora": agora}
        finally:
            conn.rollback()
            for fonte, instancia, banco, execucao in reversed(fontes):
                cur.execute("""
                    DELETE oper.TamanhoBancoDiario WHERE BancoDadosId=?;
                    DELETE oper.TamanhoBanco WHERE BancoDadosId=?;
                    DELETE web.AuditoriaAcao WHERE Entidade='ctrl.Fonte' AND EntidadeId=?;
                    DELETE cat.BancoDados WHERE BancoDadosId=?;
                    DELETE cat.Instancia WHERE InstanciaId=?;
                    DELETE ctrl.ExecucaoColeta WHERE ExecucaoId=?;
                    DELETE ctrl.Fonte WHERE FonteId=?;
                """, banco, banco, str(fonte), banco, instancia, execucao, fonte)
            for ambiente in ambientes:
                cur.execute("DELETE ctrl.Ambiente WHERE Sigla=?", ambiente)
            conn.commit()
            cur.close()


def _json(cliente, caminho=RESUMO, **params):
    resposta = cliente.get(caminho, params=params, headers=VIEWER)
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def _serie(espaco, n=0):
    return f"/api/operacao/crescimento/bancos/{espaco['fontes'][n][2]}/serie"


def test_resumo_isola_homonimos_ambiente_inativo_e_paginas_antes_das_pontas(espaco):
    with TestClient(app) as cliente:
        for n, (fonte, _i, banco, _e) in enumerate(espaco["fontes"]):
            resposta = _json(cliente, ambiente=espaco["ambientes"][n].lower(), granularidade="hora",
                             tamanho=1, pagina=999, banco="100%")
            assert resposta["total"] == 1 and resposta["pagina"] == 1
            assert resposta["pagina_ajustada"] is True
            item = resposta["itens"][0]
            assert (item["FonteId"], item["BancoDadosId"]) == (fonte, banco)
            assert item["ultimo"]["UsadoMiB"] == 50 + n * 100
            assert item["variacao"]["AbsolutaMiB"] == -50
            assert item["variacao"]["Motivo"] is None
            assert item["Pontos"] == 2
            vazio = _json(cliente, ambiente=espaco["ambientes"][1 - n], fonte_id=fonte)
            assert vazio["total"] == 0 and vazio["itens"] == []
            fora = cliente.get(_serie(espaco, n), params={"ambiente": espaco["ambientes"][1 - n]}, headers=VIEWER)
            assert fora.status_code == 404
        pagina1 = _json(cliente, banco="Banco_100%", tamanho=1)
        pagina2 = _json(cliente, banco="Banco_100%", tamanho=1, pagina=2)
        assert pagina1["total"] == pagina2["total"] == 2
        assert pagina1["itens"][0]["BancoDadosId"] != pagina2["itens"][0]["BancoDadosId"]


@pytest.mark.parametrize("ambiente", ["", "   ", "inexistente", "x" * 21, "PRD!"])
def test_ambiente_invalido_nao_amplia_resumo_ou_serie(espaco, ambiente):
    with TestClient(app) as cliente:
        for caminho in (RESUMO, _serie(espaco)):
            assert cliente.get(caminho, params={"ambiente": ambiente}, headers=VIEWER).status_code == 422


def test_diario_preserva_pico_coleta_preserva_ultimo_e_base_cruza_so_pagina(espaco):
    fonte = espaco["fontes"][0][0]
    with TestClient(app) as cliente:
        diario = _json(cliente, fonte_id=fonte)["itens"][0]
        assert diario["ultimo"]["UsadoMiB"] == 100
        assert diario["ultimo"]["Amostras"] == 2
        assert diario["ultimo"]["DiaEmAndamento"] is True
        assert diario["variacao"]["Motivo"] == "SEM_BASE"
        primeira = _json(cliente, _serie(espaco), granularidade="hora", tamanho=1)
        segunda = _json(cliente, _serie(espaco), granularidade="hora", tamanho=1, pagina=2)
        assert primeira["itens"][0]["variacao_anterior"]["Motivo"] == "SEM_BASE"
        ponto = segunda["itens"][0]
        assert ponto["variacao_anterior"]["AbsolutaMiB"] == -50
        assert ponto["variacao_anterior"]["BaseEm"] == primeira["itens"][0]["ObservadoEm"]
        assert ponto["variacao_dia_anterior"] is None


def test_dias_utc_incluem_dia_limite_lacuna_e_rollup_nao_duplica(espaco):
    fonte, _i, banco, execucao = espaco["fontes"][0]
    cur, conn = espaco["cur"], espaco["conn"]
    hoje = espaco["agora"].date()
    for distancia in (2, 6, 7):
        data = hoje - timedelta(days=distancia)
        cur.execute("INSERT oper.TamanhoBancoDiario (BancoDadosId,Data,UsadoKB,Amostras) VALUES (?,?,?,?)",
                    banco, data, 30 * 1024, 3)
        cur.execute("INSERT oper.TamanhoBanco (BancoDadosId,ExecucaoId,UsadoKB,CapturadoEm) VALUES (?,?,?,?)",
                    banco, execucao, 99 * 1024, datetime.combine(data, datetime.min.time()))
    conn.commit()
    with TestClient(app) as cliente:
        resposta = _json(cliente, _serie(espaco), dias=7)
        assert resposta["total"] == 3  # dia -7 fora; dia -6 inteiro dentro
        pontos = resposta["itens"]
        assert pontos[0]["ObservadoEm"] == (hoje - timedelta(days=6)).isoformat()
        assert pontos[0]["UsadoMiB"] == 30 and pontos[0]["Amostras"] == 3
        assert pontos[-1]["variacao_dia_anterior"]["Motivo"] == "DIA_ANTERIOR_AUSENTE"
        assert pontos[0]["TrechoId"] is None  # agregado anterior ao historico disponivel
        assert _json(cliente, fonte_id=fonte, dias=7)["itens"][0]["variacao"]["AbsolutaMiB"] is None


def test_removido_tem_mesma_regra_nos_dois_modos_e_nulo_nao_vira_zero(espaco):
    fonte, _i, banco, _execucao = espaco["fontes"][0]
    cur, conn = espaco["cur"], espaco["conn"]
    cur.execute("UPDATE oper.TamanhoBanco SET UsadoKB=NULL,LivreKB=NULL WHERE BancoDadosId=?", banco)
    cur.execute("UPDATE cat.BancoDados SET EstaPresente=0 WHERE BancoDadosId=?", banco)
    conn.commit()
    with TestClient(app) as cliente:
        for granularidade in ("dia", "hora"):
            assert _json(cliente, fonte_id=fonte, granularidade=granularidade)["total"] == 0
            resposta = _json(cliente, fonte_id=fonte, granularidade=granularidade, incluir_removidos=True)
            item = resposta["itens"][0]
            assert item["EstaPresente"] is False
            assert item["ultimo"]["UsadoMiB"] is None
            assert item["variacao"]["AbsolutaMiB"] is None
            assert cliente.get(_serie(espaco), headers=VIEWER).status_code == 404
            assert _json(cliente, _serie(espaco), incluir_removidos=True, granularidade=granularidade)["total"] > 0


def test_redirecionamento_auditado_sem_novo_catalogo_suspende_delta(espaco):
    fonte = espaco["fontes"][0][0]
    espaco["cur"].execute("""
        INSERT web.AuditoriaAcao (Usuario,Acao,Entidade,EntidadeId,DadosAntes,DadosDepois,RealizadoEm)
        VALUES ('fixture@teste','EDITAR_FONTE','ctrl.Fonte',?,?,?,?)
    """, str(fonte), json.dumps({"NomeServidor": "antes,1433", "TipoFonte": "SQLSERVER"}),
        json.dumps({"NomeServidor": "depois,1433", "TipoFonte": "SQLSERVER"}),
        espaco["capturado"] + timedelta(milliseconds=1500))
    espaco["conn"].commit()
    with TestClient(app) as cliente:
        item = _json(cliente, fonte_id=fonte, granularidade="hora")["itens"][0]
        assert item["ultimo"]["TrechoId"] is None
        assert item["variacao"]["Motivo"] == "CONTINUIDADE_INDETERMINADA"
        diario = _json(cliente, fonte_id=fonte)["itens"][0]
        assert diario["ultimo"]["TrechoId"] is None


def test_guid_alterado_reutiliza_id_mas_nao_continuidade_temporal(espaco, monkeypatch):
    fonte, _instancia, banco, execucao = espaco["fontes"][0]
    cur, conn = espaco["cur"], espaco["conn"]
    cur.execute("DELETE oper.TamanhoBanco WHERE BancoDadosId=?", banco)
    antes = cur.execute("SELECT SYSUTCDATETIME()").fetchone()[0]
    cur.execute("INSERT oper.TamanhoBanco (BancoDadosId,ExecucaoId,UsadoKB,CapturadoEm) VALUES (?,?,?,?)",
                banco, execucao, 100 * 1024, antes)
    conn.commit()
    # Garante fronteira temporal distinta na precisao datetime2(3), sem ajustar
    # relogios ou desabilitar versionamento das tabelas compartilhadas da suite.
    cur.execute("WAITFOR DELAY '00:00:00.020'")
    conn.commit()
    cur.execute("UPDATE cat.BancoDados SET GuidBanco=NEWID(),DataCriacao=? WHERE BancoDadosId=?",
                antes, banco)
    conn.commit()
    depois = cur.execute("SELECT SYSUTCDATETIME()").fetchone()[0]
    cur.execute("INSERT oper.TamanhoBanco (BancoDadosId,ExecucaoId,UsadoKB,CapturadoEm) VALUES (?,?,?,?)",
                banco, execucao, 50 * 1024, depois)
    conn.commit()
    monkeypatch.setattr("govweb.rotas_crescimento._agora", lambda: depois + timedelta(seconds=1))
    with TestClient(app) as cliente:
        item = _json(cliente, fonte_id=fonte, granularidade="hora")["itens"][0]
        assert item["BancoDadosId"] == banco
        assert item["variacao"]["Motivo"] == "IDENTIDADE_ALTERADA"
        serie = _json(cliente, _serie(espaco), granularidade="hora")["itens"]
        assert all(p["TrechoId"] is not None for p in serie)
        assert serie[0]["TrechoId"] != serie[1]["TrechoId"]
        if antes.date() == depois.date():
            assert _json(cliente, fonte_id=fonte)["itens"][0]["ultimo"]["TrechoId"] is None
