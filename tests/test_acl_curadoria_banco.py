"""ACL06.3: geracoes reais no SQL descartavel; leituras/escritas pela role GOVWEB."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from types import SimpleNamespace
from uuid import uuid4

import pyodbc
import pytest
from conftest import GOVWEB_LOGIN, TEST_DB, _connect
from test_acl_curadoria_administracao import _cliente
from test_autorizacao_granular_sql import concessao

from govweb import rotas_curadoria
from govweb.autorizacao import Perfil, Politica
from govweb.db import leitura_snapshot

BASE = "/api/lgpd"


def usuario(*grants):
    with _connect(TEST_DB) as conn:
        revisao = int(conn.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
    return SimpleNamespace(email="curador-banco@teste.invalid", papel="VIEWER",
                           sujeito_id="teste:curador-banco", politica=Politica(revisao, True, grants))


def _recurso(cur, fonte, nome, execucao, ordinal):
    rid = int(cur.execute(
        "INSERT cat.RecursoBanco(FonteId,OrigemLogica,GuidBancoFisico,GuidRecoveryFork,"
        "BancoIdOrigem,NomeBanco,PrimeiraExecucaoId,UltimaExecucaoId) "
        "OUTPUT INSERTED.RecursoBancoId VALUES(?,?,NEWID(),NEWID(),?,?,?,?)",
        fonte, f"origem-acl-{fonte}", ordinal, nome, execucao, execucao,
    ).fetchval())
    return rid


def _provar(cur, rid, execucao, banco):
    cur.execute(
        "INSERT cat.RecursoBancoObservacao(ExecucaoId,FonteId,NomeBanco,RecursoBancoId,"
        "SituacaoIdentidade,OrigemLogica,GuidBancoFisico,GuidRecoveryFork,BancoIdOrigem,BancoDadosId) "
        "SELECT ?,FonteId,NomeBanco,RecursoBancoId,'COMPROVADA',OrigemLogica,GuidBancoFisico,"
        "GuidRecoveryFork,BancoIdOrigem,? FROM cat.RecursoBanco WHERE RecursoBancoId=?",
        execucao, banco, rid,
    )


@pytest.fixture
def mundo_banco(banco_da_suite):
    with _connect(TEST_DB) as conn:
        cur = conn.cursor()
        fontes = []
        for _n in range(2):
            token = "curadoria-banco-" + uuid4().hex
            fonte = int(cur.execute(
                "INSERT ctrl.Fonte(TipoFonte,NomeFonte,NomeServidor,Ambiente) "
                "OUTPUT INSERTED.FonteId VALUES('SQLSERVER',?,?,'HMG')", token, token,
            ).fetchval())
            execucao = int(cur.execute(
                "SET NOCOUNT ON; DECLARE @e bigint; EXEC ctrl.sp_IniciarExecucao "
                "@FonteId=?,@Dominio='CATALOGO',@NomeColetor='fixture-banco',@ExecucaoId=@e OUTPUT;"
                "EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=@e,@Status='CONCLUIDO';SELECT @e", fonte,
            ).fetchval())
            instancia = int(cur.execute(
                "INSERT cat.Instancia(FonteId,NomeServidor,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId)"
                " OUTPUT INSERTED.InstanciaId VALUES(?,?,CONVERT(binary(32),1),?,?)",
                fonte, token, execucao, execucao,
            ).fetchval())
            cur.execute("INSERT cat.RecursoBancoFonte(FonteId,OrigemLogica,UltimaExecucaoId) VALUES(?,?,?)",
                        fonte, f"origem-acl-{fonte}", execucao)
            fontes.append((fonte, execucao, instancia))
        bancos = []
        for ordinal, nome in enumerate(("BancoA", "BancoB", "BancoA"), 5):
            fonte, execucao, instancia = fontes[0 if ordinal < 7 else 1]
            rid = _recurso(cur, fonte, nome, execucao, ordinal)
            banco = int(cur.execute(
                "INSERT cat.BancoDados(InstanciaId,NomeBanco,HashLinha,PrimeiraExecucaoId,"
                "UltimaExecucaoId,RecursoBancoId) OUTPUT INSERTED.BancoDadosId "
                "VALUES(?,?,CONVERT(binary(32),1),?,?,?)", instancia, nome, execucao, execucao, rid,
            ).fetchval())
            esquema = int(cur.execute(
                "INSERT cat.Esquema(BancoDadosId,NomeEsquema,HashLinha,PrimeiraExecucaoId,"
                "UltimaExecucaoId,RecursoBancoId) OUTPUT INSERTED.EsquemaId "
                "VALUES(?,'dbo',CONVERT(binary(32),1),?,?,?)", banco, execucao, execucao, rid,
            ).fetchval())
            objeto = int(cur.execute(
                "INSERT cat.Objeto(EsquemaId,ObjetoIdOrigem,NomeObjeto,TipoObjeto,HashLinha,"
                "PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) OUTPUT INSERTED.ObjetoId "
                "VALUES(?,1,'Pessoa','U',CONVERT(binary(32),1),?,?,?)", esquema, execucao, execucao, rid,
            ).fetchval())
            coluna = int(cur.execute(
                "INSERT cat.Coluna(ObjetoId,NomeColuna,PosicaoOrdinal,TipoDado,HashLinha,"
                "PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) OUTPUT INSERTED.ColunaId "
                "VALUES(?,'Email',1,'varchar',CONVERT(binary(32),1),?,?,?)", objeto, execucao, execucao, rid,
            ).fetchval())
            candidato = int(cur.execute(
                "INSERT clsf.CandidatoPii(ColunaId,PadraoDetectado,CategoriaLgpd,Confianca,"
                "ExecucaoDeteccaoId,RecursoBancoId) OUTPUT INSERTED.CandidatoPiiId "
                "VALUES(?,'email','PESSOAL',90,?,?)", coluna, execucao, rid,
            ).fetchval())
            _provar(cur, rid, execucao, banco)
            bancos.append(dict(fonte=fonte, execucao=execucao, banco=banco, esquema=esquema,
                               objeto=objeto, coluna=coluna, candidato=candidato, rid=rid, nome=nome))
    return bancos


def curador(banco, **kwargs):
    return concessao(1, Perfil.CURADOR_PRIVACIDADE, banco=banco["rid"], **kwargs)


@pytest.mark.parametrize("rota", ["/curadoria", "/curadoria/padroes", "/curadoria/ids", "/cobertura"])
def test_fila_facetas_cobertura_selecao_nao_abrem_irmao_ou_homonimo(mundo_banco, rota):
    a, b, c = mundo_banco
    with _cliente(usuario(curador(a))) as client:
        resposta = client.get(BASE + rota, params={"paginado": True, "tamanho": 1})
        assert resposta.status_code == 200, resposta.text
        dados = resposta.json()
        assert len(dados["itens"]) == 1
        if "total" in dados:
            assert dados["total"] == 1
        if rota.endswith("padroes"):
            assert dados["itens"][0]["Qtde"] == 1
        if rota.endswith("ids"):
            assert dados["itens"][0]["RecursoBancoId"] == a["rid"]
        if rota == "/curadoria":
            assert dados["itens"][0]["capacidades"] == ["privacidade.ler", "privacidade.curar"]
        for params in ({"banco": b["nome"]}, {"fonte_id": c["fonte"]}):
            if rota != "/cobertura" or "banco" not in params:
                vazio = client.get(BASE + rota, params=params)
                assert vazio.status_code == 200, vazio.text
                assert vazio.json()["itens"] == []


def test_runtime_curadoria_usa_principal_restrito(mundo_banco):
    with leitura_snapshot() as cur:
        login, sysadmin, owner = cur.execute(
            "SELECT ORIGINAL_LOGIN(),IS_SRVROLEMEMBER('sysadmin'),IS_MEMBER('db_owner')",
        ).fetchone()
        assert login == GOVWEB_LOGIN and not sysadmin and not owner


def test_marcacao_confere_geracao_mesmo_sem_marcacao_anterior(mundo_banco):
    a = mundo_banco[0]
    with _cliente(usuario(curador(a))) as client:
        caminho = f'{BASE}/marcacoes/coluna/{a["coluna"]}'
        estado = client.get(caminho)
        assert estado.status_code == 200, estado.text
        assert estado.json()["recurso_banco_id"] == a["rid"]
        assert estado.json()["versao_marcacao"] is None
        for esperado in ({}, {"recurso_banco_id_esperado": None},
                         {"recurso_banco_id_esperado": a["rid"] + 99999}):
            erro = client.put(caminho, json={"versao_esperada": None, "categoria_lgpd": "PESSOAL", **esperado})
            assert erro.status_code == 409, erro.text
        sucesso = client.put(caminho, json={"versao_esperada": None, "categoria_lgpd": "PESSOAL",
                                           "recurso_banco_id_esperado": a["rid"]})
        assert sucesso.status_code == 200, sucesso.text
    with _connect(TEST_DB) as conn:
        rid, nome, objeto = conn.execute(
            "SELECT RecursoBancoId,NomeAlvoObservado,ObjetoAlvoIdObservado "
            "FROM clsf.MarcacaoCatalogo WHERE ColunaId=?", a["coluna"],
        ).fetchone()
        assert (rid, nome, objeto) == (a["rid"], "Email", a["objeto"])


@pytest.mark.parametrize("outro", [1, 2])
def test_lote_misto_nao_grava_nem_primeiro_alvo(mundo_banco, outro, monkeypatch):
    a, b = mundo_banco[0], mundo_banco[outro]
    chamadas = []
    monkeypatch.setattr(rotas_curadoria, "_upsert_marcacao", lambda *args, **kwargs: chamadas.append(args))
    with _cliente(usuario(curador(a))) as client:
        resposta = client.post(BASE + "/marcacoes/lote", json={
            "coluna_ids": [a["coluna"], b["coluna"]], "categoria_lgpd": "PESSOAL",
            "versoes_esperadas": {str(a["coluna"]): None, str(b["coluna"]): None},
            "recursos_banco_esperados": {str(a["coluna"]): a["rid"], str(b["coluna"]): b["rid"]},
        })
        assert resposta.status_code == 404, resposta.text
        assert not chamadas
        review = client.post(BASE + "/curadoria/revisar", json={
            "candidato_ids": [a["candidato"], b["candidato"]], "decisao": "CONFIRMADO",
            "recursos_banco_esperados": {str(a["candidato"]): a["rid"], str(b["candidato"]): b["rid"]},
        })
        assert review.status_code == 404, review.text
    with _connect(TEST_DB) as conn:
        assert conn.execute("SELECT COUNT(*) FROM clsf.CandidatoPii WHERE "
                            "CandidatoPiiId IN (?,?) AND StatusRevisao<>'PENDENTE'",
                            a["candidato"], b["candidato"]).fetchval() == 0


def test_revisao_grava_mesma_geracao_e_reabertura_continua_global(mundo_banco):
    a = mundo_banco[0]
    corpo = {"candidato_ids": [a["candidato"]], "decisao": "CONFIRMADO",
             "recursos_banco_esperados": {str(a["candidato"]): a["rid"]}}
    with _cliente(usuario(curador(a))) as client:
        resposta = client.post(BASE + "/curadoria/revisar", json=corpo)
        assert resposta.status_code == 200, resposta.text
        assert client.post(BASE + "/curadoria/reabrir", json={
            "candidato_ids": corpo["candidato_ids"], "motivo": "rever decisao",
            "recursos_banco_esperados": corpo["recursos_banco_esperados"],
        }).status_code == 403
    with _connect(TEST_DB) as conn:
        assert conn.execute("SELECT RecursoBancoId FROM clsf.MarcacaoCatalogo WHERE ColunaId=?",
                            a["coluna"]).fetchval() == a["rid"]


@pytest.mark.parametrize("perfil", [Perfil.LEITOR_CATALOGO, Perfil.ADMIN_ESCOPO])
@pytest.mark.parametrize("rota", ["/operacao/saude/fontes", "/operacao/saude/backups",
                                  "/operacao/saude/contagens"])
def test_banco_ou_admin_delegado_nao_herda_operacao(mundo_banco, perfil, rota):
    a = mundo_banco[0]
    if perfil == Perfil.ADMIN_ESCOPO:
        from govweb.autorizacao import LimitesDelegacao
        grant = concessao(1, perfil, banco=a["rid"],
                          delegacao=LimitesDelegacao(frozenset({Perfil.LEITOR_CATALOGO})))
    else:
        grant = concessao(1, perfil, banco=a["rid"])
    with _cliente(usuario(grant)) as client:
        assert client.get("/api" + rota).status_code == 403


def test_grant_expirado_nao_revela_fila(mundo_banco):
    a = mundo_banco[0]
    with _cliente(usuario(curador(a, valida_ate=datetime.now(UTC) - timedelta(seconds=1)))) as client:
        resposta = client.get(BASE + "/curadoria")
        assert resposta.status_code == 200
        assert resposta.json()["total"] == 0


def test_publicacao_exclusiva_aguarda_conclusao_da_marcacao(mundo_banco, monkeypatch):
    a = mundo_banco[0]
    entrou, liberar = Event(), Event()
    original = rotas_curadoria._upsert_marcacao

    def pausar(*args, **kwargs):
        entrou.set()
        assert liberar.wait(10)
        return original(*args, **kwargs)

    monkeypatch.setattr(rotas_curadoria, "_upsert_marcacao", pausar)
    with _cliente(usuario(curador(a))) as client, ThreadPoolExecutor(max_workers=1) as pool:
        pedido = pool.submit(client.put, f'{BASE}/marcacoes/coluna/{a["coluna"]}', json={
            "versao_esperada": None, "categoria_lgpd": "PESSOAL", "recurso_banco_id_esperado": a["rid"],
        })
        try:
            assert entrou.wait(10)
            with _connect(TEST_DB) as conn:
                conn.autocommit = False
                with pytest.raises(pyodbc.Error, match="51084"):
                    conn.execute(
                        "EXEC ctrl.sp_PublicarCatalogo @ExecucaoId=?,@FonteId=?,@LockTimeoutMs=0",
                        a["execucao"], a["fonte"],
                    )
                conn.rollback()
                assert conn.execute("SELECT RecursoBancoId FROM cat.Coluna WHERE ColunaId=?",
                                    a["coluna"]).fetchval() == a["rid"]
                conn.rollback()
        finally:
            liberar.set()
        resposta = pedido.result(timeout=10)
        assert resposta.status_code == 200, resposta.text


def recriar_banco(a):
    """Arranjo de nova publicacao; historico de prova anterior permanece imutavel."""
    with _connect(TEST_DB) as conn:
        cur = conn.cursor()
        execucao = int(cur.execute(
            "SET NOCOUNT ON; DECLARE @e bigint; EXEC ctrl.sp_IniciarExecucao "
            "@FonteId=?,@Dominio='CATALOGO',@NomeColetor='fixture-recriacao',@ExecucaoId=@e OUTPUT;"
            "EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=@e,@Status='CONCLUIDO';SELECT @e", a["fonte"],
        ).fetchval())
        rid = _recurso(cur, a["fonte"], a["nome"], execucao, 5)
        cur.execute(
            "INSERT cat.RecursoBancoObservacao(ExecucaoId,FonteId,NomeBanco,RecursoBancoId,"
            "SituacaoIdentidade,OrigemLogica,GuidBancoFisico,GuidRecoveryFork,BancoIdOrigem,BancoDadosId) "
            "SELECT ?,FonteId,NomeBanco,RecursoBancoId,SituacaoIdentidade,OrigemLogica,GuidBancoFisico,"
            "GuidRecoveryFork,BancoIdOrigem,BancoDadosId FROM cat.RecursoBancoObservacao "
            "WHERE ExecucaoId=? AND FonteId=? AND RecursoBancoId<>?",
            execucao, a["execucao"], a["fonte"], a["rid"],
        )
        _provar(cur, rid, execucao, a["banco"])
        cur.execute("UPDATE cat.RecursoBancoFonte SET UltimaExecucaoId=? WHERE FonteId=?",
                    execucao, a["fonte"])
        cur.execute("UPDATE cat.RecursoBanco SET EncerradoEm=SYSUTCDATETIME(),"
                    "ExecucaoEncerramentoId=?,MotivoEncerramento='IDENTIDADE_ALTERADA' WHERE RecursoBancoId=?",
                    execucao, a["rid"])
        for tabela, chave, valor in (("BancoDados", "BancoDadosId", a["banco"]),
                                     ("Esquema", "EsquemaId", a["esquema"]),
                                     ("Objeto", "ObjetoId", a["objeto"]),
                                     ("Coluna", "ColunaId", a["coluna"])):
            cur.execute(f"UPDATE cat.{tabela} SET RecursoBancoId=?,UltimaExecucaoId=? WHERE {chave}=?",
                        rid, execucao, valor)
        candidato = int(cur.execute(
            "INSERT clsf.CandidatoPii(ColunaId,PadraoDetectado,CategoriaLgpd,Confianca,"
            "ExecucaoDeteccaoId,RecursoBancoId) OUTPUT INSERTED.CandidatoPiiId "
            "VALUES(?,'email','PESSOAL',90,?,?)", a["coluna"], execucao, rid,
        ).fetchval())
    return {**a, "rid": rid, "execucao": execucao, "candidato": candidato}


def test_recriacao_nao_herda_grant_rejeicao_ou_marcacao(mundo_banco):
    a = mundo_banco[0]
    caminho = f'{BASE}/marcacoes/coluna/{a["coluna"]}'
    with _cliente(usuario(curador(a))) as client:
        assert client.put(caminho, json={"versao_esperada": None, "categoria_lgpd": "PESSOAL",
                                        "recurso_banco_id_esperado": a["rid"]}).status_code == 200
        assert client.post(BASE + "/curadoria/revisar", json={
            "candidato_ids": [a["candidato"]], "decisao": "REJEITADO", "observacao": "regra antiga",
            "recursos_banco_esperados": {str(a["candidato"]): a["rid"]},
        }).status_code == 200
    novo = recriar_banco(a)
    with _cliente(usuario(curador(a))) as client:
        assert client.get(caminho).status_code == 404
        assert client.get(BASE + "/curadoria").json()["total"] == 0
    with _cliente(usuario(curador(novo))) as client:
        estado = client.get(caminho)
        assert estado.status_code == 200, estado.text
        assert estado.json()["recurso_banco_id"] == novo["rid"]
        assert estado.json()["versao_marcacao"] is None
        assert estado.json()["marcacao"]["categoria_lgpd"] is None
        fila = client.get(BASE + "/curadoria").json()
        assert [item["CandidatoPiiId"] for item in fila["itens"]] == [novo["candidato"]]
        assert client.put(caminho, json={"versao_esperada": None, "categoria_lgpd": "SENSIVEL",
                                        "recurso_banco_id_esperado": novo["rid"]}).status_code == 200
    with _cliente(usuario(concessao(1, Perfil.CURADOR_PRIVACIDADE, fonte=a["fonte"]))) as client:
        erro = client.put(caminho, json={"versao_esperada": None, "categoria_lgpd": "PESSOAL",
                                        "recurso_banco_id_esperado": a["rid"]})
        assert erro.status_code == 409, erro.text
    with _connect(TEST_DB) as conn:
        rows = conn.execute("SELECT RecursoBancoId,CategoriaLgpd FROM clsf.MarcacaoCatalogo "
                            "WHERE ColunaId=? ORDER BY RecursoBancoId", a["coluna"]).fetchall()
        assert [tuple(row) for row in rows] == [(a["rid"], "PESSOAL"), (novo["rid"], "SENSIVEL")]
