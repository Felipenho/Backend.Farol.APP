"""R08: curadoria e CAS manual compartilham locks reais no SQL da suite.

As barreiras pausam a auditoria depois da escrita real; DMVs confirmam a espera
no banco. READUNCOMMITTED aparece somente no observador do teste, para provar
que candidatos ainda nao foram alterados enquanto a coluna esta bloqueada.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from threading import Event

os.environ.setdefault("GOVWEB_AUTH_MODE", "dev")

import pyodbc
import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb import auditoria, rotas_curadoria
from govweb.main import app

cliente = TestClient(app, raise_server_exceptions=False)


def _headers(email):
    return {"X-Dev-Email": email, "X-Dev-Papel": "ADMIN"}


@pytest.fixture
def mundo(banco_da_suite):
    prefixo = f"r08-{uuid.uuid4().hex[:12]}"
    with closing(_connect(TEST_DB)) as conn:
        cur = conn.cursor()
        # Alvos exclusivos, sob uma cadeia publicada. O banco inteiro e
        # descartavel; nunca apagamos versoes ledger para limpar a fixture.
        esquema = cur.execute(
            "SELECT TOP (1) obj.EsquemaId FROM pub.vCatalogoDados pub "
            "JOIN cat.Objeto obj ON obj.ObjetoId=pub.ObjetoId ORDER BY pub.ObjetoId"
        ).fetchval()
        origem = cur.execute(
            "SELECT COALESCE(MAX(ObjetoIdOrigem),0)+1 FROM cat.Objeto WHERE EsquemaId=?", esquema,
        ).fetchval()
        objeto = cur.execute(
            "INSERT cat.Objeto (EsquemaId,ObjetoIdOrigem,NomeObjeto,TipoObjeto,"
            "HashLinha,PrimeiraExecucaoId,UltimaExecucaoId) "
            "OUTPUT INSERTED.ObjetoId VALUES (?,?,?,'U',CONVERT(BINARY(32),1),1,1)",
            esquema, origem, prefixo,
        ).fetchval()
        colunas, candidatos = [], []
        for ordinal in (1, 2):
            coluna = cur.execute(
                "INSERT cat.Coluna (ObjetoId,NomeColuna,PosicaoOrdinal,TipoDado,"
                "HashLinha,PrimeiraExecucaoId,UltimaExecucaoId) "
                "OUTPUT INSERTED.ColunaId VALUES (?,?,?,'varchar',CONVERT(BINARY(32),1),1,1)",
                objeto, f"atributo_{ordinal}", ordinal,
            ).fetchval()
            colunas.append(int(coluna))
            por_coluna = []
            for categoria in ("PESSOAL", "SENSIVEL"):
                candidato = cur.execute(
                    "INSERT clsf.CandidatoPii (ColunaId,PadraoDetectado,CategoriaLgpd,"
                    "Confianca,ExecucaoDeteccaoId) OUTPUT INSERTED.CandidatoPiiId "
                    "VALUES (?,?,?,90,1)", coluna, f"r08_{categoria}", categoria,
                ).fetchval()
                por_coluna.append(int(candidato))
            candidatos.append(por_coluna)
    return {"colunas": colunas, "candidatos": candidatos, "prefixo": prefixo,
            "a": prefixo + "-a@teste", "b": prefixo + "-b@teste"}


def _revisar(ids, email, decisao="CONFIRMADO"):
    if decisao == "REABRIR":
        return cliente.post(
            "/api/lgpd/curadoria/reabrir", headers=_headers(email),
            json={"candidato_ids": ids, "motivo": "reabertura coordenada R08"},
        )
    return cliente.post(
        "/api/lgpd/curadoria/revisar", headers=_headers(email),
        json={"candidato_ids": ids, "decisao": decisao, "observacao": "revisao R08"},
    )


def _estado(coluna, email):
    resposta = cliente.get(f"/api/lgpd/marcacoes/coluna/{coluna}", headers=_headers(email))
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def _marcar(colunas, versoes, email, *, lote=False, **dados):
    if lote:
        return cliente.post(
            "/api/lgpd/marcacoes/lote", headers=_headers(email),
            json={"coluna_ids": list(reversed(colunas)),
                  "versoes_esperadas": {str(c): versoes[c] for c in colunas}, **dados},
        )
    coluna = colunas[0]
    return cliente.put(
        f"/api/lgpd/marcacoes/coluna/{coluna}", headers=_headers(email),
        json={"versao_esperada": versoes[coluna], **dados},
    )


def _bloquear(conn, coluna):
    # A fixture e legado NULL: trave a chave composta exata, nao o intervalo
    # de todas as geracoes (que tambem protege a fronteira da proxima coluna).
    conn.autocommit = False
    cur = conn.cursor()
    spid = int(cur.execute("SELECT @@SPID").fetchval())
    cur.execute(
        "SELECT MarcacaoId FROM clsf.MarcacaoCatalogo "
        "WITH (UPDLOCK,HOLDLOCK,INDEX(UX_clsf_Marcacao_Coluna)) "
        "WHERE ColunaId=? AND ColunaId IS NOT NULL AND RecursoBancoId IS NULL", coluna,
    ).fetchall()
    return spid


def _esperar_bloqueio(conn, bloqueador, futuro):
    limite = time.monotonic() + 10
    intervalo = Event()
    while time.monotonic() < limite:
        row = conn.cursor().execute(
            "SELECT session_id FROM sys.dm_exec_requests "
            "WHERE blocking_session_id=? AND database_id=DB_ID() "
            "AND wait_type LIKE 'LCK_M_%'", bloqueador,
        ).fetchone()
        if row is not None:
            return int(row.session_id)
        if futuro.done():
            resposta = futuro.result()
            pytest.fail(f"operacao terminou sem aguardar a coluna: {resposta.status_code} {resposta.text}")
        intervalo.wait(0.02)
    pytest.fail("SQL nao registrou espera pelo lock da coluna")


def _status_sujos(conn, ids):
    return [
        row.StatusRevisao for row in conn.cursor().execute(
            "SELECT StatusRevisao FROM clsf.CandidatoPii WITH (READUNCOMMITTED) "
            f"WHERE CandidatoPiiId IN ({','.join('?' for _ in ids)}) ORDER BY CandidatoPiiId", *ids,
        ).fetchall()
    ]


def _pausar_auditoria(monkeypatch, email, acao):
    chegou, liberar, sessao = Event(), Event(), {}
    real = auditoria.registrar

    def controlada(*args, **kwargs):
        real(*args, **kwargs)
        if args[0].email == email and args[1] == acao:
            sessao["spid"] = int(kwargs["cur"].execute("SELECT @@SPID").fetchval())
            chegou.set()
            assert liberar.wait(20), "coordenador nao liberou a auditoria R08"

    monkeypatch.setattr(auditoria, "registrar", controlada)
    return chegou, liberar, sessao


def _auditorias(conn, mundo):
    return [(row.Acao, json.loads(row.DadosDepois)) for row in conn.cursor().execute(
        "SELECT Acao,DadosDepois FROM web.AuditoriaAcao WHERE Usuario LIKE ? ORDER BY AcaoId",
        mundo["prefixo"] + "%",
    ).fetchall()]


def _foto(conn, mundo):
    a, b = mundo["colunas"]
    cur = conn.cursor()
    candidatos = [tuple(row) for row in cur.execute(
        "SELECT * FROM clsf.CandidatoPii WHERE ColunaId IN (?,?) ORDER BY CandidatoPiiId", a, b,
    ).fetchall()]
    marcacoes = [tuple(row) for row in cur.execute(
        "SELECT MarcacaoId,ColunaId,CategoriaLgpd,BaseLegal,Observacoes,AtualizadoPor,"
        "ledger_start_transaction_id,ledger_start_sequence_number,ValidoDe,ValidoAte "
        "FROM clsf.MarcacaoCatalogo WHERE ColunaId IN (?,?) ORDER BY ColunaId", a, b,
    ).fetchall()]
    historico = int(cur.execute(
        "SELECT COUNT(*) FROM clsf.MarcacaoCatalogo_Historico WHERE ColunaId IN (?,?)", a, b,
    ).fetchval())
    return candidatos, marcacoes, historico, _auditorias(conn, mundo)


@pytest.mark.parametrize("existente", [False, True], ids=["ausencia", "linha"])
@pytest.mark.parametrize("decisao", ["CONFIRMADO", "REJEITADO", "REABRIR"])
def test_coluna_e_bloqueada_antes_de_alterar_candidatos(mundo, decisao, existente):
    coluna, candidato = mundo["colunas"][0], mundo["candidatos"][0][0]
    status_antes = "CONFIRMADO" if decisao == "REABRIR" else "PENDENTE"
    with closing(_connect(TEST_DB)) as observador, closing(_connect(TEST_DB)) as bloqueador:
        cur = observador.cursor()
        if existente:
            cur.execute(
                "INSERT clsf.MarcacaoCatalogo (ColunaId,Observacoes) VALUES (?,'anotacao anterior')",
                coluna,
            )
        if decisao == "REABRIR":
            cur.execute("UPDATE clsf.CandidatoPii SET StatusRevisao='CONFIRMADO' WHERE CandidatoPiiId=?",
                        candidato)
        spid = _bloquear(bloqueador, coluna)
        with ThreadPoolExecutor(max_workers=1) as executor:
            futuro = executor.submit(_revisar, [candidato], mundo["a"], decisao)
            try:
                _esperar_bloqueio(observador, spid, futuro)
                assert _status_sujos(observador, [candidato]) == [status_antes]
            finally:
                bloqueador.rollback()
            resposta = futuro.result(timeout=10)
        assert resposta.status_code == 200, resposta.text
        esperado = "PENDENTE" if decisao == "REABRIR" else decisao
        assert _status_sujos(observador, [candidato]) == [esperado]
        assert len(_auditorias(observador, mundo)) == 1


def test_candidatos_distintos_da_mesma_coluna_confirmam_sem_disputar_insert(mundo, monkeypatch):
    coluna = mundo["colunas"][0]
    pessoal, sensivel = mundo["candidatos"][0]
    chegou, liberar, sessao = _pausar_auditoria(
        monkeypatch, mundo["a"], "REVISAR_PII_CONFIRMADO",
    )
    with closing(_connect(TEST_DB)) as observador, ThreadPoolExecutor(max_workers=2) as executor:
        primeiro = executor.submit(_revisar, [pessoal], mundo["a"])
        try:
            assert chegou.wait(10)
            segundo = executor.submit(_revisar, [sensivel], mundo["b"])
            _esperar_bloqueio(observador, sessao["spid"], segundo)
            assert _status_sujos(observador, [sensivel]) == ["PENDENTE"]
        finally:
            liberar.set()
        respostas = [primeiro.result(timeout=10), segundo.result(timeout=10)]
        assert [r.status_code for r in respostas] == [200, 200], [r.text for r in respostas]
        assert [r.json()["revisados"] for r in respostas] == [1, 1]
        assert [r.json()["marcadas_auto"] for r in respostas] == [1, 0]
        estado = _estado(coluna, mundo["a"])
        assert estado["marcacao"]["categoria_lgpd"] == "PESSOAL"  # primeira categoria prevalece
        assert _foto(observador, mundo)[2] == 0  # segunda confirmacao nao fabrica versao
        auditorias = _auditorias(observador, mundo)
        assert len(auditorias) == 2
        assert [a[1]["candidato_ids"] for a in auditorias] == [[pessoal], [sensivel]]
        assert [a[1]["marcadas_auto"] for a in auditorias] == [1, 0]
        repetida = _revisar([pessoal], mundo["b"])
        assert repetida.status_code == 200 and repetida.json()["ignorados"] == 1
        assert _estado(coluna, mundo["a"])["versao_marcacao"] == estado["versao_marcacao"]
        assert _foto(observador, mundo)[2] == 0


@pytest.mark.parametrize("lote", [False, True], ids=["individual", "lote"])
def test_manual_primeiro_preserva_categoria_e_campos_ricos(mundo, monkeypatch, lote):
    colunas = mundo["colunas"] if lote else mundo["colunas"][:1]
    ids = [mundo["candidatos"][i][1] for i in range(len(colunas))]
    chegou, liberar, sessao = _pausar_auditoria(
        monkeypatch, mundo["a"], "MARCAR_LOTE" if lote else "MARCAR_COLUNA",
    )
    with closing(_connect(TEST_DB)) as observador, ThreadPoolExecutor(max_workers=2) as executor:
        manual = executor.submit(
            _marcar, colunas, dict.fromkeys(colunas), mundo["a"], lote=lote,
            categoria_lgpd="NAO_PESSOAL", base_legal="Legitimo interesse",
            observacoes="decisao manual anterior", politica_retencao="5 anos",
        )
        try:
            assert chegou.wait(10)
            revisao = executor.submit(_revisar, list(reversed(ids)), mundo["b"])
            _esperar_bloqueio(observador, sessao["spid"], revisao)
            assert _status_sujos(observador, ids) == ["PENDENTE"] * len(ids)
        finally:
            liberar.set()
        assert manual.result(timeout=10).status_code == 200
        resposta = revisao.result(timeout=10)
        assert resposta.status_code == 200, resposta.text
        assert resposta.json()["marcadas_auto"] == 0
        for coluna in colunas:
            estado = _estado(coluna, mundo["a"])["marcacao"]
            assert estado["categoria_lgpd"] == "NAO_PESSOAL"
            assert estado["base_legal"] == "Legitimo interesse"
            assert estado["politica_retencao"] == "5 anos"
            assert estado["observacoes"] == "decisao manual anterior"
        assert _foto(observador, mundo)[2] == 0
        assert len(_auditorias(observador, mundo)) == 2


@pytest.mark.parametrize("lote", [False, True], ids=["individual", "lote"])
def test_confirmacao_primeiro_invalida_cas_e_reverte_lote_manual(mundo, monkeypatch, lote):
    colunas = mundo["colunas"] if lote else mundo["colunas"][:1]
    # Com linhas existentes, o lote chega a editar a primeira coluna antes de
    # aguardar a segunda. O 409 precisa desfazer inclusive essa primeira versao.
    with closing(_connect(TEST_DB)) as observador:
        for coluna in colunas:
            observador.cursor().execute(
                "INSERT clsf.MarcacaoCatalogo (ColunaId,Observacoes) VALUES (?,'base anterior')",
                coluna,
            )
        estados = {c: _estado(c, mundo["a"]) for c in colunas}
        foto_antes = _foto(observador, mundo)
        indice = 1 if lote else 0
        alvo = colunas[-1]
        candidato = mundo["candidatos"][indice][0]
        chegou, liberar, sessao = _pausar_auditoria(
            monkeypatch, mundo["a"], "REVISAR_PII_CONFIRMADO",
        )
        with ThreadPoolExecutor(max_workers=2) as executor:
            revisao = executor.submit(_revisar, [candidato], mundo["a"])
            try:
                assert chegou.wait(10)
                manual = executor.submit(
                    _marcar, colunas, {c: estados[c]["versao_marcacao"] for c in colunas},
                    mundo["b"], lote=lote, categoria_lgpd="NAO_PESSOAL",
                    observacoes="patch que deve ser revertido",
                )
                _esperar_bloqueio(observador, sessao["spid"], manual)
            finally:
                liberar.set()
            assert revisao.result(timeout=10).status_code == 200
            resposta = manual.result(timeout=10)
        assert resposta.status_code == 409, resposta.text
        assert _estado(alvo, mundo["a"])["marcacao"]["categoria_lgpd"] == "PESSOAL"
        if lote:
            assert _estado(colunas[0], mundo["a"]) == estados[colunas[0]]
            assert _foto(observador, mundo)[1][0] == foto_antes[1][0]
        assert _foto(observador, mundo)[2] == foto_antes[2] + 1
        assert [a[0] for a in _auditorias(observador, mundo)] == ["REVISAR_PII_CONFIRMADO"]


def test_revisao_ordena_colunas_antes_de_processar_lote_invertido(mundo):
    baixa, alta = mundo["colunas"]
    ids = [mundo["candidatos"][1][0], mundo["candidatos"][0][0]]
    with closing(_connect(TEST_DB)) as observador, closing(_connect(TEST_DB)) as bloqueador:
        for coluna in (baixa, alta):
            observador.cursor().execute(
                "INSERT clsf.MarcacaoCatalogo (ColunaId,Observacoes) VALUES (?,'anterior')", coluna,
            )
        versao_alta = _estado(alta, mundo["a"])["versao_marcacao"]
        spid = _bloquear(bloqueador, baixa)
        with ThreadPoolExecutor(max_workers=2) as executor:
            revisao = executor.submit(_revisar, ids, mundo["a"])
            try:
                _esperar_bloqueio(observador, spid, revisao)
                assert _status_sujos(observador, ids) == ["PENDENTE", "PENDENTE"]
                # Se a revisao travasse a coluna alta antes da baixa, esta
                # escrita ficaria bloqueada: a ordem do JSON nao pode governar locks.
                manual = executor.submit(
                    _marcar, [alta], {alta: versao_alta}, mundo["b"],
                    observacoes="alta editada enquanto baixa aguarda",
                )
                resposta_manual = manual.result(timeout=10)
                assert resposta_manual.status_code == 200, resposta_manual.text
            finally:
                bloqueador.rollback()
            resposta = revisao.result(timeout=10)
        assert resposta.status_code == 200 and resposta.json()["marcadas_auto"] == 2
        assert _status_sujos(observador, ids) == ["CONFIRMADO", "CONFIRMADO"]
        assert _estado(alta, mundo["a"])["marcacao"]["observacoes"] == (
            "alta editada enquanto baixa aguarda"
        )
        assert len(_auditorias(observador, mundo)) == 2
        assert _foto(observador, mundo)[2] == 3
        assert [a[0] for a in _auditorias(observador, mundo)] == [
            "MARCAR_COLUNA", "REVISAR_PII_CONFIRMADO",
        ]


@pytest.mark.parametrize("decisao", ["CONFIRMADO", "REABRIR"])
def test_falha_de_auditoria_reverte_candidatos_ledger_e_locks(mundo, monkeypatch, decisao):
    coluna, candidato = mundo["colunas"][0], mundo["candidatos"][0][0]
    real = auditoria.registrar

    def falhar_depois_do_insert(*args, **kwargs):
        real(*args, **kwargs)
        raise RuntimeError("falha controlada da auditoria R08")

    with closing(_connect(TEST_DB)) as observador:
        cur = observador.cursor()
        cur.execute(
            "INSERT clsf.MarcacaoCatalogo (ColunaId,Observacoes) VALUES (?,'historico preservado')",
            coluna,
        )
        # Produzir tambem uma versao historica real antes da tentativa falha.
        cur.execute(
            "UPDATE clsf.MarcacaoCatalogo SET Observacoes='estado anterior' WHERE ColunaId=?", coluna,
        )
        if decisao == "REABRIR":
            cur.execute("UPDATE clsf.CandidatoPii SET StatusRevisao='CONFIRMADO' WHERE CandidatoPiiId=?",
                        candidato)
        antes = _foto(observador, mundo)
        assert antes[2] == 1
        monkeypatch.setattr(auditoria, "registrar", falhar_depois_do_insert)
        falhou = _revisar([candidato], mundo["a"], decisao)
        assert falhou.status_code == 500
        assert _foto(observador, mundo) == antes
        monkeypatch.setattr(auditoria, "registrar", real)
        repetida = _revisar([candidato], mundo["a"], decisao)
        assert repetida.status_code == 200, repetida.text
        assert len(_auditorias(observador, mundo)) == 1


@pytest.mark.parametrize("rollback_confirma", [True, False], ids=["limite-duas", "rollback-sem-ack"])
def test_retry_temporal_exige_rollback_confirmado_e_tem_limite(mundo, monkeypatch, rollback_confirma):
    transacao_real = rotas_curadoria.transacao
    conexoes, tentativas = [], []
    coluna, candidato = mundo["colunas"][0], mundo["candidatos"][0][0]

    class RollbackSemAck:
        autocommit = False

        def rollback(self):
            raise pyodbc.OperationalError("08S01", "rollback sem ACK injetado R08")

    class CursorComErroTemporal:
        def __init__(self, cur):
            self.cur = cur
            self.connection = cur.connection if rollback_confirma else RollbackSemAck()

        def __getattr__(self, nome):
            return getattr(self.cur, nome)

        def execute(self, sql, *params):
            self.cur.execute(sql, *params)
            if "EXEC clsf.sp_RevisarCandidatosPii" in sql:
                # Mutacao SQL REAL antes do erro injetado. Cada nova tentativa
                # precisa encontrar candidato pendente e reverter a versao ledger.
                tentativas.append(self.cur.fetchone().Revisados)
                while self.cur.nextset():
                    pass
                raise pyodbc.ProgrammingError("42000", "conflito temporal injetado (13535)")
            return self

    @contextmanager
    def transacao_com_falha():
        with transacao_real() as cur:
            conexoes.append(cur.connection)
            yield CursorComErroTemporal(cur)

    monkeypatch.setattr(rotas_curadoria, "transacao", transacao_com_falha)
    with closing(_connect(TEST_DB)) as observador:
        observador.cursor().execute(
            "INSERT clsf.MarcacaoCatalogo (ColunaId,Observacoes) VALUES (?,'base anterior')", coluna,
        )
        antes = _foto(observador, mundo)
        resposta = _revisar([candidato], mundo["a"])
        assert resposta.status_code == (503 if rollback_confirma else 500), resposta.text
        assert tentativas == ([1, 1] if rollback_confirma else [1])
        assert _foto(observador, mundo) == antes
        if rollback_confirma:
            assert conexoes[0] is not conexoes[1]
            assert resposta.headers["Retry-After"] == "1"


@pytest.mark.parametrize("etapa", ["auditoria", "commit"])
def test_codigo_temporal_fora_do_exec_nao_dispara_retry(mundo, monkeypatch, etapa):
    chamadas = []
    coluna, candidato = mundo["colunas"][0], mundo["candidatos"][0][0]
    transacao_real, auditoria_real = rotas_curadoria.transacao, auditoria.registrar

    @contextmanager
    def observar_transacao():
        chamadas.append("transacao")
        with transacao_real() as cur:
            yield cur
        if etapa == "commit":
            # ACK simulado depois do COMMIT real: nunca repetir a operacao.
            raise pyodbc.ProgrammingError("42000", "falha fora do EXEC (13535)")

    def auditoria_com_erro(*args, **kwargs):
        auditoria_real(*args, **kwargs)
        raise pyodbc.ProgrammingError("42000", "falha fora do EXEC (13535)")

    monkeypatch.setattr(rotas_curadoria, "transacao", observar_transacao)
    if etapa == "auditoria":
        monkeypatch.setattr(auditoria, "registrar", auditoria_com_erro)
    with closing(_connect(TEST_DB)) as observador:
        observador.cursor().execute(
            "INSERT clsf.MarcacaoCatalogo (ColunaId,Observacoes) VALUES (?,'base anterior')", coluna,
        )
        antes = _foto(observador, mundo)
        resposta = _revisar([candidato], mundo["a"])
        assert resposta.status_code == 500
        assert chamadas == ["transacao"]
        if etapa == "auditoria":
            assert _foto(observador, mundo) == antes
        else:
            assert _status_sujos(observador, [candidato]) == ["CONFIRMADO"]
            assert _foto(observador, mundo)[2] == antes[2] + 1
            assert len(_auditorias(observador, mundo)) == 1
