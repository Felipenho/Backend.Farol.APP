"""Fila sob demanda: recibo duravel por FonteId, sem executar o alvo na API.

Somente fontes sinteticas do banco reservado da suite. A serializacao efetiva
entre workers/replicas pertence aos testes SQL e do scheduler.
"""
from __future__ import annotations

import uuid
from contextlib import closing

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb.main import app

OPERADOR = {"X-Dev-Email": "fila-api@teste", "X-Dev-Papel": "OPERADOR"}


@pytest.fixture
def fontes_da_fila(banco_da_suite):
    sufixo = uuid.uuid4().hex[:12]
    fontes: list[int] = []
    credencial_id = None
    with closing(_connect(TEST_DB)) as conn, closing(conn.cursor()) as cur:
        conn.autocommit = False
        try:
            # Forma estrutural sem segredo: a API apenas enfileira, nunca conecta.
            credencial_id = int(cur.execute(
                "INSERT INTO ctrl.Credencial (NomeCredencial, TipoAutenticacao, OrigemSegredo) "
                "OUTPUT INSERTED.CredencialId VALUES (?, 'IDENTIDADE_FEDERADA', 'NENHUM')",
                f"fila-credencial-{sufixo}",
            ).fetchval())
            for numero in range(5):
                fontes.append(int(cur.execute(
                    "INSERT INTO ctrl.Fonte "
                    "(TipoFonte, NomeFonte, NomeServidor, Ambiente, CredencialId) "
                    "OUTPUT INSERTED.FonteId VALUES ('SQLSERVER', ?, ?, 'DEV', ?)",
                    f"fila-{sufixo}-{numero}", f"fila-{sufixo}-{numero}.invalid,1433",
                    credencial_id,
                ).fetchval()))
            conn.commit()
            yield fontes, cur, conn
        finally:
            conn.rollback()
            for tabela in ("SolicitacaoExecucao", "ExecucaoColeta", "CicloColeta", "Fonte"):
                for fonte_id in fontes:
                    cur.execute(f"DELETE FROM ctrl.{tabela} WHERE FonteId=?", fonte_id)
            if credencial_id is not None:
                cur.execute("DELETE FROM ctrl.Credencial WHERE CredencialId=?", credencial_id)
            conn.commit()


def pedir(cliente, fonte_id):
    return cliente.post(
        "/api/gestao/solicitacoes",
        json={"fonte_id": fonte_id, "dominios": ["CATALOGO"]},
        headers=OPERADOR,
    )


def detalhe(cliente, solicitacao_id):
    resposta = cliente.get(f"/api/gestao/solicitacoes/{solicitacao_id}", headers=OPERADOR)
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def test_api_aceita_um_pendente_enquanto_fonte_tem_trabalho_em_execucao(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    fonte_id = fontes[0]
    ativa_id = int(cur.execute(
        "INSERT INTO ctrl.SolicitacaoExecucao "
        "(FonteId, Dominio, SolicitadoPor, Status, ClaimedBy, HeartbeatEm) "
        "OUTPUT INSERTED.SolicitacaoId "
        "VALUES (?, 'CATALOGO', 'fixture-fila', 'EXECUTANDO', 'fixture-fila', SYSUTCDATETIME())",
        fonte_id,
    ).fetchval())
    execucao_id = int(cur.execute(
        "SET NOCOUNT ON; DECLARE @id BIGINT; "
        "EXEC ctrl.sp_IniciarExecucao @FonteId=?, @Dominio='CATALOGO', "
        "@NomeColetor='fixture-fila', @ExecucaoId=@id OUTPUT; SELECT @id;",
        fonte_id,
    ).fetchval())
    while cur.nextset():
        pass
    conn.commit()

    with TestClient(app) as cliente:
        resposta = pedir(cliente, fonte_id)
        assert resposta.status_code == 201, resposta.text
        corpo = resposta.json()
        assert corpo["ja_pendentes"] == [] and len(corpo["criadas"]) == 1
        pendente_id = corpo["criadas"][0]["solicitacao_id"]
        assert pendente_id != ativa_id
        pendente = detalhe(cliente, pendente_id)
        assert pendente["FonteId"] == fonte_id
        assert pendente["Status"] == "PENDENTE"
        assert pendente["ConsumidaEm"] is None and pendente["ResultadoResumo"] is None
        assert detalhe(cliente, ativa_id)["Status"] == "EXECUTANDO"

        repetida = pedir(cliente, fonte_id)
        assert repetida.status_code == 201, repetida.text
        assert repetida.json() == {"criadas": [], "ja_pendentes": ["CATALOGO"]}
        assert cur.execute(
            "SELECT COUNT(*) FROM ctrl.SolicitacaoExecucao WHERE FonteId=? AND Status='PENDENTE'",
            fonte_id,
        ).fetchval() == 1
        assert cur.execute(
            "SELECT Status FROM ctrl.ExecucaoColeta WHERE ExecucaoId=?", execucao_id,
        ).fetchval() == "EXECUTANDO"


def test_api_deduplica_por_fonte_sem_agrupar_credencial_compartilhada(fontes_da_fila):
    fontes, cur, _conn = fontes_da_fila
    assert cur.execute(
        "SELECT COUNT(DISTINCT CredencialId) FROM ctrl.Fonte WHERE FonteId IN (?,?,?,?,?)",
        *fontes,
    ).fetchval() == 1
    ids = []
    with TestClient(app) as cliente:
        for fonte_id in fontes:
            resposta = pedir(cliente, fonte_id)
            assert resposta.status_code == 201, resposta.text
            corpo = resposta.json()
            assert corpo["ja_pendentes"] == [] and len(corpo["criadas"]) == 1
            criada = corpo["criadas"][0]
            assert criada["dominio"] == "CATALOGO"
            ids.append(criada["solicitacao_id"])
            ficha = detalhe(cliente, ids[-1])
            assert ficha["FonteId"] == fonte_id and ficha["Status"] == "PENDENTE"
    assert len(set(ids)) == 5


@pytest.mark.parametrize("resultado", ["CONCLUIDO: 5 linhas", "FALHOU: falha sintetica", "BLOQUEADO: publicacao recusada"])
def test_detalhe_preserva_id_e_resultado_apos_espera_na_fila(fontes_da_fila, resultado):
    fontes, cur, conn = fontes_da_fila
    with TestClient(app) as cliente:
        resposta = pedir(cliente, fontes[0])
        assert resposta.status_code == 201, resposta.text
        solicitacao_id = resposta.json()["criadas"][0]["solicitacao_id"]
        recebida = detalhe(cliente, solicitacao_id)
        for status in ("PENDENTE", "EXECUTANDO", "CONSUMIDA"):
            terminal = status == "CONSUMIDA"
            cur.execute(
                "UPDATE ctrl.SolicitacaoExecucao SET Status=?, ResultadoResumo=?, "
                "ConsumidaEm=CASE WHEN ?=1 THEN SYSUTCDATETIME() ELSE NULL END "
                "WHERE SolicitacaoId=?",
                status, resultado if terminal else None, int(terminal), solicitacao_id,
            )
            conn.commit()
            ficha = detalhe(cliente, solicitacao_id)
            assert ficha["SolicitacaoId"] == solicitacao_id
            assert ficha["SolicitadoEm"] == recebida["SolicitadoEm"]
            assert ficha["FonteId"] == fontes[0] and ficha["Status"] == status
            assert ficha["ResultadoResumo"] == (resultado if terminal else None)
            assert (ficha["ConsumidaEm"] is not None) is terminal


_CAMPOS_ACOMPANHAMENTO = (
    "CicloId", "ExecucaoId", "StatusExecucao", "FaseExecucao",
    "EncerradoEmExecucao", "EstadoAcompanhamento",
)


def _acompanhar(cliente, solicitacao_id):
    ficha = detalhe(cliente, solicitacao_id)
    resposta = cliente.get("/api/gestao/solicitacoes?limite=200", headers=OPERADOR)
    assert resposta.status_code == 200, resposta.text
    correspondentes = [
        item for item in resposta.json()["itens"]
        if item["SolicitacaoId"] == solicitacao_id
    ]
    assert len(correspondentes) == 1
    for campo in (*_CAMPOS_ACOMPANHAMENTO, "Status", "ResultadoResumo"):
        assert correspondentes[0][campo] == ficha[campo], campo
    return ficha


def _ciclo(cur, fonte_id, status="COLETANDO"):
    return int(cur.execute(
        "INSERT INTO ctrl.CicloColeta (FonteId, Modo, Status, EncerradoEm) "
        "OUTPUT INSERTED.CicloId VALUES (?, 'EVENTUAL', ?, "
        "CASE WHEN ? IN ('CONCLUIDO','PARCIAL','FALHOU','CANCELADO') "
        "THEN SYSUTCDATETIME() END)", fonte_id, status, status,
    ).fetchval())


def _pedido(cur, fonte_id, dominio, ciclo_id=None, status="EXECUTANDO", resumo=None):
    return int(cur.execute(
        "INSERT INTO ctrl.SolicitacaoExecucao "
        "(FonteId, Dominio, CicloId, Status, SolicitadoPor, ResultadoResumo, ConsumidaEm) "
        "OUTPUT INSERTED.SolicitacaoId VALUES (?, ?, ?, ?, 'fixture-fila', ?, "
        "CASE WHEN ?='CONSUMIDA' THEN SYSUTCDATETIME() END)",
        fonte_id, dominio, ciclo_id, status, resumo, status,
    ).fetchval())


def _execucao(cur, fonte_id, dominio, ciclo_id, status="EXECUTANDO"):
    return int(cur.execute(
        "INSERT INTO ctrl.ExecucaoColeta "
        "(FonteId, Dominio, CicloId, Status, Fase, EncerradoEm, NomeColetor) "
        "OUTPUT INSERTED.ExecucaoId VALUES (?, ?, ?, ?, "
        "CASE WHEN ?='EXECUTANDO' THEN 'HARVEST' ELSE 'ENCERRADA' END, "
        "CASE WHEN ?<>'EXECUTANDO' THEN SYSUTCDATETIME() END, 'fixture-fila')",
        fonte_id, dominio, ciclo_id, status, status, status,
    ).fetchval())


def test_acompanhamento_distingue_dois_pedidos_do_ciclo_e_ignora_historico(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    fonte_id = fontes[0]
    anterior = _ciclo(cur, fonte_id, "CONCLUIDO")
    _execucao(cur, fonte_id, "LINHAGEM", anterior, "CONCLUIDO")
    _execucao(cur, fonte_id, "OPERACIONAL", anterior, "CONCLUIDO")
    atual = _ciclo(cur, fonte_id)
    linhagem = _pedido(cur, fonte_id, "LINHAGEM", atual)
    operacional = _pedido(cur, fonte_id, "OPERACIONAL", atual)
    exec_linhagem = _execucao(cur, fonte_id, "LINHAGEM", atual)
    conn.commit()

    with TestClient(app) as cliente:
        ativa = _acompanhar(cliente, linhagem)
        aguardando = _acompanhar(cliente, operacional)
        assert ativa["Status"] == aguardando["Status"] == "EXECUTANDO"
        assert ativa["CicloId"] == aguardando["CicloId"] == atual
        assert ativa["EstadoAcompanhamento"] == "EM_EXECUCAO"
        assert ativa["ExecucaoId"] == exec_linhagem
        assert ativa["StatusExecucao"] == "EXECUTANDO"
        assert ativa["FaseExecucao"] == "HARVEST"
        assert ativa["EncerradoEmExecucao"] is None
        assert aguardando["EstadoAcompanhamento"] == "AGUARDANDO_DOMINIO"
        assert aguardando["ExecucaoId"] is None
        assert aguardando["StatusExecucao"] is None

        cur.execute(
            "UPDATE ctrl.ExecucaoColeta SET Status='PARCIAL', Fase='ENCERRADA', "
            "EncerradoEm=SYSUTCDATETIME() WHERE ExecucaoId=?", exec_linhagem,
        )
        exec_operacional = _execucao(cur, fonte_id, "OPERACIONAL", atual)
        conn.commit()
        encerrada = _acompanhar(cliente, linhagem)
        proxima = _acompanhar(cliente, operacional)
        assert encerrada["EstadoAcompanhamento"] == "DOMINIO_ENCERRADO"
        assert encerrada["StatusExecucao"] == "PARCIAL"
        assert encerrada["EncerradoEmExecucao"] is not None
        assert encerrada["Status"] == "EXECUTANDO"
        assert encerrada["ResultadoResumo"] is None
        assert proxima["EstadoAcompanhamento"] == "EM_EXECUCAO"
        assert proxima["ExecucaoId"] == exec_operacional


def test_legado_e_pendente_nao_inferem_execucao_da_fonte(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    ciclo_id = _ciclo(cur, fontes[0])
    _execucao(cur, fontes[0], "LINHAGEM", ciclo_id)
    legado = _pedido(cur, fontes[0], "LINHAGEM")
    pendente = _pedido(cur, fontes[0], "LINHAGEM", status="PENDENTE")
    conn.commit()
    with TestClient(app) as cliente:
        for solicitacao_id, estado in ((legado, "PREPARANDO"), (pendente, "NA_FILA")):
            ficha = _acompanhar(cliente, solicitacao_id)
            assert ficha["EstadoAcompanhamento"] == estado
            assert all(ficha[campo] is None for campo in _CAMPOS_ACOMPANHAMENTO[:-1])


def test_bootstrap_catalogo_nao_aparece_como_execucao_do_dominio_solicitado(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    ciclo_id = _ciclo(cur, fontes[0])
    _execucao(cur, fontes[0], "CATALOGO", ciclo_id)
    pedido = _pedido(cur, fontes[0], "SEGURANCA", ciclo_id)
    conn.commit()
    with TestClient(app) as cliente:
        ficha = _acompanhar(cliente, pedido)
        assert ficha["EstadoAcompanhamento"] == "AGUARDANDO_DOMINIO"
        assert ficha["ExecucaoId"] is None
        assert ficha["StatusExecucao"] is None


def test_acompanhamento_ambiguo_nao_escolhe_execucao_arbitraria(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    ciclo_id = _ciclo(cur, fontes[0])
    _execucao(cur, fontes[0], "QUALIDADE", ciclo_id, "CONCLUIDO")
    _execucao(cur, fontes[0], "QUALIDADE", ciclo_id)
    pedido = _pedido(cur, fontes[0], "QUALIDADE", ciclo_id)
    conn.commit()
    with TestClient(app) as cliente:
        ficha = _acompanhar(cliente, pedido)
        assert ficha["CicloId"] == ciclo_id
        assert ficha["EstadoAcompanhamento"] == "AMBIGUA"
        assert all(ficha[campo] is None for campo in _CAMPOS_ACOMPANHAMENTO[1:-1])


def test_recibo_abandonado_preserva_veredito_mesmo_com_execucao_concluida(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    ciclo_id = _ciclo(cur, fontes[0], "CONCLUIDO")
    execucao_id = _execucao(cur, fontes[0], "QUALIDADE", ciclo_id, "CONCLUIDO")
    resumo = "ABANDONADA: replica sem batida"
    pedido = _pedido(cur, fontes[0], "QUALIDADE", ciclo_id, "CONSUMIDA", resumo)
    conn.commit()
    with TestClient(app) as cliente:
        ficha = _acompanhar(cliente, pedido)
        assert ficha["EstadoAcompanhamento"] == "FINALIZADA"
        assert ficha["Status"] == "CONSUMIDA"
        assert ficha["ResultadoResumo"] == resumo
        assert ficha["ExecucaoId"] == execucao_id
        assert ficha["StatusExecucao"] == "CONCLUIDO"


def test_ciclo_encerrado_sem_execucao_nao_promete_inicio_do_dominio(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    ciclo_id = _ciclo(cur, fontes[0], "FALHOU")
    pedido = _pedido(cur, fontes[0], "LINHAGEM", ciclo_id)
    conn.commit()
    with TestClient(app) as cliente:
        ficha = _acompanhar(cliente, pedido)
        assert ficha["EstadoAcompanhamento"] == "CICLO_ENCERRADO"
        assert ficha["ExecucaoId"] is None
        assert ficha["Status"] == "EXECUTANDO"
        assert ficha["ResultadoResumo"] is None


def test_acompanhamento_recusa_ciclo_de_outra_fonte(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    ciclo_id = _ciclo(cur, fontes[0])
    _execucao(cur, fontes[0], "LINHAGEM", ciclo_id)
    pedido = _pedido(cur, fontes[1], "LINHAGEM", ciclo_id)
    conn.commit()
    with TestClient(app) as cliente:
        ficha = _acompanhar(cliente, pedido)
        assert ficha["EstadoAcompanhamento"] == "AMBIGUA"
        assert ficha["ExecucaoId"] is None
        assert ficha["StatusExecucao"] is None


@pytest.mark.parametrize("status,estado", [
    ("PENDENTE", "NA_FILA"), ("EXECUTANDO", "PREPARANDO"), ("CONSUMIDA", "FINALIZADA"),
])
def test_acompanhamento_preserva_poll_do_preteste_de_conexao(fontes_da_fila, status, estado):
    _fontes, cur, conn = fontes_da_fila
    resultado = "OK: conexao validada" if status == "CONSUMIDA" else None
    servidor = f"pre-fila-{uuid.uuid4().hex}.invalid,1433"
    pedido = int(cur.execute(
        "INSERT INTO ctrl.SolicitacaoExecucao "
        "(Dominio, ServidorAlvo, Status, SolicitadoPor, ResultadoResumo, ConsumidaEm) "
        "OUTPUT INSERTED.SolicitacaoId VALUES ('TESTE_CONEXAO', ?, ?, 'fixture-fila', ?, "
        "CASE WHEN ?='CONSUMIDA' THEN SYSUTCDATETIME() END)",
        servidor, status, resultado, status,
    ).fetchval())
    conn.commit()
    try:
        with TestClient(app) as cliente:
            ficha = _acompanhar(cliente, pedido)
            assert ficha["Status"] == status
            assert ficha["EstadoAcompanhamento"] == estado
            assert ficha["ResultadoResumo"] == resultado
            assert (ficha["ConsumidaEm"] is not None) is (status == "CONSUMIDA")
            assert ficha["ExecucaoId"] is None
            assert ficha["FonteId"] is None
            assert ficha["ServidorAlvo"] == servidor
    finally:
        cur.execute("DELETE FROM ctrl.SolicitacaoExecucao WHERE SolicitacaoId=?", pedido)
        conn.commit()


def test_fila_pagina_mesmo_recorte_e_preserva_contexto(fontes_da_fila):
    fontes, cur, conn = fontes_da_fila
    cur.execute("UPDATE ctrl.Fonte SET Ambiente='HMG', NomeFonte='Fonte homonima' WHERE FonteId=?", fontes[0])
    cur.execute("UPDATE ctrl.Fonte SET NomeFonte='Fonte homonima' WHERE FonteId=?", fontes[1])
    for fonte_id in fontes[:2]:
        for dominio in ("CATALOGO", "OPERACIONAL"):
            cur.execute(
                "INSERT INTO ctrl.SolicitacaoExecucao (FonteId,Dominio,SolicitadoPor,Status) "
                "VALUES (?,?,'fixture-contexto','CONSUMIDA')", fonte_id, dominio,
            )
    conn.commit()
    with TestClient(app) as cliente:
        base = {"fonte_id": fontes[0], "ambiente": "HMG", "limite": 1}
        primeira = cliente.get("/api/gestao/solicitacoes", params=base, headers=OPERADOR)
        assert primeira.status_code == 200, primeira.text
        primeira = primeira.json()
        segunda = cliente.get("/api/gestao/solicitacoes", params={**base, "pagina": 2}, headers=OPERADOR).json()
        assert primeira["versao_contrato"] == 2
        assert primeira["ambiente_aplicado"] == "HMG"
        assert primeira["fonte_id_aplicada"] == fontes[0]
        assert primeira["total"] == segunda["total"] == 2
        assert primeira["paginas"] == 2 and segunda["pagina"] == 2
        assert primeira["itens"][0]["SolicitacaoId"] != segunda["itens"][0]["SolicitacaoId"]
        linha = primeira["itens"][0]
        assert linha["FonteId"] == fontes[0] and linha["Ambiente"] == "HMG"
        assert linha["NomeFonte"] == "Fonte homonima"
        assert linha["TipoFonte"] == "SQLSERVER" and linha["NomeServidor"].endswith(".invalid,1433")
        vazio = cliente.get("/api/gestao/solicitacoes", params={**base, "fonte_id": fontes[1]}, headers=OPERADOR).json()
        assert vazio["total"] == 0 and vazio["itens"] == []
        ajustada = cliente.get("/api/gestao/solicitacoes", params={**base, "pagina": 99}, headers=OPERADOR).json()
        assert ajustada["pagina"] == 2 and ajustada["pagina_ajustada"] is True


@pytest.mark.parametrize("ambiente", ["", "INEXISTENTE_UX", "HMG%"])
def test_fila_nao_descarta_ambiente_invalido(banco_da_suite, ambiente):
    with TestClient(app) as cliente:
        resposta = cliente.get("/api/gestao/solicitacoes", params={"ambiente": ambiente}, headers=OPERADOR)
        assert resposta.status_code == 422
