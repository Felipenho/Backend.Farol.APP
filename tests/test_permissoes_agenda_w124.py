"""Permissoes efetivas da identidade web para Agenda e Janela (ADR-0031)."""

from __future__ import annotations

import uuid

import pyodbc
import pytest
from conftest import (
    GOVWEB_LOGIN,
    GOVWEB_PASSWORD,
    SERVER,
    SQL_DIR,
    TEST_DB,
    _batches,
    _connect,
)

_UPDATE_AGENDA = {
    "AtualizadoEm",
    "AtualizadoPor",
    "EstaAtiva",
    "JanelaId",
    "Observacao",
}
_UPDATE_JANELA = {
    "Ativo",
    "AtualizadoEm",
    "AtualizadoPor",
    "Descricao",
    "ExpressaoCron",
    "FusoHorario",
    "Nome",
}


def _connect_como_web() -> pyodbc.Connection:
    return pyodbc.connect(
        "DRIVER={ODBC Driver 18 for SQL Server};"
        f"SERVER={SERVER};DATABASE={TEST_DB};UID={GOVWEB_LOGIN};PWD={GOVWEB_PASSWORD};"
        "Encrypt=yes;TrustServerCertificate=yes;",
        autocommit=True,
    )


def _assinatura_update(cur) -> set[tuple[str, str, int, str | None]]:
    assinatura = {
        (str(row.Objeto), str(row.Estado), int(row.minor_id), row.Coluna)
        for row in cur.execute(
            """
            SELECT Objeto=OBJECT_NAME(p.major_id), Estado=p.state_desc,
                   p.minor_id, Coluna=COL_NAME(p.major_id, NULLIF(p.minor_id, 0))
            FROM sys.database_permissions AS p
            WHERE p.grantee_principal_id=DATABASE_PRINCIPAL_ID(?)
              AND p.class=1 AND p.permission_name='UPDATE'
              AND p.major_id IN (OBJECT_ID('ctrl.Agenda'), OBJECT_ID('ctrl.Janela'))
            """,
            GOVWEB_LOGIN,
        ).fetchall()
    }
    while cur.nextset():
        pass
    return assinatura


def _aplicar_seguranca_webui() -> None:
    script = (
        (SQL_DIR / "32-seguranca-webui.sql")
        .read_text(encoding="utf-8")
        .replace("DataGovernance", TEST_DB)
        .replace("$(GOVWEB_LOGIN)", GOVWEB_LOGIN)
        .replace("$(GOVWEB_PASSWORD)", GOVWEB_PASSWORD)
    )
    conn = _connect("master")
    try:
        cur = conn.cursor()
        for lote in _batches(script):
            cur.execute(lote)
            while cur.nextset():
                pass
    finally:
        conn.close()


def test_redeploy_remove_grant_legado_e_e_idempotente():
    admin = _connect(TEST_DB)
    try:
        cur = admin.cursor()
        inicial = _assinatura_update(cur)
        cur.execute(
            "DECLARE @Usuario SYSNAME=?; "
            "DECLARE @Sql NVARCHAR(MAX)="
            "N'GRANT UPDATE ON OBJECT::ctrl.Agenda TO ' + QUOTENAME(@Usuario) + "
            "N'; GRANT UPDATE ON OBJECT::ctrl.Janela TO ' + QUOTENAME(@Usuario) + N';'; "
            "EXEC sys.sp_executesql @Sql;",
            GOVWEB_LOGIN,
        )
        while cur.nextset():
            pass
        assert any(minor_id == 0 for _, _, minor_id, _ in _assinatura_update(cur))

        _aplicar_seguranca_webui()
        depois_da_migracao = _assinatura_update(cur)
        _aplicar_seguranca_webui()
        depois_do_redeploy = _assinatura_update(cur)
    finally:
        admin.close()

    esperado = {
        ("Agenda", "GRANT", coluna) for coluna in _UPDATE_AGENDA
    } | {
        ("Janela", "GRANT", coluna) for coluna in _UPDATE_JANELA
    }
    for assinatura in (inicial, depois_da_migracao, depois_do_redeploy):
        assert {(objeto, estado, coluna) for objeto, estado, _, coluna in assinatura} == esperado
        assert all(minor_id > 0 for _, _, minor_id, _ in assinatura)
    assert depois_da_migracao == depois_do_redeploy


@pytest.mark.parametrize(
    ("objeto", "permitidas", "negadas"),
    (
        (
            "ctrl.Agenda",
            _UPDATE_AGENDA,
            {"AgendaId", "FonteId", "Dominio", "UltimaExecucaoEm", "VersaoConfiguracao"},
        ),
        (
            "ctrl.Janela",
            _UPDATE_JANELA,
            {"JanelaId", "CriadoEm", "VersaoJanela"},
        ),
    ),
)
def test_identidade_web_enxerga_somente_colunas_editaveis(objeto, permitidas, negadas):
    web = _connect_como_web()
    try:
        cur = web.cursor()
        assert cur.execute(
            "SELECT HAS_PERMS_BY_NAME(?, 'OBJECT', 'SELECT')", objeto,
        ).fetchval() == 1
        assert cur.execute(
            "SELECT HAS_PERMS_BY_NAME(?, 'OBJECT', 'INSERT')", objeto,
        ).fetchval() == 1
        for coluna in permitidas:
            assert cur.execute(
                "SELECT HAS_PERMS_BY_NAME(?, 'OBJECT', 'UPDATE', ?, 'COLUMN')",
                objeto,
                coluna,
            ).fetchval() == 1
        for coluna in negadas:
            assert cur.execute(
                "SELECT HAS_PERMS_BY_NAME(?, 'OBJECT', 'UPDATE', ?, 'COLUMN')",
                objeto,
                coluna,
            ).fetchval() == 0
    finally:
        web.close()


def test_identidade_web_cria_e_edita_sem_tocar_identidade_cursor_ou_versoes():
    sufixo = uuid.uuid4().hex[:8]
    admin = _connect(TEST_DB)
    web = _connect_como_web()
    fonte_id = int(admin.cursor().execute(
        "INSERT INTO ctrl.Fonte (TipoFonte,NomeFonte,NomeServidor,Ambiente) "
        "OUTPUT INSERTED.FonteId VALUES ('SQLSERVER',?,?, 'DEV')",
        f"w124-web-{sufixo}",
        f"w124-web-{sufixo}.invalid,1433",
    ).fetchval())
    janela_a = janela_b = agenda_id = None
    try:
        cur = web.cursor()
        janela_a = int(cur.execute(
            "SET NOCOUNT ON; "
            "INSERT INTO ctrl.Janela "
            "(Nome,ExpressaoCron,FusoHorario,Descricao,Ativo,AtualizadoPor,AtualizadoEm) "
            "VALUES (?, '0 * * * *', 'UTC', N'antes', 1, N'suite', SYSUTCDATETIME()); "
            "SELECT CONVERT(INT,SCOPE_IDENTITY());",
            f"w124-web-a-{sufixo}",
        ).fetchval())
        janela_b = int(cur.execute(
            "SET NOCOUNT ON; "
            "INSERT INTO ctrl.Janela "
            "(Nome,ExpressaoCron,FusoHorario,Descricao,Ativo,AtualizadoPor,AtualizadoEm) "
            "VALUES (?, '15 * * * *', 'UTC', N'apoio', 1, N'suite', SYSUTCDATETIME()); "
            "SELECT CONVERT(INT,SCOPE_IDENTITY());",
            f"w124-web-b-{sufixo}",
        ).fetchval())
        agenda_id = int(cur.execute(
            "SET NOCOUNT ON; "
            "DECLARE @NovaAgenda TABLE (AgendaId INT NOT NULL); "
            "INSERT INTO ctrl.Agenda "
            "(FonteId,Dominio,JanelaId,EstaAtiva,Observacao,AtualizadoPor) "
            "OUTPUT INSERTED.AgendaId INTO @NovaAgenda (AgendaId) "
            "VALUES (?, 'QUALIDADE', ?, 1, N'antes', N'suite'); "
            "SELECT AgendaId FROM @NovaAgenda;",
            fonte_id,
            janela_a,
        ).fetchval())

        cur.execute(
            "UPDATE ctrl.Agenda SET JanelaId=?, EstaAtiva=0, Observacao=N'depois', "
            "AtualizadoPor=N'suite-2', AtualizadoEm=SYSUTCDATETIME() WHERE AgendaId=?",
            janela_b,
            agenda_id,
        )
        cur.execute(
            "UPDATE ctrl.Janela SET Nome=?, ExpressaoCron='30 * * * *', "
            "FusoHorario='UTC', Descricao=N'depois', Ativo=0, "
            "AtualizadoPor=N'suite-2', AtualizadoEm=SYSUTCDATETIME() WHERE JanelaId=?",
            f"w124-web-a2-{sufixo}",
            janela_a,
        )

        linha = admin.cursor().execute(
            "SELECT FonteId,Dominio,JanelaId,EstaAtiva,Observacao,VersaoConfiguracao "
            "FROM ctrl.Agenda WHERE AgendaId=?",
            agenda_id,
        ).fetchone()
        assert (
            linha.FonteId,
            linha.Dominio,
            linha.JanelaId,
            bool(linha.EstaAtiva),
            linha.Observacao,
        ) == (fonte_id, "QUALIDADE", janela_b, False, "depois")
        assert int(linha.VersaoConfiguracao) == 2

        for sql in (
            "UPDATE ctrl.Agenda SET FonteId=FonteId WHERE AgendaId=?",
            "UPDATE ctrl.Agenda SET Dominio=Dominio WHERE AgendaId=?",
            "UPDATE ctrl.Agenda SET UltimaExecucaoEm=UltimaExecucaoEm WHERE AgendaId=?",
            "UPDATE ctrl.Agenda SET VersaoConfiguracao=VersaoConfiguracao WHERE AgendaId=?",
        ):
            with pytest.raises(pyodbc.ProgrammingError):
                web.cursor().execute(sql, agenda_id)
    finally:
        web.close()
        limpeza = admin.cursor()
        # A insercao pode ter sido confirmada mesmo se um driver nao avancar ate
        # o result set do SELECT; a limpeza nao depende do id capturado.
        limpeza.execute("DELETE FROM ctrl.Agenda WHERE FonteId=?", fonte_id)
        if agenda_id is not None:
            limpeza.execute("DELETE FROM ctrl.Agenda WHERE AgendaId=?", agenda_id)
        for janela_id in (janela_a, janela_b):
            if janela_id is not None:
                limpeza.execute("DELETE FROM ctrl.Janela WHERE JanelaId=?", janela_id)
        limpeza.execute("DELETE FROM ctrl.Fonte WHERE FonteId=?", fonte_id)
        admin.close()
