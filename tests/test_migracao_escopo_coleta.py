"""SQL35 deve ser reaplicavel e conservar a CHECK validada em falhas de upgrade."""

import json
from uuid import uuid4

import conftest
import pyodbc
import pytest


def _script():
    return (conftest.SQL_DIR / "35-escopo-coleta.sql").read_text(encoding="utf-8").replace(
        "USE [DataGovernance];", f"USE [{conftest.TEST_DB}];",
    )


def _aplicar(cur, script):
    for lote in conftest._batches(script):
        cur.execute(lote)
        while cur.nextset():
            pass


def _restricao(cur):
    row = cur.execute(
        "SELECT is_disabled,is_not_trusted FROM sys.check_constraints "
        "WHERE parent_object_id=OBJECT_ID('ctrl.FonteEscopoColeta') "
        "AND name='CK_FonteEscopoColeta_Valido'",
    ).fetchone()
    return tuple(row) if row else None


def _estado_funcao(cur):
    ident, definicao = cur.execute(
        "SELECT OBJECT_ID('ctrl.fn_EscopoColetaValido'),"
        "OBJECT_DEFINITION(OBJECT_ID('ctrl.fn_EscopoColetaValido'))",
    ).fetchone()
    permissoes = [tuple(r) for r in cur.execute(
        "SELECT grantee_principal_id,grantor_principal_id,permission_name,state "
        "FROM sys.database_permissions WHERE class=1 AND major_id=? "
        "ORDER BY grantee_principal_id,grantor_principal_id,permission_name,state", ident,
    ).fetchall()]
    return ident, definicao, permissoes


@pytest.fixture
def escopo_migracao(banco_da_suite):
    nome = "sql35-" + uuid4().hex
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        fonte = cur.execute(
            "INSERT ctrl.Fonte(TipoFonte,NomeFonte,NomeServidor,Ambiente) "
            "OUTPUT INSERTED.FonteId VALUES('SQLSERVER',?,?,'DEV')",
            nome, nome + ".invalid,1433",
        ).fetchval()
        bancos = json.dumps(["BancoA", "bancoa", "Espaco ", "Acento á"], ensure_ascii=False)
        cur.execute(
            "INSERT ctrl.FonteEscopoColeta(FonteId,Modo,BancosJson) VALUES(?,'SELECIONADOS',?)",
            fonte, bancos,
        )
        try:
            yield cur, fonte, bancos
        finally:
            # Uma regressao nao deve deixar a funcao alterada para os proximos testes.
            try:
                _aplicar(cur, _script())
            finally:
                cur.execute("DELETE ctrl.FonteEscopoColeta WHERE FonteId=?", fonte)
                cur.execute("DELETE ctrl.Fonte WHERE FonteId=?", fonte)


def test_sql35_reaplicacao_preserva_dados_rowversion_permissoes_e_check(escopo_migracao):
    cur, fonte, bancos = escopo_migracao
    anterior = tuple(cur.execute(
        "SELECT Modo,BancosJson,VersaoEscopo FROM ctrl.FonteEscopoColeta WHERE FonteId=?", fonte,
    ).fetchone())
    funcao_antes = _estado_funcao(cur)
    assert _restricao(cur) == (False, False)
    assert funcao_antes[2], "A suite deve incluir o grant real de EXECUTE do backend"

    for _ in range(2):
        _aplicar(cur, _script())
        assert _restricao(cur) == (False, False)
        assert _estado_funcao(cur) == funcao_antes
        assert tuple(cur.execute(
            "SELECT Modo,BancosJson,VersaoEscopo FROM ctrl.FonteEscopoColeta WHERE FonteId=?", fonte,
        ).fetchone()) == anterior
        assert cur.execute("SELECT ctrl.fn_EscopoColetaValido('SELECIONADOS',?)", bancos).fetchval() == 1
        assert cur.execute("SELECT @@TRANCOUNT").fetchval() == 0

    # A reaplicacao nao pode apenas desligar/NOCHECK a validacao para terminar.
    with pytest.raises(pyodbc.Error) as falha:
        cur.execute("UPDATE ctrl.FonteEscopoColeta SET BancosJson=N'[1]' WHERE FonteId=?", fonte)
    assert "CK_FonteEscopoColeta_Valido" in str(falha.value)
    assert tuple(cur.execute(
        "SELECT Modo,BancosJson,VersaoEscopo FROM ctrl.FonteEscopoColeta WHERE FonteId=?", fonte,
    ).fetchone()) == anterior


def test_sql35_upgrade_incompativel_reverte_funcao_e_restricao_validada(escopo_migracao):
    cur, fonte, bancos = escopo_migracao
    funcao_antes = _estado_funcao(cur)
    escopo_antes = tuple(cur.execute(
        "SELECT Modo,BancosJson,VersaoEscopo FROM ctrl.FonteEscopoColeta WHERE FonteId=?", fonte,
    ).fetchone())
    # Simula uma versao nova que passa a rejeitar dados antes validos. A CHECK
    # deve revalidar, falhar e restaurar atomicamente a versao funcional anterior.
    script = _script()
    assert "    RETURN 1;" in script
    incompativel = script.replace("    RETURN 1;", "    RETURN 0;", 1)
    with pytest.raises(pyodbc.Error) as falha:
        _aplicar(cur, incompativel)
    assert "CK_FonteEscopoColeta_Valido" in str(falha.value)

    assert cur.execute("SELECT @@TRANCOUNT").fetchval() == 0
    assert cur.execute("SELECT XACT_STATE()").fetchval() == 0
    assert _restricao(cur) == (False, False)
    assert _estado_funcao(cur) == funcao_antes
    assert tuple(cur.execute(
        "SELECT Modo,BancosJson,VersaoEscopo FROM ctrl.FonteEscopoColeta WHERE FonteId=?", fonte,
    ).fetchone()) == escopo_antes
    assert cur.execute("SELECT ctrl.fn_EscopoColetaValido('SELECIONADOS',?)", bancos).fetchval() == 1
    with pytest.raises(pyodbc.Error):
        cur.execute("UPDATE ctrl.FonteEscopoColeta SET BancosJson=N'[1]' WHERE FonteId=?", fonte)
