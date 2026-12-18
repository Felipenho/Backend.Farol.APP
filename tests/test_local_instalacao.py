"""SQL37: emissao operacional, privilegios e protecao da ancora local.

A suite usa somente o banco descartavel reservado pelo conftest.
"""
from contextlib import contextmanager
from hashlib import sha256
from uuid import uuid4

import conftest
import pyodbc
import pytest

from govweb import local_instalacao as cli
from govweb.db import cursor, transacao


@contextmanager
def transacao_operacional():
    conn = conftest._connect(conftest.TEST_DB)
    conn.autocommit = False
    try:
        yield conn.cursor()
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@pytest.fixture
def estado_local(banco_da_suite):
    pessoas = []
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        original = tuple(cur.execute(
            "SELECT ProvisionadaEm,CodigoHash,CodigoValidoAte,CodigoConsumidoEm "
            "FROM authlocal.Instalacao WHERE Id=1"
        ).fetchone())
        assert cur.execute("SELECT COUNT(*) FROM authlocal.Conta").fetchval() == 0
    try:
        yield pessoas
    finally:
        with conftest._connect(conftest.TEST_DB) as conn:
            cur = conn.cursor()
            for pessoa in pessoas:
                # Teardown privilegiado de contas exclusivamente sinteticas.
                cur.execute("DELETE FROM authlocal.Conta WHERE PessoaId=?", pessoa)
                cur.execute("DELETE FROM web.AtribuicaoAcesso WHERE PessoaId=?", pessoa)
                cur.execute("DELETE FROM web.Pessoa WHERE PessoaId=?", pessoa)
            cur.execute(
                "UPDATE authlocal.Instalacao SET ProvisionadaEm=?,CodigoHash=?,"
                "CodigoValidoAte=?,CodigoConsumidoEm=? WHERE Id=1", *original,
            )


def conta_sintetica(pessoas):
    pessoa = str(uuid4())
    pessoas.append(pessoa)
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        cur.execute("INSERT INTO web.Pessoa(PessoaId,Rotulo,Ativa) VALUES(?,'Admin local sintetico',1)", pessoa)
        cur.execute(
            "INSERT INTO authlocal.Conta(Id,PessoaId,SenhaHash) VALUES(1,?,'hash-sintetico')", pessoa,
        )
        cur.execute("INSERT authlocal.Fator(ContaId,Metodo,SegredoCifrado,Principal) VALUES(1,'totp',?,1)", b"mfa-sintetico")
        grant = cur.execute(
            "INSERT INTO web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo) "
            "OUTPUT INSERTED.AtribuicaoId VALUES(?,'ADMINISTRADOR','GLOBAL')", pessoa,
        ).fetchval()
    return pessoa, grant


def test_runtime_nao_emite_codigo(estado_local):
    with pytest.raises(cli.PermissaoInstalacaoNecessaria):
        cli.emitir_codigo("Operador sintetico", "Teste de privilegios")


def test_codigo_aleatorio_hash_persistido_e_prazo_fixo(estado_local, monkeypatch):
    monkeypatch.setattr(cli, "transacao", transacao_operacional)
    primeira = cli.emitir_codigo("Operador sintetico", "Primeira preparacao")
    assert primeira is not None and len(primeira.codigo) == 43
    assert primeira.codigo not in repr(primeira)
    with cursor() as cur:
        row = cur.execute(
            "SELECT CodigoHash,DATEDIFF(SECOND,SYSUTCDATETIME(),CodigoValidoAte),ProvisionadaEm "
            "FROM authlocal.Instalacao WHERE Id=1"
        ).fetchone()
        assert bytes(row[0]) == sha256(primeira.codigo.encode("ascii")).digest()
        assert 850 <= row[1] <= 900 and row[2] is None
        auditoria = cur.execute(
            "SELECT TOP(1) DadosDepois FROM web.AuditoriaAcao "
            "WHERE Acao='LOCAL_EMITIR_CODIGO' ORDER BY AcaoId DESC"
        ).fetchval()
        assert primeira.codigo not in auditoria
    segunda = cli.emitir_codigo("Operador sintetico", "Substituicao de codigo pendente")
    assert segunda is not None and segunda.codigo != primeira.codigo
    with cursor() as cur:
        atual = bytes(cur.execute("SELECT CodigoHash FROM authlocal.Instalacao WHERE Id=1").fetchval())
    assert atual == sha256(segunda.codigo.encode("ascii")).digest()


def test_dry_run_nao_substitui_codigo_nem_grava_auditoria(estado_local, monkeypatch):
    monkeypatch.setattr(cli, "transacao", transacao_operacional)
    codigo = cli.emitir_codigo("Operador sintetico", "Preparacao")
    with cursor() as cur:
        antes = cur.execute("SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Acao='LOCAL_EMITIR_CODIGO'").fetchval()
    assert cli.emitir_codigo("Operador sintetico", "Conferencia", dry_run=True) is None
    with cursor() as cur:
        assert bytes(cur.execute("SELECT CodigoHash FROM authlocal.Instalacao WHERE Id=1").fetchval()) == sha256(codigo.codigo.encode("ascii")).digest()
        assert cur.execute("SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Acao='LOCAL_EMITIR_CODIGO'").fetchval() == antes


@pytest.mark.parametrize("marcador", ["conta", "consumido", "provisionado"])
def test_nenhum_codigo_apos_primeira_provisao(estado_local, monkeypatch, marcador):
    monkeypatch.setattr(cli, "transacao", transacao_operacional)
    cli.emitir_codigo("Operador sintetico", "Preparacao")
    if marcador == "conta":
        conta_sintetica(estado_local)
    else:
        with conftest._connect(conftest.TEST_DB) as conn:
            sql = "UPDATE authlocal.Instalacao SET CodigoConsumidoEm=SYSUTCDATETIME()"
            if marcador == "provisionado":
                sql += ",ProvisionadaEm=SYSUTCDATETIME()"
            conn.cursor().execute(sql + " WHERE Id=1")
    for dry_run in (True, False):
        with pytest.raises(cli.InstalacaoJaConcluida):
            cli.emitir_codigo("Operador sintetico", "Tentativa de reinstalacao", dry_run=dry_run)


@pytest.mark.parametrize("sql", [
    "UPDATE authlocal.Instalacao SET CodigoHash=0x01 WHERE Id=1",
    "UPDATE authlocal.Instalacao SET CodigoValidoAte=DATEADD(DAY,1,SYSUTCDATETIME()) WHERE Id=1",
    "DELETE FROM authlocal.Instalacao WHERE Id=1",
    "DELETE FROM authlocal.Conta WHERE Id=1",
    "UPDATE authlocal.Conta SET PessoaId=NEWID() WHERE Id=1",
    "UPDATE authlocal.Sessao SET ValidaAte=DATEADD(DAY,1,SYSUTCDATETIME())",
    "DELETE FROM authlocal.Limitador WHERE Id=1",
])
def test_grants_runtime_nao_reabrem_instalacao_nem_estendem_sessao(estado_local, sql):
    with pytest.raises(pyodbc.ProgrammingError):
        with transacao() as cur:
            cur.execute(sql)


def test_triggers_preservam_pessoa_e_ultimo_grant_local(estado_local):
    pessoa, grant = conta_sintetica(estado_local)
    for sql, parametro in (
        ("UPDATE web.Pessoa SET Ativa=0 WHERE PessoaId=?", pessoa),
        ("UPDATE web.AtribuicaoAcesso SET RevogadaEm=SYSUTCDATETIME() WHERE AtribuicaoId=?", grant),
    ):
        with pytest.raises(pyodbc.Error):
            with transacao() as cur:
                cur.execute(sql, parametro)
    with cursor() as cur:
        assert cur.execute("SELECT Ativa FROM web.Pessoa WHERE PessoaId=?", pessoa).fetchval()
        assert cur.execute("SELECT RevogadaEm FROM web.AtribuicaoAcesso WHERE AtribuicaoId=?", grant).fetchval() is None


def test_codigo_nao_e_exibido_sem_terminal(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False)
    monkeypatch.setattr(cli, "emitir_codigo", lambda *_a, **_kw: pytest.fail("Nao deve emitir sem terminal"))
    assert cli.main(["emitir-codigo", "--operador", "Teste", "--motivo", "Teste"]) == 2
    assert "terminal interativo" in capsys.readouterr().err
