"""Identidade atual, autoria HTTP e persistencia de usuario."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest
from test_local_repositorio import local as local
from test_oidc_runtime import instalado as instalado

from govweb import auditoria, seguranca
from govweb.db import cursor, transacao
from govweb.identidade import Usuario, sujeito_dev
from govweb.identidade_repositorio import registrar_identidade_verificada


def test_sujeito_dev_normaliza_email():
    assert sujeito_dev(" DEV@EXEMPLO.INVALID ") == sujeito_dev("dev@exemplo.invalid")


def test_jit_concorrente_nao_duplica_e_audita_papel_uma_vez():
    sujeito = sujeito_dev("concorrente-" + uuid4().hex + "@exemplo.invalid")
    u = Usuario("concorrente@exemplo.invalid", "VIEWER", sujeito)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _: seguranca._jit_usuario(u), range(4)))
    admin = Usuario(u.email, "ADMIN", sujeito)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda _: seguranca._jit_usuario(admin), range(4)))
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.Usuario WHERE SujeitoId=?", sujeito).fetchval() == 1
        assert cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao WHERE SujeitoId=? AND Acao='MUDANCA_PAPEL'", sujeito,
        ).fetchval() == 1


@pytest.mark.usefixtures("admissao_oidc_isolada")
def test_autoria_http_oidc_preserva_rotulo_e_filtra_sujeito_exato(instalado):
    i = instalado
    email = "autor-antigo@exemplo.invalid"
    registrar_identidade_verificada(i.cfg.issuer, "admin", email)
    sujeito = "farol:" + i.pessoa
    sigla = "R27" + uuid4().hex[:6].upper()
    resposta = i.client.post("/api/gestao/ambientes", json={"sigla": sigla, "nome": sigla},
                            headers=i.headers)
    assert resposta.status_code == 201, resposta.text
    outro = registrar_identidade_verificada(i.cfg.issuer, "outro", email)
    mesmo = registrar_identidade_verificada(i.cfg.issuer, "admin", "autor-novo@exemplo.invalid")
    assert mesmo == i.pessoa and outro != mesmo
    result = i.client.get("/api/admin/auditoria", params={"sujeito_id": sujeito}, headers=i.headers)
    assert result.status_code == 200, result.text
    action = next(a for a in result.json()["itens"] if a["EntidadeId"] == sigla)
    assert action["Usuario"] == email and action["SujeitoId"] == sujeito
    result = i.client.get("/api/admin/auditoria", params={"sujeito_id": "farol:" + outro}, headers=i.headers)
    assert result.status_code == 200, result.text
    assert all(a["EntidadeId"] != sigla for a in result.json()["itens"])
    # Claim admin avulso nao concede administracao no RBAC local.
    sem_grant = i.emitir("outro", claims={"roles": ["admin"]})
    denied = i.client.get("/api/admin/usuarios",
                          headers=i.headers | {"X-Farol-Session": sem_grant.token})
    assert denied.status_code == 403


def test_auditoria_rollback_junto_com_escrita():
    sujeito = sujeito_dev("rollback-" + uuid4().hex + "@exemplo.invalid")
    u = Usuario("rollback@exemplo.invalid", "ADMIN", sujeito)
    with pytest.raises(RuntimeError), transacao() as cur:
        cur.execute("INSERT INTO web.Usuario(Email, Papel, SujeitoId) VALUES(?,?,?)",
                    u.email, u.papel, sujeito)
        auditoria.registrar(u, "TESTE_R27", "web.Usuario", None, None, None, None, cur=cur)
        raise RuntimeError("interromper transacao de teste")
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.Usuario WHERE SujeitoId=?", sujeito).fetchval() == 0
        assert cur.execute("SELECT COUNT(*) FROM web.AuditoriaAcao WHERE SujeitoId=?", sujeito).fetchval() == 0


def test_migracao_aditiva_idempotente_sem_mesclar_legados():
    from conftest import SQL_DIR, TEST_DB, _batches, _connect

    database = TEST_DB + "_Migracao"
    assert database.startswith("DataGovernance_Teste") and len(database) <= 128
    with _connect("master") as master:
        cur = master.cursor()
        assert cur.execute("SELECT DB_ID(?)", database).fetchval() is None
        cur.execute(f"CREATE DATABASE [{database}]")
        try:
            with _connect(database) as conn:
                c = conn.cursor()
                c.execute("CREATE SCHEMA web")
                c.execute("""
                CREATE TABLE web.Usuario(
                    UsuarioId INT IDENTITY PRIMARY KEY, Email NVARCHAR(256) NOT NULL,
                    Papel VARCHAR(10) NOT NULL DEFAULT('VIEWER'),
                    CriadoEm DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(), UltimoAcessoEm DATETIME2 NULL,
                    CONSTRAINT UQ_web_Usuario_Email UNIQUE(Email));
                INSERT INTO web.Usuario(Email) VALUES ('legado@exemplo.invalid');
                """)
                sql = (Path(SQL_DIR) / "12-modelo-webui.sql").read_text().replace(
                    "USE [DataGovernance]", f"USE [{database}]")
                for _ in range(2):
                    for batch in _batches(sql):
                        c.execute(batch)
                        while c.nextset():
                            pass
                old = c.execute("SELECT UsuarioId, SujeitoId FROM web.Usuario").fetchone()
                assert old.UsuarioId == 1 and old.SujeitoId is None
                c.execute("INSERT INTO web.Usuario(Email, SujeitoId) VALUES "
                          "('legado@exemplo.invalid','dev:novo')")
                assert c.execute("SELECT COUNT(*) FROM web.Usuario").fetchval() == 2
                assert c.execute("SELECT COL_LENGTH('web.AuditoriaAcao','SujeitoId')").fetchval() == 200
        finally:
            cur.execute(f"ALTER DATABASE [{database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE")
            cur.execute(f"DROP DATABASE [{database}]")
