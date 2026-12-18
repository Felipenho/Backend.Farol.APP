"""R12: integracao do limite e dos filtros da consulta de membros de roles."""

from __future__ import annotations

import os
import uuid
from contextlib import closing

os.environ.setdefault("GOVWEB_AUTH_MODE", "dev")

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb.main import app

cliente = TestClient(app, raise_server_exceptions=False)
DEV_VIEWER = {"X-Dev-Email": "r12-viewer@teste", "X-Dev-Papel": "VIEWER"}


@pytest.fixture(scope="module")
def fonte_com_roles(banco_da_suite):
    nome_fonte = f"r12-membros-{uuid.uuid4().hex[:10]}"
    ids = None
    with closing(_connect(TEST_DB)) as conn:
        conn.autocommit = False
        cur = conn.cursor()
        try:
            cur.execute(
                """
                SET NOCOUNT ON;
                DECLARE @FonteId INT, @InstanciaId INT, @BancoId INT, @OutroBancoId INT;
                DECLARE @ExecucaoId BIGINT = (SELECT MIN(ExecucaoId) FROM ctrl.ExecucaoColeta);
                INSERT INTO ctrl.Fonte (TipoFonte, NomeFonte, NomeServidor, Ambiente)
                VALUES ('SQLSERVER', ?, N'r12-host,1433', 'DEV');
                SET @FonteId = SCOPE_IDENTITY();
                INSERT INTO cat.Instancia
                    (FonteId, NomeServidor, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                VALUES (@FonteId, N'r12-host,1433', HASHBYTES('SHA2_256', N'r12-instancia'),
                        @ExecucaoId, @ExecucaoId);
                SET @InstanciaId = SCOPE_IDENTITY();
                INSERT INTO cat.BancoDados
                    (InstanciaId, NomeBanco, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                VALUES (@InstanciaId, N'R12Banco', HASHBYTES('SHA2_256', N'r12-banco'),
                        @ExecucaoId, @ExecucaoId);
                SET @BancoId = SCOPE_IDENTITY();
                INSERT INTO cat.BancoDados
                    (InstanciaId, NomeBanco, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                VALUES (@InstanciaId, N'R12OutroBanco', HASHBYTES('SHA2_256', N'r12-outro-banco'),
                        @ExecucaoId, @ExecucaoId);
                SET @OutroBancoId = SCOPE_IDENTITY();
                WITH Numeros AS (
                    SELECT TOP (2001) ROW_NUMBER() OVER (ORDER BY a.object_id, b.object_id) AS Numero
                    FROM sys.all_objects AS a CROSS JOIN sys.all_objects AS b
                )
                INSERT INTO seg.MembroRoleBanco
                    (BancoDadosId, NomeRole, NomeMembro, UltimaExecucaoId)
                SELECT @BancoId, papel.NomeRole,
                       N'membro-' + RIGHT(N'0000' + CONVERT(NVARCHAR(4), n.Numero), 4), @ExecucaoId
                FROM Numeros AS n
                CROSS JOIN (VALUES (N'RoleLimite', 2000), (N'RoleCorte', 2001)) AS papel(NomeRole, Tamanho)
                WHERE n.Numero <= papel.Tamanho;
                -- A mesma role noutro banco/escopo e a variante BIN2 nao entram no recorte.
                INSERT INTO seg.MembroRoleBanco
                    (BancoDadosId, NomeRole, NomeMembro, UltimaExecucaoId)
                VALUES (@OutroBancoId, N'RoleCorte', N'outro-banco', @ExecucaoId),
                       (@BancoId, N'roleCorte', N'outra-identidade', @ExecucaoId);
                INSERT INTO seg.MembroRoleServidor
                    (InstanciaId, NomeRole, NomeMembro, UltimaExecucaoId)
                VALUES (@InstanciaId, N'RoleCorte', N'outro-escopo', @ExecucaoId);
                SELECT @FonteId, @InstanciaId, @BancoId, @OutroBancoId;
                """,
                nome_fonte,
            )
            ids = tuple(cur.fetchone())
            while cur.nextset():
                pass
            conn.commit()
            yield nome_fonte
        finally:
            conn.rollback()
            if ids is not None:
                fonte_id, instancia_id, banco_id, outro_banco_id = ids
                cur.execute(
                    "DELETE FROM seg.MembroRoleBanco WHERE BancoDadosId IN (?, ?)",
                    banco_id, outro_banco_id,
                )
                cur.execute("DELETE FROM seg.MembroRoleServidor WHERE InstanciaId = ?", instancia_id)
                cur.execute("DELETE FROM cat.BancoDados WHERE InstanciaId = ?", instancia_id)
                cur.execute("DELETE FROM cat.Instancia WHERE InstanciaId = ?", instancia_id)
                cur.execute("DELETE FROM ctrl.Fonte WHERE FonteId = ?", fonte_id)
                conn.commit()


@pytest.mark.parametrize(
    ("role", "quantidade", "truncado"),
    [("RoleVazia", 0, False), ("RoleLimite", 2000, False), ("RoleCorte", 2000, True)],
    ids=["vazio", "exatamente-2000", "mais-de-2000"],
)
def test_membros_declara_corte_sem_confundir_limite_exato(fonte_com_roles, role, quantidade, truncado):
    resposta = cliente.get(
        "/api/seguranca/membros-role",
        params={"fonte": fonte_com_roles, "banco": "R12Banco", "role": role},
        headers=DEV_VIEWER,
    )
    assert resposta.status_code == 200, resposta.text
    corpo = resposta.json()
    assert corpo["limite"] == 2000
    assert corpo["truncado"] is truncado
    assert len(corpo["itens"]) == quantidade
    assert [item["NomeMembro"] for item in corpo["itens"]] == [
        f"membro-{numero:04d}" for numero in range(1, quantidade + 1)
    ]
    for item in corpo["itens"]:
        assert item["NomeFonte"] == fonte_com_roles
        assert item["NomeBanco"] == "R12Banco"
        assert item["NomeRole"] == role
        assert item["Escopo"] == "BANCO"


def test_membros_preserva_identidade_binaria_da_role(fonte_com_roles):
    resposta = cliente.get(
        "/api/seguranca/membros-role",
        params={"fonte": fonte_com_roles, "banco": "R12Banco", "role": "roleCorte"},
        headers=DEV_VIEWER,
    )
    assert resposta.status_code == 200, resposta.text
    corpo = resposta.json()
    assert corpo["truncado"] is False
    assert corpo["limite"] == 2000
    assert [item["NomeMembro"] for item in corpo["itens"]] == ["outra-identidade"]
