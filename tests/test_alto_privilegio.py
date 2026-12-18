"""R11: filtros de privilegios elevados pela API contra o SQL descartavel."""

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
DEV_VIEWER = {"X-Dev-Email": "r11-viewer@teste", "X-Dev-Papel": "VIEWER"}


@pytest.fixture(scope="module")
def privilegios_por_fonte(banco_da_suite):
    """Duas fontes, dois ambientes e dois escopos; sem depender da ordem da suite."""
    sufixo = uuid.uuid4().hex[:10]
    fontes = {"DEV": f"r11-o'brien-{sufixo}", "PRD": f"r11-producao-{sufixo}"}
    membros = {
        f"{ambiente.lower()}_{escopo}": f"r11-{ambiente.lower()}-{escopo}-{sufixo}"
        for ambiente in fontes
        for escopo in ("servidor", "banco")
    }
    criados = []
    with closing(_connect(TEST_DB)) as conn:
        conn.autocommit = False
        cur = conn.cursor()
        try:
            for ambiente, nome_fonte in fontes.items():
                servidor = f"r11-{ambiente.lower()}-{sufixo},1433"
                cur.execute(
                    """
                    SET NOCOUNT ON;
                    DECLARE @ExecucaoId BIGINT = (
                        SELECT MIN(ExecucaoId) FROM ctrl.ExecucaoColeta
                    ), @FonteId INT, @InstanciaId INT, @BancoId INT;
                    INSERT INTO ctrl.Fonte (TipoFonte, NomeFonte, NomeServidor, Ambiente)
                    VALUES ('SQLSERVER', ?, ?, ?);
                    SET @FonteId = SCOPE_IDENTITY();
                    INSERT INTO cat.Instancia
                        (FonteId, NomeServidor, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                    VALUES (@FonteId, ?, HASHBYTES('SHA2_256', N'r11-instancia'),
                            @ExecucaoId, @ExecucaoId);
                    SET @InstanciaId = SCOPE_IDENTITY();
                    INSERT INTO cat.BancoDados
                        (InstanciaId, NomeBanco, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                    VALUES (@InstanciaId, N'R11Banco', HASHBYTES('SHA2_256', N'r11-banco'),
                            @ExecucaoId, @ExecucaoId);
                    SET @BancoId = SCOPE_IDENTITY();
                    INSERT INTO seg.MembroRoleServidor
                        (InstanciaId, NomeRole, NomeMembro, UltimaExecucaoId)
                    VALUES (@InstanciaId, N'sysadmin', ?, @ExecucaoId);
                    INSERT INTO seg.MembroRoleBanco
                        (BancoDadosId, NomeRole, NomeMembro, UltimaExecucaoId)
                    VALUES (@BancoId, N'db_owner', ?, @ExecucaoId);
                    SELECT @FonteId, @InstanciaId, @BancoId;
                    """,
                    nome_fonte, servidor, ambiente, servidor,
                    membros[f"{ambiente.lower()}_servidor"],
                    membros[f"{ambiente.lower()}_banco"],
                )
                criados.append(tuple(cur.fetchone()))
                while cur.nextset():
                    pass
            conn.commit()
            yield {"fontes": fontes, "membros": membros}
        finally:
            conn.rollback()
            for fonte_id, instancia_id, banco_id in reversed(criados):
                cur.execute("DELETE FROM seg.MembroRoleBanco WHERE BancoDadosId = ?", banco_id)
                cur.execute("DELETE FROM seg.MembroRoleServidor WHERE InstanciaId = ?", instancia_id)
                cur.execute("DELETE FROM cat.BancoDados WHERE BancoDadosId = ?", banco_id)
                cur.execute("DELETE FROM cat.Instancia WHERE InstanciaId = ?", instancia_id)
                cur.execute("DELETE FROM ctrl.Fonte WHERE FonteId = ?", fonte_id)
            conn.commit()


@pytest.mark.parametrize(
    ("filtros", "membros_esperados"),
    [
        pytest.param(
            {}, {"dev_servidor", "dev_banco", "prd_servidor", "prd_banco"},
            id="sem-filtro",
        ),
        pytest.param({"fonte": "DEV"}, {"dev_servidor", "dev_banco"}, id="fonte-literal"),
        pytest.param({"escopo": "servidor"}, {"dev_servidor", "prd_servidor"}, id="escopo"),
        pytest.param({"ambiente": "prd"}, {"prd_servidor", "prd_banco"}, id="ambiente"),
        pytest.param({"fonte": "DEV", "escopo": "banco"}, {"dev_banco"}, id="fonte-escopo"),
        pytest.param(
            {"fonte": "PRD", "ambiente": "pRd"}, {"prd_servidor", "prd_banco"},
            id="fonte-ambiente",
        ),
        pytest.param(
            {"escopo": "bAnCo", "ambiente": "dEv"}, {"dev_banco"}, id="escopo-ambiente",
        ),
        pytest.param(
            {"fonte": "PRD", "escopo": "sErViDoR", "ambiente": "pRd"}, {"prd_servidor"},
            id="tres-filtros",
        ),
        pytest.param(
            {"fonte": "DEV", "escopo": "SERVIDOR", "ambiente": "PRD"}, set(),
            id="intersecao-vazia",
        ),
    ],
)
def test_alto_privilegio_filtra_resultados_reais(privilegios_por_fonte, filtros, membros_esperados):
    params = dict(filtros)
    if "fonte" in params:
        params["fonte"] = privilegios_por_fonte["fontes"][params["fonte"]]

    resposta = cliente.get("/api/seguranca/alto-privilegio", params=params, headers=DEV_VIEWER)
    assert resposta.status_code == 200, resposta.text
    itens = resposta.json()["itens"]
    for item in itens:
        if "fonte" in params:
            assert item["NomeFonte"] == params["fonte"]
        if "escopo" in params:
            assert item["Escopo"] == params["escopo"].upper()
        if "ambiente" in params:
            assert item["Ambiente"] == params["ambiente"].upper()

    membros = privilegios_por_fonte["membros"]
    recebidos = [item["NomeMembro"] for item in itens if item["NomeMembro"] in membros.values()]
    esperados = {membros[chave] for chave in membros_esperados}
    assert set(recebidos) == esperados
    assert len(recebidos) == len(esperados)
    if not membros_esperados:
        assert itens == []
