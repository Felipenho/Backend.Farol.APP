"""UX22: tipos correntes e membros diretos respeitam a identidade publicada."""
from __future__ import annotations

import csv
import io
from contextlib import closing

import pyodbc
import pytest
from fastapi.testclient import TestClient
from test_multifonte import VIEWER
from test_multifonte import fontes_homonimas as fontes_homonimas

from govweb.db import _connect as conectar_como_web
from govweb.main import app


@pytest.fixture
def identidades_publicadas(fontes_homonimas):
    _nome, fontes, cur, conn = fontes_homonimas
    bancos_extras = []
    try:
        for n, (_fonte, execucao, instancia, banco, *_resto) in enumerate(fontes):
            tipos_banco = (
                ("Identidade", "SQL_USER" if n == 0 else "DATABASE_ROLE", 1),
                ("identidade", "WINDOWS_GROUP" if n == 0 else "SQL_USER", 1),
                ("Removido", "DATABASE_ROLE", 0),
                ("PapelVazio", "DATABASE_ROLE", 1),
            )
            for nome, tipo, presente in tipos_banco:
                cur.execute("""
                    INSERT INTO seg.PrincipalBanco
                        (BancoDadosId, NomePrincipal, TipoPrincipal, HashLinha,
                         PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
                    VALUES (?, ?, ?, HASHBYTES('SHA2_256', N'ux22-principal'), ?, ?, ?)
                """, banco, nome, tipo, execucao, execucao, presente)
            for nome in ("Identidade", "identidade", "Ausente", "Removido", "PapelVazio"):
                cur.execute("""
                    INSERT INTO seg.Permissao
                        (BancoDadosId, NomeConcedido, NomePermissao, EstadoPermissao,
                         DescricaoClasse, NomeSecuravel, UltimaExecucaoId)
                    VALUES (?, ?, N'CONNECT', N'GRANT', N'DATABASE', N'DATABASE::BancoA8', ?)
                """, banco, nome, execucao)
            cur.execute("""
                INSERT INTO seg.PrincipalServidor
                    (InstanciaId, NomePrincipal, TipoPrincipal, HashLinha,
                     PrimeiraExecucaoId, UltimaExecucaoId)
                VALUES (?, N'Identidade', ?, HASHBYTES('SHA2_256', N'ux22-servidor'), ?, ?);
                INSERT INTO seg.MembroRoleServidor
                    (InstanciaId, NomeRole, NomeMembro, UltimaExecucaoId)
                VALUES (?, N'sysadmin', N'Identidade', ?),
                       (?, N'GrupoTeste', N'Identidade', ?),
                       (?, N'GrupoTeste', N'Ausente', ?);
                INSERT INTO seg.MembroRoleBanco
                    (BancoDadosId, NomeRole, NomeMembro, UltimaExecucaoId)
                VALUES (?, N'db_owner', N'Identidade', ?),
                       (?, N'GrupoTeste', N'identidade', ?),
                       (?, N'GrupoTeste', N'Removido', ?);
                INSERT INTO seg.PermissaoServidor
                    (InstanciaId, NomeConcedido, TipoConcedido, NomePermissao,
                     EstadoPermissao, NomeSecuravel, UltimaExecucaoId)
                VALUES (?, N'Identidade', N'SQL_LOGIN', N'CONTROL SERVER',
                        N'GRANT', N'SERVIDOR', ?);
            """, instancia, "WINDOWS_LOGIN" if n == 0 else "SQL_LOGIN", execucao, execucao,
                instancia, execucao, instancia, execucao, instancia, execucao,
                banco, execucao, banco, execucao, banco, execucao, instancia, execucao)
            extra = cur.execute("""
                INSERT INTO cat.BancoDados
                    (InstanciaId, NomeBanco, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                OUTPUT INSERTED.BancoDadosId
                VALUES (?, N'BancoOutroUX22', HASHBYTES('SHA2_256', N'ux22-outro'), ?, ?)
            """, instancia, execucao, execucao).fetchone()[0]
            bancos_extras.append(extra)
            cur.execute("""
                INSERT INTO seg.PrincipalBanco
                    (BancoDadosId, NomePrincipal, TipoPrincipal, HashLinha,
                     PrimeiraExecucaoId, UltimaExecucaoId)
                VALUES (?, N'Identidade', N'EXTERNAL_USER',
                        HASHBYTES('SHA2_256', N'ux22-outro-principal'), ?, ?);
                INSERT INTO seg.Permissao
                    (BancoDadosId, NomeConcedido, NomePermissao, EstadoPermissao,
                     DescricaoClasse, NomeSecuravel, UltimaExecucaoId)
                VALUES (?, N'Identidade', N'CONNECT', N'GRANT',
                        N'DATABASE', N'DATABASE::BancoOutroUX22', ?);
            """, extra, execucao, execucao, extra, execucao)
        conn.commit()
        yield fontes, cur, conn
    finally:
        conn.rollback()
        for _fonte, _execucao, instancia, _banco, *_resto in fontes:
            cur.execute("""
                DELETE FROM seg.MembroRoleBanco
                WHERE BancoDadosId IN (SELECT BancoDadosId FROM cat.BancoDados WHERE InstanciaId=?);
                DELETE FROM seg.Permissao
                WHERE BancoDadosId IN (SELECT BancoDadosId FROM cat.BancoDados WHERE InstanciaId=?);
                DELETE FROM seg.PrincipalBanco
                WHERE BancoDadosId IN (SELECT BancoDadosId FROM cat.BancoDados WHERE InstanciaId=?);
                DELETE FROM seg.MembroRoleServidor WHERE InstanciaId=?;
                DELETE FROM seg.PermissaoServidor WHERE InstanciaId=?;
                DELETE FROM seg.PrincipalServidor WHERE InstanciaId=?;
            """, instancia, instancia, instancia, instancia, instancia, instancia)
        for banco in bancos_extras:
            cur.execute("DELETE FROM cat.BancoDados WHERE BancoDadosId=?", banco)
        conn.commit()


def _get(cliente, endpoint, **params):
    resposta = cliente.get(f"/api/seguranca/{endpoint}", params=params, headers=VIEWER)
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def test_matriz_tipo_e_nullable_sem_misturar_fonte_banco_ou_caixa(identidades_publicadas):
    fontes, _cur, _conn = identidades_publicadas
    with TestClient(app) as cliente:
        for n, dados in enumerate(fontes):
            corpo = _get(cliente, "matriz", fonte_id=dados[0], banco="BancoA8")
            assert corpo["total"] == len(corpo["itens"]) == 5
            assert {item["NomeConcedido"]: item["TipoConcedido"] for item in corpo["itens"]} == {
                "Identidade": "SQL_USER" if n == 0 else "DATABASE_ROLE",
                "identidade": "WINDOWS_GROUP" if n == 0 else "SQL_USER",
                "Ausente": None, "Removido": None, "PapelVazio": "DATABASE_ROLE",
            }
            outro = _get(cliente, "matriz", fonte_id=dados[0], banco="BancoOutroUX22")
            assert outro["total"] == 1
            assert outro["itens"][0]["TipoConcedido"] == "EXTERNAL_USER"
            # O enriquecimento nao multiplica linhas nem altera o paginado.
            pagina = _get(cliente, "matriz", fonte_id=dados[0], tamanho=1, pagina=2)
            assert pagina["total"] == 6
            assert len(pagina["itens"]) == 1


def test_tipo_corrente_nao_exige_mesma_execucao_da_permissao(identidades_publicadas):
    fontes, cur, conn = identidades_publicadas
    fonte, _execucao, _instancia, banco, *_resto = fontes[0]
    nova = None
    try:
        nova = cur.execute("""
            SET NOCOUNT ON;
            DECLARE @Execucao BIGINT;
            EXEC ctrl.sp_IniciarExecucao @FonteId=?, @Dominio='SEGURANCA',
                @NomeColetor='fixture-ux22', @ExecucaoId=@Execucao OUTPUT;
            EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=@Execucao, @Status='CONCLUIDO';
            SELECT @Execucao;
        """, fonte).fetchone()[0]
        while cur.nextset():
            pass
        with TestClient(app) as cliente:
            antes = _get(cliente, "matriz", fonte_id=fonte, banco="BancoA8", principal="Identidade")
            cur.execute("""
                UPDATE seg.PrincipalBanco SET TipoPrincipal=N'DATABASE_ROLE', UltimaExecucaoId=?
                WHERE BancoDadosId=? AND NomePrincipal=N'Identidade';
            """, nova, banco)
            conn.commit()
            depois = _get(cliente, "matriz", fonte_id=fonte, banco="BancoA8", principal="Identidade")
            anterior = next(item for item in antes["itens"] if item["NomeConcedido"] == "Identidade")
            atual = next(item for item in depois["itens"] if item["NomeConcedido"] == "Identidade")
            assert anterior["TipoConcedido"] == "SQL_USER"
            assert atual["TipoConcedido"] == "DATABASE_ROLE"
            assert anterior["ConcedidoDesde"] == atual["ConcedidoDesde"]
            assert antes["total"] == depois["total"] == 2
    finally:
        conn.rollback()
        if nova is not None:
            cur.execute("DELETE FROM ctrl.ExecucaoColeta WHERE ExecucaoId=?", nova)
            conn.commit()


def test_membros_isolam_escopo_e_preservam_tipo_publicado(identidades_publicadas):
    fontes, _cur, _conn = identidades_publicadas
    with TestClient(app) as cliente:
        for n, dados in enumerate(fontes):
            comuns = {"fonte_id": dados[0], "role": "GrupoTeste"}
            servidor = _get(cliente, "membros-role", **comuns, escopo="SERVIDOR")
            assert len(servidor["itens"]) == 2
            assert {item["TipoRole"] for item in servidor["itens"]} == {"SERVER_ROLE"}
            assert {item["Escopo"] for item in servidor["itens"]} == {"SERVIDOR"}
            assert {item["NomeMembro"]: item["TipoMembro"] for item in servidor["itens"]} == {
                "Identidade": "WINDOWS_LOGIN" if n == 0 else "SQL_LOGIN", "Ausente": None,
            }
            banco = _get(cliente, "membros-role", **comuns, escopo="BANCO", banco="BancoA8")
            assert len(banco["itens"]) == 2
            assert {item["TipoRole"] for item in banco["itens"]} == {"DATABASE_ROLE"}
            assert {item["NomeMembro"]: item["TipoMembro"] for item in banco["itens"]} == {
                "identidade": "WINDOWS_GROUP" if n == 0 else "SQL_USER", "Removido": None,
            }
            assert _get(cliente, "membros-role", **comuns, escopo="SERVIDOR", banco="BancoA8")["itens"] == []
            assert len(_get(cliente, "membros-role", **comuns)["itens"]) == 4


def test_alto_privilegio_distingue_papel_e_permissao_direta(identidades_publicadas):
    fontes, _cur, _conn = identidades_publicadas
    with TestClient(app) as cliente:
        for n, dados in enumerate(fontes):
            corpo = _get(cliente, "alto-privilegio", fonte_id=dados[0])
            assert len(corpo["itens"]) == 3
            por_acesso = {item["NomeRole"]: item for item in corpo["itens"]}
            assert (por_acesso["sysadmin"]["TipoRole"], por_acesso["sysadmin"]["OrigemAcesso"],
                    por_acesso["sysadmin"]["TipoMembro"]) == (
                "SERVER_ROLE", "MEMBRO_ROLE", "WINDOWS_LOGIN" if n == 0 else "SQL_LOGIN",
            )
            assert (por_acesso["db_owner"]["TipoRole"], por_acesso["db_owner"]["OrigemAcesso"],
                    por_acesso["db_owner"]["TipoMembro"]) == (
                "DATABASE_ROLE", "MEMBRO_ROLE", "SQL_USER" if n == 0 else "DATABASE_ROLE",
            )
            assert (por_acesso["CONTROL SERVER"]["TipoRole"], por_acesso["CONTROL SERVER"]["OrigemAcesso"],
                    por_acesso["CONTROL SERVER"]["TipoMembro"]) == (None, "PERMISSAO_DIRETA", "SQL_LOGIN")


def test_csv_anexa_tipo_sem_mudar_ordem_previa(identidades_publicadas):
    fontes, _cur, _conn = identidades_publicadas
    with TestClient(app) as cliente:
        resposta = cliente.get("/api/seguranca/matriz/csv", params={
            "fonte_id": fontes[0][0], "banco": "BancoA8",
        }, headers=VIEWER)
        assert resposta.status_code == 200, resposta.text
        linhas = list(csv.DictReader(io.StringIO(resposta.text.lstrip("﻿")), delimiter=";"))
        assert len(linhas) == 5
        assert list(linhas[0])[-2:] == ["FonteId", "TipoConcedido"]
        assert {item["NomeConcedido"]: item["TipoConcedido"] for item in linhas} == {
            "Identidade": "SQL_USER", "identidade": "WINDOWS_GROUP", "Ausente": "",
            "Removido": "", "PapelVazio": "DATABASE_ROLE",
        }


@pytest.mark.parametrize("escopo", ["", "AD", "BANCO' OR 1=1 --", "servidor"])
def test_membros_recusa_escopo_invalido(escopo):
    with TestClient(app) as cliente:
        resposta = cliente.get("/api/seguranca/membros-role", params={"escopo": escopo}, headers=VIEWER)
        assert resposta.status_code == 422, resposta.text


def test_web_le_views_sem_ganhar_select_em_seg():
    with closing(conectar_como_web()) as conn:
        cur = conn.cursor()
        for nome in ("PrincipalBanco", "PrincipalServidor", "MembroRoleBanco", "MembroRoleServidor"):
            assert cur.execute(
                "SELECT HAS_PERMS_BY_NAME(?, 'OBJECT', 'SELECT')", f"seg.{nome}",
            ).fetchone()[0] == 0
            with pytest.raises(pyodbc.Error, match="229"):
                cur.execute(f"SELECT TOP (1) * FROM seg.{nome}")
        for nome in ("vMatrizAcesso", "vMembroRole", "vAltoPrivilegio"):
            cur.execute(f"SELECT TOP (1) * FROM pub.{nome}").fetchall()


def test_membros_distingue_caixa_no_papel_e_banco(identidades_publicadas):
    fontes, cur, conn = identidades_publicadas
    fonte, execucao, instancia, banco, *_resto = fontes[0]
    extra = cur.execute("""
        UPDATE cat.BancoDados SET NomeBanco=N'bancoA8'
        OUTPUT INSERTED.BancoDadosId
        WHERE InstanciaId=? AND NomeBanco=N'BancoOutroUX22';
    """, instancia).fetchone()[0]
    cur.execute("""
        INSERT INTO seg.MembroRoleBanco
            (BancoDadosId, NomeRole, NomeMembro, UltimaExecucaoId)
        VALUES (?, N'grupoTeste', N'OutroPapel', ?),
               (?, N'GrupoTeste', N'OutroBanco', ?);
        INSERT INTO seg.MembroRoleServidor
            (InstanciaId, NomeRole, NomeMembro, UltimaExecucaoId)
        VALUES (?, N'grupoTeste', N'OutroPapelServidor', ?);
    """, banco, execucao, extra, execucao, instancia, execucao)
    conn.commit()
    with TestClient(app) as cliente:
        for escopo, nome_banco, papel, esperados in (
            ("BANCO", "BancoA8", "GrupoTeste", {"identidade", "Removido"}),
            ("BANCO", "BancoA8", "grupoTeste", {"OutroPapel"}),
            ("BANCO", "bancoA8", "GrupoTeste", {"OutroBanco"}),
            ("SERVIDOR", None, "GrupoTeste", {"Identidade", "Ausente"}),
            ("SERVIDOR", None, "grupoTeste", {"OutroPapelServidor"}),
        ):
            params = dict(fonte_id=fonte, escopo=escopo, role=papel)
            if nome_banco is not None:
                params["banco"] = nome_banco
            itens = _get(cliente, "membros-role", **params)["itens"]
            assert {item["NomeMembro"] for item in itens} == esperados
            assert all(item["NomeRole"] == papel and item["NomeBanco"] == nome_banco
                       and item["Escopo"] == escopo and item["FonteId"] == fonte
                       for item in itens)
