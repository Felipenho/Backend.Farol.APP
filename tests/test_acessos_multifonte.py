"""UX04: identidade e ambiente dos acessos publicados no SQL descartavel."""
from __future__ import annotations

import csv
import io

import pytest
from fastapi.testclient import TestClient
from test_multifonte import VIEWER
from test_multifonte import catalogo_em_ambientes as catalogo_em_ambientes
from test_multifonte import fontes_homonimas as fontes_homonimas

from govweb.main import app

ENDPOINTS = (
    ("matriz", 2),
    ("matriz/csv", 2),
    ("alto-privilegio", 3),
    ("permissoes-servidor", 1),
    ("membros-role", 2),
    ("principais-risco", 2),
)


def _itens(resposta, endpoint):
    assert resposta.status_code == 200, resposta.text
    if endpoint.endswith("/csv"):
        return list(csv.DictReader(io.StringIO(resposta.text.lstrip("\ufeff")), delimiter=";"))
    return resposta.json()["itens"]


@pytest.fixture
def acessos_homonimos(catalogo_em_ambientes, fontes_homonimas):
    nome, fontes, ambientes = catalogo_em_ambientes
    _nome, _fontes, cur, conn = fontes_homonimas
    try:
        for _fonte, execucao, instancia, banco, _esquema, objeto, _coluna in fontes:
            cur.execute("""
                INSERT INTO seg.MembroRoleServidor
                    (InstanciaId, NomeRole, NomeMembro, UltimaExecucaoId)
                VALUES (?, N'sysadmin', N'membro-homonimo', ?);
                INSERT INTO seg.MembroRoleBanco
                    (BancoDadosId, NomeRole, NomeMembro, UltimaExecucaoId)
                VALUES (?, N'db_owner', N'membro-homonimo', ?);
                INSERT INTO seg.PermissaoServidor
                    (InstanciaId, NomeConcedido, NomePermissao, EstadoPermissao,
                     NomeSecuravel, UltimaExecucaoId)
                VALUES (?, N'membro-homonimo', N'CONTROL SERVER', N'GRANT', N'SERVIDOR', ?);
                INSERT INTO seg.PrincipalServidor
                    (InstanciaId, NomePrincipal, TipoPrincipal, EstaDesabilitado,
                     HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                VALUES (?, N'membro-homonimo', N'SQL_LOGIN', 1,
                        HASHBYTES('SHA2_256', N'ux04-principal'), ?, ?);
                INSERT INTO seg.PrincipalBanco
                    (BancoDadosId, NomePrincipal, TipoPrincipal, EhOrfao,
                     HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                VALUES (?, N'membro-homonimo', N'SQL_USER', 1,
                        HASHBYTES('SHA2_256', N'ux04-principal'), ?, ?);
                INSERT INTO seg.Permissao
                    (BancoDadosId, NomeConcedido, NomePermissao, EstadoPermissao,
                     DescricaoClasse, ObjetoId, NomeSecuravel, UltimaExecucaoId)
                VALUES (?, N'membro-homonimo', N'SELECT', N'GRANT', N'OBJECT_OR_COLUMN',
                        ?, N'dbo.ClienteA8', ?),
                       (?, N'membro-homonimo', N'UPDATE', N'DENY', N'OBJECT_OR_COLUMN',
                        ?, N'dbo.ClienteA8', ?);
            """, instancia, execucao, banco, execucao, instancia, execucao,
                instancia, execucao, execucao, banco, execucao, execucao,
                banco, objeto, execucao, banco, objeto, execucao)
        conn.commit()
        yield nome, fontes, ambientes
    finally:
        conn.rollback()
        for _fonte, _execucao, instancia, banco, *_resto in fontes:
            cur.execute("""
                DELETE FROM seg.Permissao WHERE BancoDadosId=?;
                DELETE FROM seg.PrincipalBanco WHERE BancoDadosId=?;
                DELETE FROM seg.MembroRoleBanco WHERE BancoDadosId=?;
                DELETE FROM seg.PermissaoServidor WHERE InstanciaId=?;
                DELETE FROM seg.PrincipalServidor WHERE InstanciaId=?;
                DELETE FROM seg.MembroRoleServidor WHERE InstanciaId=?;
            """, banco, banco, banco, instancia, instancia, instancia)
        conn.commit()


@pytest.mark.parametrize(("endpoint", "quantidade"), ENDPOINTS)
def test_acessos_por_id_e_ambiente_isolam_homonimos_e_inativo(acessos_homonimos, endpoint, quantidade):
    nome, fontes, ambientes = acessos_homonimos
    with TestClient(app) as cliente:
        for dados, ambiente in zip(fontes, ambientes, strict=True):
            # O nome ambiguo nao interfere quando o cliente enviou a identidade.
            resposta = cliente.get(f"/api/seguranca/{endpoint}", params={
                "fonte_id": dados[0], "fonte": nome, "ambiente": ambiente,
            }, headers=VIEWER)
            itens = _itens(resposta, endpoint)
            assert len(itens) == quantidade
            assert {(int(item["FonteId"]), item["Ambiente"]) for item in itens} == {(dados[0], ambiente)}
            por_ambiente = cliente.get(f"/api/seguranca/{endpoint}", params={
                "ambiente": f" {ambiente.lower()} ",
            }, headers=VIEWER)
            itens = _itens(por_ambiente, endpoint)
            assert len(itens) == quantidade
            assert {int(item["FonteId"]) for item in itens} == {dados[0]}
            outra_fonte = next(f[0] for f in fontes if f[0] != dados[0])
            vazia = cliente.get(f"/api/seguranca/{endpoint}", params={
                "fonte_id": outra_fonte, "ambiente": ambiente,
            }, headers=VIEWER)
            assert _itens(vazia, endpoint) == []


@pytest.mark.parametrize(("endpoint", "_quantidade"), ENDPOINTS)
def test_acessos_legados_nao_escolhem_fonte_por_ambiente(acessos_homonimos, endpoint, _quantidade):
    nome, _fontes, ambientes = acessos_homonimos
    with TestClient(app) as cliente:
        ambigua = cliente.get(f"/api/seguranca/{endpoint}", params={
            "fonte": nome, "ambiente": ambientes[0],
        }, headers=VIEWER)
        assert ambigua.status_code == 409, ambigua.text
        assert "fonte_id" in ambigua.json()["detail"]
        ausente = cliente.get(f"/api/seguranca/{endpoint}", params={
            "fonte": nome + "-ausente", "ambiente": ambientes[0],
        }, headers=VIEWER)
        assert _itens(ausente, endpoint) == []


def test_matriz_pagina_e_csv_conservam_identidade_e_total(acessos_homonimos):
    _nome, fontes, ambientes = acessos_homonimos
    with TestClient(app) as cliente:
        params = {"fonte_id": fontes[1][0], "ambiente": ambientes[1]}
        permissoes = []
        for pagina in (1, 2, 3):
            resposta = cliente.get("/api/seguranca/matriz", params={
                **params, "pagina": pagina, "tamanho": 1,
            }, headers=VIEWER)
            itens = _itens(resposta, "matriz")
            assert resposta.json()["total"] == 2
            assert len(itens) == (1 if pagina < 3 else 0)
            assert all(item["FonteId"] == fontes[1][0] for item in itens)
            permissoes.extend(item["NomePermissao"] for item in itens)
        assert set(permissoes) == {"SELECT", "UPDATE"}
        csv_resposta = cliente.get("/api/seguranca/matriz/csv", params=params, headers=VIEWER)
        csv_itens = _itens(csv_resposta, "matriz/csv")
        assert len(csv_itens) == 2
        assert list(csv_itens[0])[-2:] == ["FonteId", "TipoConcedido"]
        assert {item["FonteId"] for item in csv_itens} == {str(fontes[1][0])}
        assert {item["NomePermissao"] for item in csv_itens} == set(permissoes)


def test_acessos_recusam_contexto_invalido_sem_ampliar_resultados():
    with TestClient(app) as cliente:
        for endpoint, _quantidade in ENDPOINTS:
            for params in ({"ambiente": "UX4_DESCONHECIDO"}, {"ambiente": ""}, {"fonte_id": 0}):
                resposta = cliente.get(f"/api/seguranca/{endpoint}", params=params, headers=VIEWER)
                assert resposta.status_code == 422, resposta.text


def test_views_seguranca_anexam_fonte_id_sem_mover_colunas(fontes_homonimas):
    _nome, _fontes, cur, _conn = fontes_homonimas
    colunas_anteriores = {
        "vMatrizAcesso": ["NomeFonte", "Ambiente", "NomeServidor", "NomeBanco", "NomeConcedido",
                         "NomePermissao", "EstadoPermissao", "DescricaoClasse", "NomeSecuravel",
                         "NomeConcedente", "ConcedidoDesde", "NomeConcedidoBusca", "ObjetoId"],
        "vAltoPrivilegio": ["Escopo", "NomeFonte", "Ambiente", "NomeServidor", "NomeBanco",
                           "NomeRole", "NomeMembro", "Desde"],
        "vPermissaoServidor": ["NomeFonte", "Ambiente", "NomeServidor", "NomeConcedido", "TipoConcedido",
                              "NomePermissao", "EstadoPermissao", "ClasseSecuravel", "NomeSecuravel",
                              "NomeConcedente", "ConcedidoDesde"],
        "vMembroRole": ["Escopo", "NomeFonte", "Ambiente", "NomeServidor", "NomeBanco",
                        "NomeRole", "NomeMembro", "Desde"],
        "vPrincipalRisco": ["Tipo", "NomeFonte", "Ambiente", "NomeServidor", "NomeBanco",
                            "NomePrincipal", "TipoPrincipal", "Detalhe"],
    }
    novas = {
        "vMatrizAcesso": ["TipoConcedido"],
        "vAltoPrivilegio": ["TipoMembro", "TipoRole", "OrigemAcesso"],
        "vMembroRole": ["TipoMembro", "TipoRole"],
    }
    for view, anteriores in colunas_anteriores.items():
        cur.execute(f"SELECT TOP (0) * FROM pub.{view}")
        # A identidade granular e anexada somente aos fatos de banco; a ordem
        # anterior continua sendo parte do contrato publico.
        identidade = [] if view == "vPermissaoServidor" else ["RecursoBancoId"]
        assert [coluna[0] for coluna in cur.description] == [
            *anteriores, "FonteId", *novas.get(view, []), *identidade,
        ]
