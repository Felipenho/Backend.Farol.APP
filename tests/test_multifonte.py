"""A8/ADR-0028: contrato API com duas SQLSERVER e rotulos totalmente homonimos.

Esta fixture de apresentacao e sintetica; a coleta real e o isolamento do
soft-delete sao exercitados em collector/tests/test_multifonte.py. Nenhuma
das duas provas substitui o piloto em instancias/redes independentes.
"""
from __future__ import annotations

import uuid
from contextlib import closing

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb.main import app

VIEWER = {"X-Dev-Email": "a8@teste", "X-Dev-Papel": "VIEWER"}


@pytest.fixture
def fontes_homonimas():
    nome = f"a8-fonte-{uuid.uuid4().hex[:12]}"
    fontes = []
    with closing(_connect(TEST_DB)) as conn:
        conn.autocommit = False
        cur = conn.cursor()
        try:
            for n in (1, 2):
                row = cur.execute("""
                    SET NOCOUNT ON;
                    DECLARE @FonteId INT, @ExecId BIGINT, @InstId INT, @BancoId INT,
                            @EsquemaId INT, @ObjetoId BIGINT, @ColunaId BIGINT;
                    INSERT INTO ctrl.Fonte (TipoFonte, NomeFonte, NomeServidor, Ambiente)
                    VALUES ('SQLSERVER', ?, ?, 'DEV');
                    SET @FonteId = SCOPE_IDENTITY();
                    EXEC ctrl.sp_IniciarExecucao @FonteId=@FonteId, @Dominio='CATALOGO',
                        @NomeColetor='fixture-a8', @ExecucaoId=@ExecId OUTPUT;
                    INSERT INTO cat.Instancia
                        (FonteId, NomeServidor, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                    VALUES (@FonteId, 'instancia-compartilhada-a8', HASHBYTES('SHA2_256','inst-a8'), @ExecId, @ExecId);
                    SET @InstId = SCOPE_IDENTITY();
                    INSERT INTO cat.BancoDados
                        (InstanciaId, NomeBanco, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                    VALUES (@InstId, 'BancoA8', HASHBYTES('SHA2_256','banco-a8'), @ExecId, @ExecId);
                    SET @BancoId = SCOPE_IDENTITY();
                    INSERT INTO cat.Esquema
                        (BancoDadosId, NomeEsquema, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                    VALUES (@BancoId, 'dbo', HASHBYTES('SHA2_256','esquema-a8'), @ExecId, @ExecId);
                    SET @EsquemaId = SCOPE_IDENTITY();
                    INSERT INTO cat.Objeto
                        (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, HashLinha,
                         PrimeiraExecucaoId, UltimaExecucaoId)
                    VALUES (@EsquemaId, 701, 'ClienteA8', 'U', HASHBYTES('SHA2_256','objeto-a8'), @ExecId, @ExecId);
                    SET @ObjetoId = SCOPE_IDENTITY();
                    INSERT INTO cat.Coluna
                        (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado, TamanhoMaximo, HashLinha,
                         PrimeiraExecucaoId, UltimaExecucaoId)
                    VALUES (@ObjetoId, 'cpf', 1, 'varchar', 11, HASHBYTES('SHA2_256','coluna-a8'), @ExecId, @ExecId);
                    SET @ColunaId = SCOPE_IDENTITY();
                    EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=@ExecId, @Status='CONCLUIDO';
                    SELECT @FonteId, @ExecId, @InstId, @BancoId, @EsquemaId, @ObjetoId, @ColunaId;
                """, nome, f"{nome}-{n},1433").fetchone()
                fontes.append(tuple(map(int, row)))
                while cur.nextset():
                    pass
            conn.commit()
            yield nome, fontes, cur, conn
        finally:
            conn.rollback()  # desfaz qualquer setup/edicao incompleta antes da limpeza
            for fonte, execucao, instancia, banco, esquema, objeto, coluna in reversed(fontes):
                cur.execute("""
                    DELETE FROM cat.Coluna WHERE ColunaId=?;
                    DELETE FROM cat.Objeto WHERE ObjetoId=?;
                    DELETE FROM cat.Esquema WHERE EsquemaId=?;
                    DELETE FROM cat.BancoDados WHERE BancoDadosId=?;
                    DELETE FROM cat.Instancia WHERE InstanciaId=?;
                    DELETE FROM ctrl.ExecucaoColeta WHERE ExecucaoId=?;
                    DELETE FROM ctrl.Fonte WHERE FonteId=?;
                """, coluna, objeto, esquema, banco, instancia, execucao, fonte)
            conn.commit()
            cur.close()


def test_api_isola_fontes_sql_homonimas_e_recusa_rotulo_ambiguo(fontes_homonimas):
    nome, fontes, cur, conn = fontes_homonimas
    with TestClient(app) as cliente:
        raiz = cliente.get("/api/catalogo/arvore", headers=VIEWER)
        assert raiz.status_code == 200, raiz.text
        homonimas = [item for item in raiz.json()["itens"] if item["Nome"] == nome]
        assert {item["FonteId"] for item in homonimas} == {f[0] for f in fontes}
        assert len({(item["Nome"], item["Ambiente"], item["NomeServidor"]) for item in homonimas}) == 1

        for fonte, _execucao, _instancia, _banco, _esquema, objeto, coluna in fontes:
            resposta = cliente.get(
                "/api/catalogo/busca", params={"fonte_id": fonte, "q": "cpf"}, headers=VIEWER,
            )
            assert resposta.status_code == 200, resposta.text
            assert resposta.json()["total"] == 1
            item = resposta.json()["itens"][0]
            assert (item["FonteId"], item["ObjetoId"], item["ColunaId"]) == (fonte, objeto, coluna)
            assert (item["NomeBanco"], item["NomeEsquema"], item["NomeObjeto"], item["NomeColuna"]) == (
                "BancoA8", "dbo", "ClienteA8", "cpf",
            )

        ambigua = cliente.get(
            "/api/catalogo/busca", params={"fonte": nome, "q": "cpf"}, headers=VIEWER,
        )
        assert ambigua.status_code == 409
        assert "fonte_id" in ambigua.json()["detail"]

        # Publicacao ausente em A nao pode esconder o homonimo ainda presente em B.
        cur.execute("UPDATE cat.Coluna SET EstaPresente=0 WHERE ColunaId=?", fontes[0][6])
        cur.execute("UPDATE cat.Objeto SET EstaPresente=0 WHERE ObjetoId=?", fontes[0][5])
        conn.commit()
        totais = []
        for fonte, *_resto in fontes:
            resposta = cliente.get(
                "/api/catalogo/busca", params={"fonte_id": fonte, "q": "cpf"}, headers=VIEWER,
            )
            assert resposta.status_code == 200, resposta.text
            totais.append(resposta.json()["total"])
        assert totais == [0, 1]


def test_cabecalho_preserva_contexto_por_id_em_homonimos_e_tombstone(fontes_homonimas):
    """O contexto vem da fonte do ativo, inclusive apos remocao de um ancestral."""
    nome, fontes, cur, conn = fontes_homonimas
    ambientes = ("DEV", "HMG")
    servidores = ("instancia-contexto-a8-1", "instancia-contexto-a8-2")
    for dados, ambiente, servidor in zip(fontes, ambientes, servidores, strict=True):
        cur.execute("UPDATE ctrl.Fonte SET Ambiente=? WHERE FonteId=?", ambiente, dados[0])
        cur.execute("UPDATE cat.Instancia SET NomeServidor=? WHERE InstanciaId=?", servidor, dados[2])
    conn.commit()

    campos = ("FonteId", "NomeFonte", "Ambiente", "NomeServidor", "TipoFonte", "ObjetoId")
    with TestClient(app) as cliente:
        for dados, ambiente, servidor in zip(fontes, ambientes, servidores, strict=True):
            fonte_id, objeto_id = dados[0], dados[5]
            esperado = (fonte_id, nome, ambiente, servidor, "SQLSERVER", objeto_id)
            geral = cliente.get(f"/api/catalogo/ativos/{objeto_id}", headers=VIEWER)
            assert geral.status_code == 200, geral.text
            assert tuple(geral.json()[campo] for campo in campos) == esperado
            assert geral.json()["EstaNoCatalogo"] is True
            # O outro consumidor do cabecalho usa o mesmo contexto canonico.
            linhagem = cliente.get(f"/api/catalogo/ativos/{objeto_id}/linhagem", headers=VIEWER)
            assert linhagem.status_code == 200, linhagem.text
            assert tuple(linhagem.json()["objeto"][campo] for campo in campos) == esperado

        # Ambiente e contexto cadastral atual, nao uma fotografia da coleta.
        # Remover o banco nao autoriza usar o homonimo da outra fonte como fallback.
        cur.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?", fontes[0][0])
        cur.execute("UPDATE cat.BancoDados SET EstaPresente=0 WHERE BancoDadosId=?", fontes[0][3])
        conn.commit()
        removido = cliente.get(f"/api/catalogo/ativos/{fontes[0][5]}", headers=VIEWER)
        assert removido.status_code == 200, removido.text
        assert tuple(removido.json()[campo] for campo in campos) == (
            fontes[0][0], nome, "PRD", servidores[0], "SQLSERVER", fontes[0][5],
        )
        assert removido.json()["EstaNoCatalogo"] is False
        assert removido.json()["qtde_colunas"] == 0
        assert removido.json()["perfil"] is None
        assert cliente.get(
            f"/api/catalogo/ativos/{fontes[0][5]}/colunas", headers=VIEWER,
        ).status_code == 404
        presente = cliente.get(f"/api/catalogo/ativos/{fontes[1][5]}", headers=VIEWER)
        assert presente.status_code == 200, presente.text
        assert presente.json()["EstaNoCatalogo"] is True
        assert tuple(presente.json()[campo] for campo in campos) == (
            fontes[1][0], nome, "HMG", servidores[1], "SQLSERVER", fontes[1][5],
        )


@pytest.fixture
def catalogo_em_ambientes(fontes_homonimas):
    nome, fontes, cur, conn = fontes_homonimas
    token = uuid.uuid4().hex[:8]
    ambientes = (f"UX2A_{token}", f"UX2B_{token}")
    try:
        for n, (dados, ambiente) in enumerate(zip(fontes, ambientes, strict=True)):
            cur.execute(
                "INSERT INTO ctrl.Ambiente (Sigla, Nome, EhProducao, Ativo) VALUES (?, ?, ?, ?)",
                ambiente, f"Ambiente sintetico UX02 {n}", n, 1 - n,
            )
            cur.execute("UPDATE ctrl.Fonte SET Ambiente=? WHERE FonteId=?", ambiente, dados[0])
            cur.execute("UPDATE cat.Coluna SET NomeColuna='ClienteA8_Campo' WHERE ColunaId=?", dados[6])
        conn.commit()
        yield nome, fontes, ambientes
    finally:
        conn.rollback()
        for dados in fontes:
            cur.execute("UPDATE ctrl.Fonte SET Ambiente='DEV' WHERE FonteId=?", dados[0])
        for ambiente in ambientes:
            cur.execute("DELETE FROM ctrl.Ambiente WHERE Sigla=?", ambiente)
        conn.commit()


def test_catalogo_ambiente_filtra_todos_os_niveis_inclusive_inativo(catalogo_em_ambientes):
    _nome, fontes, ambientes = catalogo_em_ambientes
    with TestClient(app) as cliente:
        for dados, ambiente in zip(fontes, ambientes, strict=True):
            raiz = cliente.get("/api/catalogo/arvore", params={"ambiente": ambiente}, headers=VIEWER)
            assert raiz.status_code == 200, raiz.text
            assert raiz.json()["total"] == 1
            assert [(item["FonteId"], item["Ambiente"], item["Objetos"])
                    for item in raiz.json()["itens"]] == [(dados[0], ambiente, 1)]
            niveis = (
                ({}, "banco", "BancoA8"),
                ({"banco": "BancoA8"}, "esquema", "dbo"),
                ({"banco": "BancoA8", "esquema": "dbo", "tamanho": 1}, "objeto", "ClienteA8"),
            )
            for descendentes, nivel, nome_esperado in niveis:
                params = {"fonte_id": dados[0], "ambiente": ambiente, **descendentes}
                resposta = cliente.get("/api/catalogo/arvore", params=params, headers=VIEWER)
                assert resposta.status_code == 200, resposta.text
                assert resposta.json()["nivel"] == nivel
                assert resposta.json()["total"] == 1
                assert [item["Nome"] for item in resposta.json()["itens"]] == [nome_esperado]
                # Um ID de outra fonte nao muda o recorte nem escolhe o homonimo.
                params["fonte_id"] = next(f[0] for f in fontes if f[0] != dados[0])
                vazia = cliente.get("/api/catalogo/arvore", params=params, headers=VIEWER)
                assert vazia.status_code == 200, vazia.text
                assert vazia.json()["total"] == 0
                assert vazia.json()["itens"] == []


def test_catalogo_ambiente_filtra_busca_antes_do_total_e_da_paginacao(catalogo_em_ambientes):
    _nome, fontes, ambientes = catalogo_em_ambientes
    with TestClient(app) as cliente:
        for dados, ambiente in zip(fontes, ambientes, strict=True):
            itens = []
            for pagina in (1, 2, 3):
                resposta = cliente.get("/api/catalogo/busca", params={
                    "q": "ClienteA8", "ambiente": f" {ambiente.lower()} ",
                    "pagina": pagina, "tamanho": 1,
                }, headers=VIEWER)
                assert resposta.status_code == 200, resposta.text
                assert resposta.json()["total"] == 2
                assert len(resposta.json()["itens"]) == (1 if pagina < 3 else 0)
                itens.extend(resposta.json()["itens"])
            assert {item["TipoResultado"] for item in itens} == {"objeto", "coluna"}
            assert {(item["FonteId"], item["Ambiente"]) for item in itens} == {(dados[0], ambiente)}

        todos = cliente.get("/api/catalogo/busca", params={"q": "ClienteA8"}, headers=VIEWER)
        assert todos.status_code == 200, todos.text
        assert {item["FonteId"] for item in todos.json()["itens"]} == {f[0] for f in fontes}
        assert todos.json()["total"] == 4
        vazia = cliente.get("/api/catalogo/busca", params={
            "q": "ClienteA8", "fonte_id": fontes[1][0], "ambiente": ambientes[0],
        }, headers=VIEWER)
        assert vazia.status_code == 200, vazia.text
        assert vazia.json()["total"] == 0
        assert vazia.json()["itens"] == []


@pytest.mark.parametrize("ambiente", ["", " ", "X" * 21, "bad space", "UX2_DESCONHECIDO"])
def test_catalogo_recusa_ambiente_invalido_sem_ampliar_busca(ambiente):
    with TestClient(app) as cliente:
        for endpoint, extras in (("arvore", {}), ("busca", {"q": "ClienteA8"})):
            resposta = cliente.get(f"/api/catalogo/{endpoint}", params={
                "ambiente": ambiente, **extras,
            }, headers=VIEWER)
            assert resposta.status_code == 422, resposta.text


def test_catalogo_ambiente_nao_redefine_identidade_legada_ambigua(catalogo_em_ambientes):
    nome, fontes, ambientes = catalogo_em_ambientes
    with TestClient(app) as cliente:
        for endpoint, extras in (("arvore", {}), ("busca", {"q": "ClienteA8"})):
            params = {"fonte": nome, "ambiente": ambientes[0], **extras}
            ambigua = cliente.get(f"/api/catalogo/{endpoint}", params=params, headers=VIEWER)
            assert ambigua.status_code == 409, ambigua.text
            canonica = cliente.get(f"/api/catalogo/{endpoint}", params={
                **params, "fonte_id": fontes[0][0],
            }, headers=VIEWER)
            assert canonica.status_code == 200, canonica.text
            assert canonica.json()["total"] > 0


def test_execucoes_ambiente_preserva_inativo_paginacao_e_intersecao(catalogo_em_ambientes):
    nome, fontes, ambientes = catalogo_em_ambientes
    with TestClient(app) as cliente:
        for dados, ambiente in zip(fontes, ambientes, strict=True):
            params = {"ambiente": f" {ambiente.lower()} ", "tamanho": 1}
            resposta = cliente.get("/api/execucoes", params=params, headers=VIEWER)
            assert resposta.status_code == 200, resposta.text
            corpo = resposta.json()
            assert corpo["versao_contrato"] == 2
            assert corpo["total"] == 1
            assert [(item["FonteId"], item["ExecucaoId"], item["Ambiente"], item["NomeFonte"])
                    for item in corpo["itens"]] == [(dados[0], dados[1], ambiente, nome)]
            segunda_pagina = cliente.get("/api/execucoes", params={
                **params, "pagina": 2,
            }, headers=VIEWER)
            assert segunda_pagina.status_code == 200, segunda_pagina.text
            assert segunda_pagina.json()["total"] == 1
            assert segunda_pagina.json()["itens"] == []
            outra_fonte = next(f[0] for f in fontes if f[0] != dados[0])
            vazia = cliente.get("/api/execucoes", params={
                **params, "fonte_id": outra_fonte,
            }, headers=VIEWER)
            assert vazia.status_code == 200, vazia.text
            assert vazia.json()["total"] == 0
            assert vazia.json()["itens"] == []
