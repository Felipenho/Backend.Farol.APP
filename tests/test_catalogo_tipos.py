"""UX17: grupos completos por esquema, filtros antes da paginação e contrato v2."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from test_multifonte import VIEWER
from test_multifonte import fontes_homonimas as fontes_homonimas

from govweb.main import app


@pytest.fixture
def catalogo_tipos_publicados(fontes_homonimas):
    _nome, fontes, cur, conn = fontes_homonimas
    fonte, execucao, _instancia, banco, esquema, objeto, _coluna = fontes[0]
    objetos = []
    colunas = []
    esquema_extra = None
    try:
        for ordinal, (nome, tipo, descricao) in enumerate([
            *[(f"TipoTabela{i:03d}", "U", "USER_TABLE") for i in range(55)],
            ("TipoFuncaoEscalar", "FN", "SQL_SCALAR_FUNCTION"),
            ("TipoFuncaoInline", "IF", "SQL_INLINE_TABLE_VALUED_FUNCTION"),
            ("TipoFuncaoTabela", "TF", "SQL_TABLE_VALUED_FUNCTION"),
            ("TipoFuturo", "ZZ", "EXTENSAO_FUTURA"),
            ("Percentual%literal", "U", "USER_TABLE"),
            ("Sublinhado_literal", "U", "USER_TABLE"),
            ("Colchete[literal", "U", "USER_TABLE"),
            ("Comumliteral", "U", "USER_TABLE"),
        ], start=9000):
            row = cur.execute("""
                INSERT INTO cat.Objeto
                  (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, DescricaoTipoObjeto,
                   HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
                OUTPUT INSERTED.ObjetoId
                VALUES (?, ?, ?, ?, ?, HASHBYTES('SHA2_256', ?), ?, ?)
            """, esquema, ordinal, nome, tipo, descricao, nome, execucao, execucao).fetchone()
            objetos.append(int(row[0]))
        # A view tem uma linha por coluna: três colunas continuam sendo um ativo.
        for ordinal in (2, 3):
            colunas.append(int(cur.execute("""
                INSERT INTO cat.Coluna
                  (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado, HashLinha,
                   PrimeiraExecucaoId, UltimaExecucaoId)
                OUTPUT INSERTED.ColunaId
                VALUES (?, ?, ?, 'int', HASHBYTES('SHA2_256', 'ux17'), ?, ?)
            """, objeto, f"extra{ordinal}", ordinal, execucao, execucao).fetchone()[0]))
        esquema_extra = int(cur.execute("""
            INSERT INTO cat.Esquema
              (BancoDadosId, NomeEsquema, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
            OUTPUT INSERTED.EsquemaId
            VALUES (?, 'outro_ux17', HASHBYTES('SHA2_256','ux17'), ?, ?)
        """, banco, execucao, execucao).fetchone()[0])
        objetos.append(int(cur.execute("""
            INSERT INTO cat.Objeto
              (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, HashLinha,
               PrimeiraExecucaoId, UltimaExecucaoId)
            OUTPUT INSERTED.ObjetoId
            VALUES (?, 9900, 'TipoFuncaoForaDoEsquema', 'FN', HASHBYTES('SHA2_256','ux17'), ?, ?)
        """, esquema_extra, execucao, execucao).fetchone()[0]))
        conn.commit()
        yield {"fonte_id": fonte, "banco": "BancoA8", "esquema": "dbo"}, fontes
    finally:
        conn.rollback()
        for coluna_id in colunas:
            cur.execute("DELETE FROM cat.Coluna WHERE ColunaId=?", coluna_id)
        for objeto_id in objetos:
            cur.execute("DELETE FROM cat.Objeto WHERE ObjetoId=?", objeto_id)
        if esquema_extra is not None:
            cur.execute("DELETE FROM cat.Esquema WHERE EsquemaId=?", esquema_extra)
        conn.commit()


def resposta(cliente, endpoint, params):
    resp = cliente.get("/api/catalogo/" + endpoint, params=params, headers=VIEWER)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_grupos_contam_esquema_inteiro_sem_duplicar_colunas_e_preservam_tipos_futuros(catalogo_tipos_publicados):
    escopo, _fontes = catalogo_tipos_publicados
    with TestClient(app) as cliente:
        grupos = resposta(cliente, "tipos", escopo)
        assert grupos["versao_contrato"] == 1
        assert grupos["total"] == 64
        por_codigo = {grupo["Codigo"]: grupo for grupo in grupos["itens"]}
        assert por_codigo == {
            "TABELAS": {"Codigo": "TABELAS", "Nome": "Tabelas", "TiposObjeto": ["U"], "Objetos": 60},
            "FUNCOES": {"Codigo": "FUNCOES", "Nome": "Funções", "TiposObjeto": ["FN", "IF", "TF"], "Objetos": 3},
            "TIPO:ZZ": {"Codigo": "TIPO:ZZ", "Nome": "EXTENSAO_FUTURA", "TiposObjeto": ["ZZ"], "Objetos": 1},
        }
        futuro = resposta(cliente, "arvore", {**escopo, "grupo_tipo": "TIPO:ZZ"})
        assert futuro["filtros_aplicados"] == {"grupo_tipo": "TIPO:ZZ", "tipo_objeto": None, "filtro_nome": ""}
        assert futuro["total"] == 1
        assert futuro["itens"][0]["Nome"] == "TipoFuturo"


def test_filtro_de_tipo_antecede_count_e_paginacao_preservando_v2(catalogo_tipos_publicados):
    escopo, _fontes = catalogo_tipos_publicados
    with TestClient(app) as cliente:
        antigo = resposta(cliente, "arvore", {**escopo, "tamanho": 50})
        assert set(antigo) == {"versao_contrato", "nivel", "itens", "total", "pagina", "tamanho"}
        assert (antigo["versao_contrato"], antigo["nivel"], antigo["total"], len(antigo["itens"])) == (2, "objeto", 64, 50)
        paginas = [resposta(cliente, "arvore", {
            **escopo, "grupo_tipo": "TABELAS", "pagina": pagina, "tamanho": 50,
        }) for pagina in (1, 2)]
        assert [p["total"] for p in paginas] == [60, 60]
        assert [len(p["itens"]) for p in paginas] == [50, 10]
        ids = [item["ObjetoId"] for p in paginas for item in p["itens"]]
        assert len(set(ids)) == 60
        assert all(item["TipoObjeto"].strip() == "U" for p in paginas for item in p["itens"])
        funcoes = resposta(cliente, "arvore", {**escopo, "grupo_tipo": "FUNCOES"})
        assert {item["TipoObjeto"].strip() for item in funcoes["itens"]} == {"FN", "IF", "TF"}
        intersecao = resposta(cliente, "arvore", {**escopo, "grupo_tipo": "FUNCOES", "tipo_objeto": "U"})
        assert intersecao["total"] == 0


def test_nome_literal_filtra_grupos_e_objetos_antes_de_paginar(catalogo_tipos_publicados):
    escopo, _fontes = catalogo_tipos_publicados
    with TestClient(app) as cliente:
        for filtro in ("%literal", "_literal", "[literal"):
            params = {**escopo, "filtro_nome": filtro}
            assert resposta(cliente, "tipos", params)["total"] == 1
            ativos = resposta(cliente, "arvore", params)
            assert ativos["total"] == 1
            assert filtro in ativos["itens"][0]["Nome"]
        params = {**escopo, "filtro_nome": "TipoFuncao"}
        assert resposta(cliente, "tipos", params)["itens"][0]["Codigo"] == "FUNCOES"
        assert resposta(cliente, "arvore", params)["total"] == 3
        assert resposta(cliente, "tipos", {**escopo, "filtro_nome": "inexistente"})["itens"] == []


def test_busca_preserva_esquema_e_grupo_com_todas_as_variantes_de_funcao(catalogo_tipos_publicados):
    escopo, _fontes = catalogo_tipos_publicados
    with TestClient(app) as cliente:
        params = {**escopo, "q": "Tipo", "grupo_tipo": "FUNCOES"}
        busca = resposta(cliente, "busca", params)
        assert busca["filtros_aplicados"] == {"esquema": "dbo", "grupo_tipo": "FUNCOES", "tipo_objeto": None}
        assert busca["total"] == 3
        assert {item["TipoObjeto"].strip() for item in busca["itens"]} == {"FN", "IF", "TF"}
        assert {item["NomeEsquema"] for item in busca["itens"]} == {"dbo"}
        assert resposta(cliente, "busca", {**params, "tipo_objeto": "IF"})["total"] == 1
        sem_esquema = dict(params)
        sem_esquema.pop("esquema")
        assert resposta(cliente, "busca", sem_esquema)["total"] == 4


def test_tipos_respeitam_fonte_ambiente_e_rejeitam_hierarquia_invalida(catalogo_tipos_publicados):
    escopo, fontes = catalogo_tipos_publicados
    with TestClient(app) as cliente:
        assert resposta(cliente, "tipos", {**escopo, "ambiente": " dev "})["total"] == 64
        assert resposta(cliente, "tipos", {**escopo, "ambiente": "HMG"})["total"] == 0
        assert resposta(cliente, "tipos", {**escopo, "fonte_id": fontes[1][0]})["total"] == 1
        for endpoint, params in [
            ("tipos", {**escopo, "ambiente": ""}),
            ("tipos", {**escopo, "ambiente": "INEXISTENTE"}),
            ("tipos", {"fonte_id": escopo["fonte_id"], "banco": "BancoA8"}),
            ("arvore", {"fonte_id": escopo["fonte_id"], "grupo_tipo": "FUNCOES"}),
            ("arvore", {**escopo, "grupo_tipo": "INVALIDO"}),
            ("busca", {"q": "Tipo", "esquema": "dbo"}),
            ("busca", {**escopo, "q": "Tipo", "grupo_tipo": ""}),
        ]:
            assert cliente.get("/api/catalogo/" + endpoint, params=params, headers=VIEWER).status_code == 422
