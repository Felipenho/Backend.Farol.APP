"""Regressoes UX16: recorte de ambiente e selecao da privacidade no SQL isolado."""
from contextlib import closing

import pytest
from conftest import TEST_DB, _connect
from test_api import DEV_VIEWER, _fonte_homonima_privacidade_temporaria, cliente

ROTAS = [
    "/api/lgpd/colunas-sensiveis", "/api/lgpd/curadoria",
    "/api/lgpd/curadoria/ids", "/api/lgpd/curadoria/padroes", "/api/lgpd/cobertura",
]


@pytest.mark.parametrize("ambiente", ["", "   ", "INVALIDO_UX16", "a/b"])
def test_ambiente_invalido_nao_amplia_leitura_privacidade(ambiente):
    for rota in ROTAS:
        resposta = cliente.get(rota, params={"ambiente": ambiente}, headers=DEV_VIEWER)
        assert resposta.status_code == 422, (rota, resposta.text)


def test_recorte_de_ambiente_identidade_observada_faceta_e_ids():
    with _fonte_homonima_privacidade_temporaria() as ids:
        with closing(_connect(TEST_DB)) as con:
            con.execute(
                "UPDATE ctrl.Fonte SET Ambiente = 'HMG', NomeServidor = N'cadastro-atual-ux16' "
                "WHERE FonteId = ?", ids["FonteId"],
            )
        recorte = {"ambiente": "hmg", "fonte_id": ids["FonteId"], "status": "TODOS"}
        for rota in ROTAS:
            r = cliente.get(rota, params=recorte, headers=DEV_VIEWER)
            assert r.status_code == 200, (rota, r.text)
            assert r.json()["ambiente_aplicado"] == "HMG"
            itens = r.json()["itens"]
            assert len(itens) == 1, (rota, itens)
            if "FonteId" in itens[0]:
                assert itens[0]["FonteId"] == ids["FonteId"]
                assert itens[0]["Ambiente"] == "HMG"
                assert itens[0]["NomeServidor"] == "suite-host,1433"

            vazio = cliente.get(
                rota, params={**recorte, "ambiente": "DEV"}, headers=DEV_VIEWER,
            )
            assert vazio.status_code == 200, vazio.text
            assert vazio.json()["itens"] == [], (rota, vazio.text)
            if "total" in vazio.json():
                assert vazio.json()["total"] == 0

        filtro = {**recorte, "q": "DadoPessoalHomonimo", "padrao": "privacidade_homonima"}
        fila = cliente.get("/api/lgpd/curadoria", params=filtro, headers=DEV_VIEWER).json()
        selecao = cliente.get("/api/lgpd/curadoria/ids", params=filtro, headers=DEV_VIEWER).json()
        assert fila["total"] == selecao["total"] == 1
        assert selecao["limitado"] is False
        assert selecao["itens"] == [{
            "CandidatoPiiId": ids["CandidatoPiiId"], "ColunaId": ids["ColunaId"],
            "RecursoBancoId": None,
        }]
        for rota in ["/api/lgpd/curadoria", "/api/lgpd/curadoria/ids", "/api/lgpd/curadoria/padroes"]:
            r = cliente.get(rota, params={**filtro, "q": "naoexistenteux16"}, headers=DEV_VIEWER)
            assert r.json()["itens"] == [], (rota, r.text)
        faceta = cliente.get(
            "/api/lgpd/curadoria/padroes", params={**filtro, "status": "CONFIRMADO"},
            headers=DEV_VIEWER,
        )
        assert faceta.json()["itens"] == []


def test_cobertura_paginada_soma_recorte():
    with _fonte_homonima_privacidade_temporaria() as ids:
        filtro = {"ambiente": "DEV", "fonte_id": ids["FonteId"]}
        primeira = cliente.get("/api/lgpd/cobertura", params=filtro, headers=DEV_VIEWER)
        assert primeira.json()["ambiente_aplicado"] == "DEV"
        assert primeira.json()["total"] == 1
        sem_ambiente = cliente.get("/api/lgpd/cobertura",
                                  params={"fonte_id": ids["FonteId"]}, headers=DEV_VIEWER)
        assert {"itens", "total", "pagina", "tamanho", "totais"} <= set(sem_ambiente.json())
        r = cliente.get(
            "/api/lgpd/cobertura",
            params={**filtro, "pagina": 2, "tamanho": 1},
            headers=DEV_VIEWER,
        )
        assert r.status_code == 200, r.text
        dados = r.json()
        assert dados["ambiente_aplicado"] == "DEV"
        assert dados["itens"] == []  # pagina alem do fim; total/indicadores nao somem
        assert dados["total"] == dados["totais"]["Total"] == 1
        assert dados["totais"]["Colunas"] == 1
        assert dados["totais"]["Pendentes"] == 1


def test_ids_de_curadoria_limite_500_mesma_ordem_da_listagem():
    with _fonte_homonima_privacidade_temporaria() as ids:
        with closing(_connect(TEST_DB)) as con:
            con.execute("""
                INSERT INTO clsf.CandidatoPii
                    (ColunaId, PadraoDetectado, CategoriaLgpd, Confianca,
                     ExecucaoDeteccaoId, StatusRevisao)
                SELECT TOP (501) ?, CONCAT(N'ux16_limite_', ROW_NUMBER() OVER (ORDER BY (SELECT NULL))),
                       'PESSOAL', 98,
                       (SELECT MIN(ExecucaoId) FROM ctrl.ExecucaoColeta), 'PENDENTE'
                FROM sys.all_objects
            """, ids["ColunaId"])
        try:
            params = {"fonte_id": ids["FonteId"], "ambiente": "DEV", "tamanho": 500}
            fila = cliente.get("/api/lgpd/curadoria", params=params, headers=DEV_VIEWER).json()
            selecao = cliente.get("/api/lgpd/curadoria/ids", params=params, headers=DEV_VIEWER).json()
            assert fila["total"] == selecao["total"] == 502
            assert len(selecao["itens"]) == 500 and selecao["limitado"] is True
            assert [i["CandidatoPiiId"] for i in fila["itens"]] == [
                i["CandidatoPiiId"] for i in selecao["itens"]
            ]
        finally:
            with closing(_connect(TEST_DB)) as con:
                con.execute(
                    "DELETE FROM clsf.CandidatoPii WHERE ColunaId = ? "
                    "AND PadraoDetectado LIKE N'ux16[_]limite[_]%'", ids["ColunaId"],
                )
