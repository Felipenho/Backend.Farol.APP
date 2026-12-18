"""Espaco por geracao, mantendo legado desconhecido fora dos grants BANCO."""
from datetime import timedelta

import pytest
from conftest import TEST_DB, _connect
from test_acl_curadoria_administracao import _cliente
from test_acl_curadoria_banco import mundo_banco, recriar_banco, usuario  # noqa: F401
from test_autorizacao_granular_sql import concessao

from govweb.autorizacao import Perfil

RESUMO = "/api/operacao/crescimento/resumo"


@pytest.fixture
def espaco_geracoes(mundo_banco, monkeypatch):  # noqa: F811 (fixture importada)
    a, b, c = mundo_banco
    with _connect(TEST_DB) as conn:
        instante = conn.execute("SELECT SYSUTCDATETIME()").fetchval()
        for numero, banco in enumerate((a, b, c)):
            for segundo, usado in ((1, 100), (2, 120)):
                conn.execute(
                    "INSERT oper.TamanhoBanco(BancoDadosId,ExecucaoId,UsadoKB,CapturadoEm,"
                    "RecursoBancoId,FonteIdObservada) VALUES(?,?,?,?,?,?)",
                    banco["banco"], banco["execucao"], (usado + numero * 1000) * 1024,
                    instante + timedelta(seconds=segundo), banco["rid"], banco["fonte"],
                )
        conn.execute(
            "INSERT oper.TamanhoBanco(BancoDadosId,ExecucaoId,UsadoKB,CapturadoEm) VALUES(?,?,?,?)",
            a["banco"], a["execucao"], 900 * 1024, instante,
        )
    novo = recriar_banco(a)
    with _connect(TEST_DB) as conn:
        for segundo, usado in ((3, 50), (4, 60)):
            conn.execute(
                "INSERT oper.TamanhoBanco(BancoDadosId,ExecucaoId,UsadoKB,CapturadoEm,"
                "RecursoBancoId,FonteIdObservada) VALUES(?,?,?,?,?,?)",
                novo["banco"], novo["execucao"], usado * 1024,
                instante + timedelta(seconds=segundo), novo["rid"], novo["fonte"],
            )
    monkeypatch.setattr("govweb.rotas_crescimento._agora", lambda: instante + timedelta(seconds=10))
    return a, novo, b, c, instante


def _serie(banco):
    return f'/api/operacao/crescimento/bancos/{banco["banco"]}/serie'


def _get(client, url=RESUMO, **params):
    resposta = client.get(url, params={"granularidade": "hora", **params})
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def test_grant_banco_atual_nao_ve_geracao_antiga_irmaos_ou_null(espaco_geracoes):
    antigo, novo, irmao, outra, _ = espaco_geracoes
    with _cliente(usuario(concessao(1, banco=novo["rid"]))) as client:
        resumo = _get(client, tamanho=1, pagina=99, incluir_removidos=True)
        assert resumo["total"] == 1 and resumo["pagina"] == 1 and resumo["pagina_ajustada"]
        item = resumo["itens"][0]
        assert item["RecursoBancoId"] == novo["rid"] and item["BancoDadosId"] == antigo["banco"]
        assert item["ultimo"]["UsadoMiB"] == 60 and item["variacao"]["AbsolutaMiB"] == 10
        for alvo in (irmao, outra):
            assert client.get(_serie(alvo), params={"recurso_banco_id": alvo["rid"]}).status_code == 404
        assert client.get(_serie(novo), params={"apenas_sem_identidade": True}).status_code == 404
        assert client.get(_serie(antigo), params={"recurso_banco_id": antigo["rid"],
                                                "incluir_removidos": True}).status_code == 404


def test_grant_da_geracao_encerrada_consulta_apenas_sua_historia(espaco_geracoes):
    antigo, novo, *_ = espaco_geracoes
    with _cliente(usuario(concessao(1, banco=antigo["rid"]))) as client:
        assert _get(client)["total"] == 0
        resumo = _get(client, incluir_removidos=True)
        assert resumo["total"] == 1 and resumo["itens"][0]["RecursoBancoId"] == antigo["rid"]
        serie = _get(client, _serie(antigo), recurso_banco_id=antigo["rid"], incluir_removidos=True)
        assert serie["total"] == 2
        assert [p["UsadoMiB"] for p in serie["itens"]] == [100, 120]
        assert {p["TrechoId"] for p in serie["itens"]} == {f'banco:{antigo["rid"]}'}
        assert client.get(_serie(novo), params={"recurso_banco_id": novo["rid"]}).status_code == 404


def test_permissao_ampla_nao_mistura_geracoes_nem_legado_na_serie(espaco_geracoes):
    antigo, novo, irmao, _, _ = espaco_geracoes
    with _cliente(usuario(concessao(1, fonte=antigo["fonte"]))) as client:
        resumo = _get(client, fonte_id=antigo["fonte"], incluir_removidos=True)
        assert resumo["total"] == 4
        assert {i["RecursoBancoId"] for i in resumo["itens"]} == {
            None, antigo["rid"], novo["rid"], irmao["rid"],
        }
        ambigua = client.get(_serie(novo), params={"incluir_removidos": True})
        assert ambigua.status_code == 409, ambigua.text
        legado = _get(client, _serie(novo), apenas_sem_identidade=True)
        assert legado["total"] == 1 and legado["itens"][0]["RecursoBancoId"] is None
        novo_dados = _get(client, _serie(novo), recurso_banco_id=novo["rid"])
        assert novo_dados["total"] == 2
        assert novo_dados["itens"][-1]["variacao_anterior"]["AbsolutaMiB"] == 10
        invalida = client.get(_serie(novo), params={"recurso_banco_id": novo["rid"],
                                                   "apenas_sem_identidade": True})
        assert invalida.status_code == 422


def test_comparacao_na_borda_da_pagina_usa_mesma_geracao(espaco_geracoes):
    _, novo, *_ = espaco_geracoes
    with _cliente(usuario(concessao(1, banco=novo["rid"]))) as client:
        primeira = _get(client, _serie(novo), recurso_banco_id=novo["rid"], tamanho=1)
        segunda = _get(client, _serie(novo), recurso_banco_id=novo["rid"], tamanho=1, pagina=2)
        assert primeira["itens"][0]["variacao_anterior"]["Motivo"] == "SEM_BASE"
        assert segunda["itens"][0]["variacao_anterior"]["BaseEm"] == primeira["itens"][0]["ObservadoEm"]
        assert segunda["itens"][0]["variacao_anterior"]["AbsolutaMiB"] == 10


def test_rollup_antigo_nao_substitui_pico_da_nova_geracao_no_mesmo_dia(espaco_geracoes):
    antigo, novo, _, _, instante = espaco_geracoes
    with _connect(TEST_DB) as conn:
        conn.execute(
            "INSERT oper.TamanhoBancoDiarioRecurso(RecursoBancoId,BancoDadosId,FonteIdObservada,"
            "Data,UsadoKB,Amostras,InicioEvidenciaEm,FimEvidenciaEm) VALUES(?,?,?,?,?,2,?,?)",
            antigo["rid"], antigo["banco"], antigo["fonte"], instante.date(), 777 * 1024,
            instante, instante + timedelta(seconds=2),
        )
    with _cliente(usuario(concessao(1, fonte=novo["fonte"]))) as client:
        resumo = _get(client, granularidade="dia", fonte_id=novo["fonte"], incluir_removidos=True)
        valores = {i["RecursoBancoId"]: i["ultimo"]["UsadoMiB"] for i in resumo["itens"]}
        assert valores[antigo["rid"]] == 777 and valores[novo["rid"]] == 60
    with _cliente(usuario(concessao(1, banco=novo["rid"]))) as client:
        dados = _get(client, granularidade="dia", incluir_removidos=True)
        assert dados["total"] == 1 and dados["itens"][0]["ultimo"]["UsadoMiB"] == 60


def test_admin_escopo_nao_recebe_leitura_implicita_de_espaco(espaco_geracoes):
    from govweb.autorizacao import LimitesDelegacao
    _, novo, *_ = espaco_geracoes
    grant = concessao(1, Perfil.ADMIN_ESCOPO, banco=novo["rid"],
                      delegacao=LimitesDelegacao(frozenset({Perfil.LEITOR_CATALOGO})))
    with _cliente(usuario(grant)) as client:
        assert client.get(RESUMO).status_code == 403
        assert client.get(_serie(novo), params={"recurso_banco_id": novo["rid"]}).status_code == 404
