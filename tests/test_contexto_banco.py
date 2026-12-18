"""Pais minimos de BANCO; SQL descartavel e politica em memoria, sem grants publicos."""
from datetime import timedelta

import pytest
from fastapi import HTTPException
from test_autorizacao_granular_sql import AGORA, concessao, usuario
from test_autorizacao_granular_sql import geracoes as geracoes

from govweb.acesso_contexto import predicado_contexto_fonte, resolver_contexto_fonte
from govweb.acesso_http import predicado_fonte
from govweb.autorizacao import Perfil
from govweb.db import leitura_snapshot
from govweb.rotas import listar_ambientes, listar_fontes


def _pais(cur, u, g, *, acao="fonte.ler"):
    sql, params = predicado_contexto_fonte(u, "f.FonteId", acao=acao, agora=AGORA)
    return [r[0] for r in cur.execute(
        f"SELECT f.FonteId FROM ctrl.Fonte f WHERE ({sql}) AND f.FonteId IN (?,?) ORDER BY f.FonteId",
        *params, g.a, g.b,
    ).fetchall()]


def test_banco_mostra_so_pai_atual_sem_autorizar_fonte_inteira(geracoes):
    g = geracoes
    u = usuario(concessao(1, banco=g.atual))
    with leitura_snapshot() as cur:
        assert _pais(cur, u, g) == [g.a]
        assert resolver_contexto_fonte(cur, u, g.a) == {"FonteId": g.a, "Ambiente": "HMG"}
        sql, params = predicado_fonte(u, "catalogo.ler", "f.FonteId")
        assert cur.execute(f"SELECT COUNT(*) FROM ctrl.Fonte f WHERE ({sql})", *params).fetchval() == 0
        with pytest.raises(HTTPException) as erro:
            resolver_contexto_fonte(cur, u, g.b)
        assert erro.value.status_code == 404


@pytest.mark.parametrize("alvo", ["antigo", "suspenso"])
def test_geracao_encerrada_ou_suspensa_nao_revela_pai_atual(geracoes, alvo):
    g = geracoes
    with leitura_snapshot() as cur:
        assert _pais(cur, usuario(concessao(1, banco=getattr(g, alvo))), g) == []


def test_contexto_respeita_area_expiracao_e_nao_deriva_de_exportacao(geracoes):
    g = geracoes
    leitor = usuario(concessao(1, banco=g.atual))
    exportador = usuario(concessao(2, Perfil.EXPORTADOR, banco=g.atual))
    expirado = usuario(concessao(3, banco=g.atual, valida_ate=AGORA - timedelta(seconds=1)))
    with leitura_snapshot() as cur:
        assert _pais(cur, leitor, g, acao="privacidade.ler") == []
        assert _pais(cur, leitor, g, acao="catalogo.ler") == [g.a]
        assert _pais(cur, exportador, g) == []
        assert _pais(cur, expirado, g) == []


def test_dto_fonte_parcial_nao_publica_configuracao_ou_capacidade_integral(geracoes):
    g = geracoes
    u = usuario(concessao(1, banco=g.atual))
    resposta = listar_fontes(usuario=u).model_dump()
    assert resposta["versao_contrato"] == 3
    assert resposta["total"] == 1
    fonte = resposta["itens"][0]
    assert fonte["FonteId"] == g.a
    assert fonte["contexto_parcial"] is True
    assert fonte["capacidades"] == []
    assert not any(fonte["areas_disponiveis"].values())
    assert fonte["areas_navegaveis"] == {
        "catalogo": True, "privacidade": False, "acessos": False,
        "operacao": False, "gestao": False,
    }
    for campo in ("Hospedagem", "Localizacao", "ModeloServico", "Descricao", "EstaAtiva",
                  "CredencialId", "versao_fonte"):
        assert fonte[campo] is None
    assert [a["Sigla"] for a in listar_ambientes(usuario=u)["itens"]] == ["HMG"]


def test_alias_interno_nao_pode_sombrear_fonte_externa():
    with pytest.raises(ValueError, match="reservado"):
        predicado_contexto_fonte(usuario(concessao(1, banco=10)), "__farol_contexto_banco.FonteId")
