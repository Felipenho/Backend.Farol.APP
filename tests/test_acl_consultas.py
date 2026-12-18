"""ACL03: consultas centrais com identidades, recortes e capacidades distintos.

SQL Server descartavel; nenhuma coleta ou credencial de fonte real.
"""
from __future__ import annotations

import csv
import io
import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_acl_leituras_especializadas import panorama_multidominio as panorama_multidominio
from test_multifonte import fontes_homonimas as fontes_homonimas

from govweb.autorizacao import Atribuicao, Escopo, Perfil, Politica, TipoEscopo
from govweb.main import app
from govweb.seguranca import obter_usuario_atual


def grant(perfil, fonte=None, ambiente=None, identificador=1):
    escopo = (Escopo(TipoEscopo.AMBIENTE, ambiente=ambiente) if ambiente else
              Escopo(TipoEscopo.FONTE, fonte_id=fonte) if fonte else Escopo(TipoEscopo.GLOBAL))
    return Atribuicao(identificador, perfil, escopo)


@pytest.fixture
def acesso(monkeypatch):
    def entrar(*atribuicoes, revisao=1, ativa=True):
        user = SimpleNamespace(email="acl-consultas@teste", sujeito_id="teste:acl-consultas",
                               papel="VIEWER", politica=Politica(revisao, ativa, atribuicoes))
        monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: user)
        return user
    with TestClient(app) as cliente:
        yield cliente, entrar


def ok(resposta):
    assert resposta.status_code == 200, resposta.text
    return resposta.json()


def csv_itens(resposta):
    assert resposta.status_code == 200, resposta.text
    return list(csv.DictReader(io.StringIO(resposta.content.decode("utf-8-sig")), delimiter=";"))


def test_catalogo_isola_todos_niveis_contagens_paginas_e_nomes_homonimos(fontes_homonimas, acesso):
    nome, fontes, cur, conn = fontes_homonimas
    cliente, entrar = acesso
    for indice in (0, 1):
        fid, *_ = fontes[indice]
        entrar(grant(Perfil.LEITOR_CATALOGO, fid))
        raiz = ok(cliente.get("/api/catalogo/arvore"))
        assert raiz["total"] == 1
        assert {r["FonteId"] for r in raiz["itens"]} == {fid}
        # The hidden homonym must not cause global 409 ambiguity.
        por_nome = ok(cliente.get("/api/catalogo/arvore", params={"fonte": nome}))
        assert por_nome["fonte_id_resolvido"] == fid
        for filtros in ({}, {"banco": "BancoA8"}, {"banco": "BancoA8", "esquema": "dbo"}):
            dados = ok(cliente.get("/api/catalogo/arvore", params={"fonte_id": fid, **filtros}))
            assert dados["total"] == 1
            alheio = ok(cliente.get("/api/catalogo/arvore",
                                   params={"fonte_id": fontes[1-indice][0], **filtros}))
            assert alheio["total"] == 0
        tipos = ok(cliente.get("/api/catalogo/tipos",
                               params={"fonte_id": fid, "banco": "BancoA8", "esquema": "dbo"}))
        assert tipos["total"] == 1
        busca = ok(cliente.get("/api/catalogo/busca", params={"q": "cpf", "tamanho": 1}))
        assert busca["total"] == 1 and busca["itens"][0]["ColunaId"] == fontes[indice][6]
        assert busca["itens"][0]["EhPii"] is None
        pagina = ok(cliente.get("/api/catalogo/busca", params={"q": "cpf", "pagina": 2, "tamanho": 1}))
        assert pagina["total"] == 1 and pagina["itens"] == []
        for ambiente in ("PRD", "ACL_INEXISTENTE"):
            assert ok(cliente.get("/api/catalogo/arvore", params={"ambiente": ambiente}))["total"] == 0
    entrar(grant(Perfil.LEITOR_CATALOGO, ambiente="DEV"))
    assert cliente.get("/api/catalogo/arvore", params={"fonte": nome}).status_code == 409
    cur.execute("UPDATE ctrl.Fonte SET Ambiente='HMG' WHERE FonteId=?", fontes[0][0])
    conn.commit()
    visiveis = {f["FonteId"] for f in ok(cliente.get("/api/catalogo/arvore"))["itens"]}
    assert fontes[0][0] not in visiveis and fontes[1][0] in visiveis
    entrar(grant(Perfil.LEITOR_CATALOGO, fontes[0][0]), revisao=2)
    assert ok(cliente.get("/api/catalogo/arvore"))["total"] == 1
    entrar(revisao=3)
    assert cliente.get("/api/catalogo/arvore").status_code == 403
    assert ok(cliente.get("/api/fontes"))["itens"] == []


def test_contexto_minimo_dto_e_administrador_ve_colecao_vazia(fontes_homonimas, acesso):
    _, fontes, cur, conn = fontes_homonimas
    cliente, entrar = acesso
    token = uuid.uuid4().hex
    colecoes = []
    try:
        for sufixo in ("raiz", "visivel", "oculta", "vazia"):
            parent = colecoes[0] if colecoes and sufixo != "vazia" else None
            colecoes.append(int(cur.execute(
                "INSERT ctrl.Colecao(Nome,ColecaoPaiId) OUTPUT INSERTED.ColecaoId VALUES(?,?)",
                f"acl-{token}-{sufixo}", parent,
            ).fetchval()))
        for dados, colecao in zip(fontes, colecoes[1:3], strict=True):
            cur.execute("UPDATE ctrl.Fonte SET ColecaoId=?, Descricao=? WHERE FonteId=?",
                        colecao, "configuracao-restrita", dados[0])
        conn.commit()
        entrar(grant(Perfil.ANALISTA_ACESSOS, fontes[0][0]))
        lista = ok(cliente.get("/api/fontes"))
        assert lista["versao_contrato"] == 3 and lista["total"] == 1
        item = lista["itens"][0]
        assert item["FonteId"] == fontes[0][0]
        assert item["Descricao"] is item["CredencialId"] is item["EstaAtiva"] is item["versao_fonte"] is None
        detalhe = ok(cliente.get(f"/api/fontes/{fontes[0][0]}"))
        assert detalhe["instancia"] is detalhe["bancos"] is detalhe["saude_por_dominio"] is None
        assert detalhe["teste_conexao"] is detalhe["credencial"] is None
        assert detalhe["areas_disponiveis"]["acessos"] is True
        visiveis = {r["ColecaoId"] for r in ok(cliente.get("/api/colecoes"))["itens"]}
        assert visiveis == set(colecoes[:2])
        assert {r["Sigla"] for r in ok(cliente.get("/api/ambientes"))["itens"]} == {"DEV"}
        assert cliente.get(f"/api/fontes/{fontes[1][0]}").status_code == 404
        entrar(grant(Perfil.EXPORTADOR, fontes[0][0]))
        assert ok(cliente.get("/api/fontes"))["total"] == 0
        assert ok(cliente.get("/api/ambientes"))["itens"] == []
        entrar(grant(Perfil.GESTOR_FONTES, fontes[0][0]))
        gestor = ok(cliente.get(f"/api/fontes/{fontes[0][0]}"))
        assert gestor["Descricao"] == "configuracao-restrita" and gestor["versao_fonte"].startswith("f1:")
        assert gestor["bancos"] is gestor["saude_por_dominio"] is None
        entrar(grant(Perfil.ADMINISTRADOR))
        assert set(colecoes) <= {r["ColecaoId"] for r in ok(cliente.get("/api/colecoes"))["itens"]}
    finally:
        conn.rollback()
        for dados in fontes:
            cur.execute("UPDATE ctrl.Fonte SET ColecaoId=NULL WHERE FonteId=?", dados[0])
        for cid in reversed(colecoes):
            cur.execute("DELETE ctrl.Colecao WHERE ColecaoId=?", cid)
        conn.commit()


def test_privacidade_campo_filtro_diagrama_e_acessos_nao_ampliam_escopos(panorama_multidominio, acesso):
    _, fontes, _, _ = panorama_multidominio
    cliente, entrar = acesso
    a, b = fontes
    entrar(grant(Perfil.LEITOR_CATALOGO, a[0]),
           grant(Perfil.CURADOR_PRIVACIDADE, b[0], identificador=2))
    busca = ok(cliente.get("/api/catalogo/busca", params={"q": "cpf"}))
    assert busca["total"] == 1 and busca["itens"][0]["EhPii"] is None
    assert ok(cliente.get("/api/catalogo/busca", params={"q": "cpf", "so_pii": True}))["total"] == 0
    assert {r["FonteId"] for r in ok(cliente.get("/api/lgpd/colunas-sensiveis"))["itens"]} == {b[0]}
    assert cliente.get(f"/api/catalogo/ativos/{a[5]}/classificacao").status_code == 403
    assert ok(cliente.get(f"/api/catalogo/ativos/{b[5]}/classificacao"))["total"] == 1
    assert cliente.get(f"/api/catalogo/ativos/{b[5]}").status_code == 403
    colunas = ok(cliente.get(f"/api/catalogo/ativos/{a[5]}/colunas"))
    assert colunas["itens"][0]["EstaMascarada"] is colunas["itens"][0]["EstaCriptografada"] is None
    diagrama = ok(cliente.get("/api/catalogo/diagrama",
                             params={"fonte_id": a[0], "banco": "BancoA8", "esquema": "dbo"}))
    assert diagrama["pii"] is None and diagrama["tabelas"][0]["colunas"][0]["ehPii"] is None
    entrar(grant(Perfil.LEITOR_CATALOGO, a[0]))
    assert cliente.get("/api/catalogo/busca", params={"q": "cpf", "so_pii": True}).status_code == 403
    entrar(grant(Perfil.LEITOR_CATALOGO, a[0]), grant(Perfil.CURADOR_PRIVACIDADE, a[0], identificador=2))
    assert ok(cliente.get("/api/catalogo/busca", params={"q": "cpf", "so_pii": True}))["total"] == 1
    assert ok(cliente.get("/api/catalogo/busca", params={"q": "ClienteA8"}))["itens"][0]["EhPii"] == 1
    entrar(grant(Perfil.ANALISTA_ACESSOS, a[0]))
    assert len(ok(cliente.get(f"/api/catalogo/ativos/{a[5]}/acessos"))["itens"]) == 1
    assert cliente.get(f"/api/catalogo/ativos/{b[5]}/acessos").status_code == 404
    assert cliente.get("/api/catalogo/arvore").status_code == 403


def test_matrizes_todas_superficies_e_export_intersecao(panorama_multidominio, acesso):
    nome, fontes, _, _ = panorama_multidominio
    cliente, entrar = acesso
    for n in (0, 1):
        entrar(grant(Perfil.ANALISTA_ACESSOS, fontes[n][0]))
        for caminho in ("matriz", "alto-privilegio", "permissoes-servidor", "membros-role", "principais-risco"):
            dados = ok(cliente.get("/api/seguranca/" + caminho, params={"fonte": nome}))
            assert all(r["FonteId"] == fontes[n][0] for r in dados["itens"])
            oculto = ok(cliente.get("/api/seguranca/" + caminho, params={"fonte_id": fontes[1-n][0]}))
            assert oculto["itens"] == []
        matriz = ok(cliente.get("/api/seguranca/matriz", params={"tamanho": 1, "pagina": 2}))
        assert matriz["total"] == 1 and matriz["itens"] == []
        assert cliente.get("/api/seguranca/matriz/csv").status_code == 403
        entrar(grant(Perfil.ANALISTA_ACESSOS, fontes[n][0]),
               grant(Perfil.EXPORTADOR, fontes[1-n][0], identificador=2))
        assert csv_itens(cliente.get("/api/seguranca/matriz/csv")) == []
        entrar(grant(Perfil.ANALISTA_ACESSOS, fontes[n][0]),
               grant(Perfil.EXPORTADOR, fontes[n][0], identificador=2))
        assert {int(r["FonteId"]) for r in csv_itens(cliente.get("/api/seguranca/matriz/csv"))} == {fontes[n][0]}


def test_ids_ocultos_e_desconhecidos_e_perfis_pareados(fontes_homonimas, acesso):
    _, fontes, _, _ = fontes_homonimas
    cliente, entrar = acesso
    entrar(grant(Perfil.LEITOR_CATALOGO, fontes[0][0]),
           grant(Perfil.CURADOR_PRIVACIDADE, fontes[0][0], identificador=2),
           grant(Perfil.ANALISTA_ACESSOS, fontes[0][0], identificador=3))
    for sufixo in ("", "/colunas", "/estrutura", "/classificacao", "/linhagem",
                   "/linhagem-grafo", "/impacto", "/acessos", "/historico"):
        ok(cliente.get(f"/api/catalogo/ativos/{fontes[0][5]}{sufixo}"))
        for oid in (fontes[1][5], 9223372036854775807):
            assert cliente.get(f"/api/catalogo/ativos/{oid}{sufixo}").status_code == 404
    entrar(grant(Perfil.OPERADOR_COLETAS, fontes[0][0]),
           grant(Perfil.LEITOR_CATALOGO, fontes[1][0], identificador=2))
    for caminho in ("/api/execucoes", "/api/operacao/saude", "/api/operacao/backup"):
        dados = ok(cliente.get(caminho))
        assert dados["itens"] and {r["FonteId"] for r in dados["itens"]} == {fontes[0][0]}
    for caminho in ("/api/agendas", "/api/janelas"):
        ok(cliente.get(caminho))
    assert cliente.get(f"/api/execucoes/{fontes[1][1]}").status_code == 403
    assert cliente.get(f"/api/catalogo/ativos/{fontes[0][5]}").status_code == 403
    assert cliente.get("/api/operacao/alertas").status_code == 403
    assert cliente.get("/api/operacao/crescimento").status_code == 404
    resumo = ok(cliente.get("/api/insights/resumo"))
    assert resumo["objetos_catalogados"] == resumo["colunas_catalogadas"] == resumo["fontes_ativas"] == 1
    assert resumo["pii_pendentes"] is resumo["alto_privilegio"] is resumo["scheduler"] is None
    tendencias = ok(cliente.get("/api/insights/tendencias"))
    assert tendencias["crescimento"] is None
    assert sum(r["Qtde"] for r in tendencias["execucoes"]) == 1
    entrar(grant(Perfil.LEITOR_CATALOGO, fontes[0][0]))
    assert ok(cliente.get("/api/insights/resumo"))["execucoes_24h"] is None
    entrar(grant(Perfil.ADMINISTRADOR))
    assert isinstance(ok(cliente.get("/api/insights/resumo"))["scheduler"], dict)
    assert cliente.get("/api/operacao/crescimento").status_code == 404
    ok(cliente.get("/api/operacao/alertas"))


def test_diagnosticos_exigem_dominio_e_exportacao_no_mesmo_recurso(fontes_homonimas, acesso):
    _, fontes, cur, conn = fontes_homonimas
    cliente, entrar = acesso
    fid, eid, *_ = fontes[0]
    try:
        cur.execute("UPDATE ctrl.ExecucaoColeta SET MensagemErro='payload-privado-acl' WHERE ExecucaoId=?", eid)
        cur.execute("INSERT ctrl.LinhaDescartada(ExecucaoId,Entidade,CodigoMotivo,Detalhe) "
                    "VALUES(?,'cat.Coluna','SEM_OBJETO','payload-privado-acl')", eid)
        conn.commit()
        entrar(grant(Perfil.OPERADOR_COLETAS, fid))
        detalhe = ok(cliente.get(f"/api/execucoes/{eid}"))
        assert detalhe["MensagemErro"] is None and detalhe["descartes"] is None
        assert detalhe["erros"] is detalhe["reconciliacao"] is None
        assert detalhe["versao_contrato"] == 3 and detalhe["diagnostico_disponivel"] is False
        for caminho in ("/api/execucoes", "/api/operacao/saude",
                        f"/api/operacao/saude/fontes/{fid}/escopos"):
            resposta = cliente.get(caminho)
            assert "payload-privado-acl" not in resposta.text
            assert all(item["diagnostico_disponivel"] is False for item in resposta.json()["itens"])
        entrar(grant(Perfil.OPERADOR_COLETAS, fid),
               grant(Perfil.EXPORTADOR, fid, identificador=2))
        assert cliente.get(f"/api/execucoes/{eid}/descartes/csv").status_code == 403
        entrar(grant(Perfil.OPERADOR_COLETAS, fid),
               grant(Perfil.LEITOR_CATALOGO, fid, identificador=2))
        permitido = cliente.get(f"/api/execucoes/{eid}")
        assert "payload-privado-acl" in permitido.text
        assert permitido.json()["diagnostico_disponivel"] is True
        assert permitido.json()["versao_contrato"] == 3
        assert cliente.get(f"/api/execucoes/{eid}/descartes/csv").status_code == 403
        entrar(grant(Perfil.OPERADOR_COLETAS, fid),
               grant(Perfil.LEITOR_CATALOGO, fid, identificador=2),
               grant(Perfil.EXPORTADOR, fid, identificador=3))
        assert "payload-privado-acl" in cliente.get(f"/api/execucoes/{eid}/descartes/csv").text
        entrar(grant(Perfil.OPERADOR_COLETAS, fontes[1][0]))
        assert cliente.get(f"/api/execucoes/{eid}").status_code == 404
    finally:
        conn.rollback()
        cur.execute("DELETE ctrl.LinhaDescartada WHERE ExecucaoId=?", eid)
        conn.commit()


def test_historico_nao_revela_versao_privada_por_total_diff_hash_ou_atual(fontes_homonimas, acesso):
    _, fontes, cur, conn = fontes_homonimas
    cliente, entrar = acesso
    fid, _, _, _, _, oid, cid = fontes[0]
    cur.execute("UPDATE cat.Coluna SET Descricao='descricao publica acl' WHERE ColunaId=?", cid)
    conn.commit()
    entrar(grant(Perfil.LEITOR_CATALOGO, fid))
    antes = ok(cliente.get(f"/api/catalogo/ativos/{oid}/historico"))
    assert antes["areas_disponiveis"] == {"catalogo": True, "privacidade": False}
    assert antes["filtro_efetivo"] == "catalogo"
    cur.execute("UPDATE cat.Coluna SET EstaMascarada=1 WHERE ColunaId=?", cid)
    conn.commit()
    depois = ok(cliente.get(f"/api/catalogo/ativos/{oid}/historico"))
    assert antes == depois
    assert cliente.get(f"/api/catalogo/ativos/{oid}/historico", params={"tipo": "lgpd"}).status_code == 403
    entrar(grant(Perfil.CURADOR_PRIVACIDADE, fid))
    assert ok(cliente.get(f"/api/catalogo/ativos/{oid}/historico"))["itens"] == []
    assert cliente.get(f"/api/catalogo/ativos/{oid}/historico", params={"tipo": "catalogo"}).status_code == 403
    entrar(grant(Perfil.LEITOR_CATALOGO, fid), grant(Perfil.CURADOR_PRIVACIDADE, fid, identificador=2))
    completo = ok(cliente.get(f"/api/catalogo/ativos/{oid}/historico", params={"tipo": "catalogo"}))
    assert completo["total"] > antes["total"]


def test_linhagem_oculta_externos_e_aplica_export_antes_do_grafo(fontes_homonimas, acesso):
    _, fontes, cur, conn = fontes_homonimas
    cliente, entrar = acesso
    fid, eid, _, _, esquema, raiz, _ = fontes[0]
    filho = None
    try:
        filho = int(cur.execute(
            "INSERT cat.Objeto(EsquemaId,ObjetoIdOrigem,NomeObjeto,TipoObjeto,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId) "
            "OUTPUT INSERTED.ObjetoId VALUES(?,702,'FilhoACL','U',HASHBYTES('SHA2_256','filho'),?,?)",
            esquema, eid, eid,
        ).fetchval())
        cur.execute(
            "INSERT linh.DependenciaObjeto(ObjetoReferenciadorId,ObjetoReferenciadoId,EsquemaReferenciado,"
            "EntidadeReferenciada,EstaResolvida,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId) "
            "VALUES(?,?,'dbo','FilhoACL',1,HASHBYTES('SHA2_256','acl-link'),?,?)", raiz, filho, eid, eid,
        )
        cur.execute(
            "INSERT linh.DependenciaObjeto(ObjetoReferenciadorId,ServidorReferenciado,EntidadeReferenciada,"
            "EstaResolvida,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId) "
            "VALUES(?,'servidor-oculto-acl','ativo-oculto-acl',0,HASHBYTES('SHA2_256','acl-ext'),?,?)", raiz, eid, eid,
        )
        conn.commit()
        entrar(grant(Perfil.LEITOR_CATALOGO, fid))
        direta = ok(cliente.get(f"/api/catalogo/ativos/{raiz}/linhagem"))
        assert direta["total_depende_de"] == 1 and direta["depende_de"][0]["ObjetoDestinoId"] == filho
        grafo = ok(cliente.get(f"/api/catalogo/ativos/{raiz}/linhagem-grafo"))
        assert {n["ObjetoId"] for n in grafo["nos"]} == {raiz, filho}
        impacto = ok(cliente.get(f"/api/catalogo/ativos/{raiz}/impacto", params={"direcao": "upstream"}))
        assert impacto["total"] == 1 and impacto["itens"][0]["ObjetoId"] == filho
        assert "oculto-acl" not in str((direta, grafo, impacto))
        assert cliente.get(f"/api/catalogo/ativos/{raiz}/impacto/csv").status_code == 403
        entrar(grant(Perfil.LEITOR_CATALOGO, fid),
               grant(Perfil.EXPORTADOR, fontes[1][0], identificador=2))
        assert cliente.get(f"/api/catalogo/ativos/{raiz}/impacto/csv").status_code == 403
        entrar(grant(Perfil.LEITOR_CATALOGO, fid),
               grant(Perfil.EXPORTADOR, fid, identificador=2))
        rows = csv_itens(cliente.get(f"/api/catalogo/ativos/{raiz}/impacto/csv", params={"direcao": "upstream"}))
        assert {int(r["ObjetoId"]) for r in rows} == {filho}
    finally:
        conn.rollback()
        cur.execute("DELETE linh.DependenciaObjeto WHERE ObjetoReferenciadorId=?", raiz)
        if filho:
            cur.execute("DELETE cat.Objeto WHERE ObjetoId=?", filho)
        conn.commit()
