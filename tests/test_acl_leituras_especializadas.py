"""ACL03: isolamento HTTP/SQL em inventario, espaco, saude e panorama.

A autenticacao e substituida por duas identidades com snapshots conhecidos.
As consultas usam o SQL Server descartavel e os mesmos grants da API.
"""
from __future__ import annotations

import csv
import io
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_crescimento_api import espaco as espaco
from test_inventario_consulta import inventario as inventario
from test_multifonte import fontes_homonimas as fontes_homonimas

from govweb.autorizacao import Atribuicao, Escopo, Perfil, Politica, TipoEscopo
from govweb.main import app
from govweb.seguranca import obter_usuario_atual


def _grant(identificador, perfil, *, fonte_id=None, ambiente=None):
    escopo = Escopo(TipoEscopo.AMBIENTE, ambiente=ambiente) if ambiente else (
        Escopo(TipoEscopo.FONTE, fonte_id=fonte_id) if fonte_id else Escopo(TipoEscopo.GLOBAL)
    )
    return Atribuicao(identificador, perfil, escopo)


@pytest.fixture
def acesso_cliente(monkeypatch):
    def entrar(*atribuicoes, revisao=1):
        usuario = SimpleNamespace(
            email="leitura-acl@teste", sujeito_id="teste:leitura-acl", papel="VIEWER",
            politica=Politica(revisao, True, tuple(atribuicoes)),
        )
        monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: usuario)
        return usuario
    with TestClient(app) as cliente:
        yield cliente, entrar


def test_inventario_duas_pessoas_nao_compartilham_itens_totais_csv_ou_detalhes(inventario, acesso_cliente):
    fontes, _ = inventario
    cliente, entrar = acesso_cliente
    ids = {}
    for indice in (0, 1):
        entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fontes[indice]),
               _grant(2, Perfil.EXPORTADOR, fonte_id=fontes[indice]))
        resposta = cliente.get("/api/inventario/sqlserver", params={"pagina": 999, "tamanho": 1})
        assert resposta.status_code == 200, resposta.text
        dados = resposta.json()
        assert dados["total"] == 2
        assert dados["pagina"] == 2 and dados["pagina_ajustada"]
        assert dados["fontes_no_recorte"] == 1 and dados["fontes_sem_inventario"] == 0
        assert {i["FonteId"] for i in dados["itens"]} == {fontes[indice]}
        ids[indice] = dados["itens"][0]["InventarioBancoId"]
        exportacao = cliente.get("/api/inventario/sqlserver/csv")
        assert exportacao.status_code == 200, exportacao.text
        linhas = list(csv.DictReader(io.StringIO(exportacao.content.decode("utf-8-sig")), delimiter=";"))
        assert {int(linha["FonteId"]) for linha in linhas} == {fontes[indice]}
        assert len(linhas) == 2
        filtro_alheio = cliente.get("/api/inventario/sqlserver", params={"fonte_id": fontes[1 - indice]})
        assert filtro_alheio.status_code == 200
        assert filtro_alheio.json()["total"] == filtro_alheio.json()["fontes_no_recorte"] == 0
    for indice in (0, 1):
        entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fontes[indice]))
        for sufixo in ("", "/listeners"):
            assert cliente.get(f"/api/inventario/sqlserver/{ids[indice]}{sufixo}").status_code == 200
            oculto = cliente.get(f"/api/inventario/sqlserver/{ids[1 - indice]}{sufixo}")
            inexistente = cliente.get(f"/api/inventario/sqlserver/9223372036854775807{sufixo}")
            assert oculto.status_code == inexistente.status_code == 404
            assert oculto.json()["detail"] == inexistente.json()["detail"]


def test_inventario_sem_observacao_e_exportacao_nao_ampliam_escopo(inventario, acesso_cliente):
    fontes, _ = inventario
    cliente, entrar = acesso_cliente
    entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fontes[2]))
    vazio = cliente.get("/api/inventario/sqlserver")
    assert vazio.status_code == 200, vazio.text
    assert vazio.json()["total"] == 0 and vazio.json()["fontes_sem_inventario"] == 1
    assert cliente.get("/api/inventario/sqlserver/csv").status_code == 403
    entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fontes[0]),
           _grant(2, Perfil.EXPORTADOR, fonte_id=fontes[1]))
    exportacao = cliente.get("/api/inventario/sqlserver/csv")
    assert exportacao.status_code == 200, exportacao.text
    assert list(csv.DictReader(io.StringIO(exportacao.content.decode("utf-8-sig")), delimiter=";")) == []
    entrar(_grant(1, Perfil.CURADOR_PRIVACIDADE, fonte_id=fontes[0]))
    assert cliente.get("/api/inventario/sqlserver").status_code == 403


def test_filtro_ambiente_invisivel_e_inexistente_sao_iguais(inventario, acesso_cliente):
    fontes, _ = inventario
    cliente, entrar = acesso_cliente
    entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fontes[0]),
           _grant(2, Perfil.OPERADOR_COLETAS, fonte_id=fontes[0]))
    for caminho in ("/api/inventario/sqlserver", "/api/operacao/crescimento/resumo",
                    "/api/operacao/saude/fontes", "/api/operacao/saude/backups",
                    "/api/operacao/saude/contagens"):
        respostas = [cliente.get(caminho, params={"ambiente": ambiente})
                     for ambiente in ("PRD", "ACL_NAO_EXISTE")]
        assert [r.status_code for r in respostas] == [200, 200], [r.text for r in respostas]
        if caminho == "/api/operacao/crescimento/resumo":
            assert respostas[0].json()["total"] == respostas[1].json()["total"] == 0
        else:
            assert respostas[0].json() == respostas[1].json()


def test_espaco_lista_serie_e_fonte_movida_respeitam_pessoa(espaco, acesso_cliente):
    cliente, entrar = acesso_cliente
    for indice in (0, 1):
        fonte, _instancia, banco, _execucao = espaco["fontes"][indice]
        entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fonte))
        resumo = cliente.get("/api/operacao/crescimento/resumo",
                             params={"granularidade": "hora", "pagina": 999, "tamanho": 1})
        assert resumo.status_code == 200, resumo.text
        assert resumo.json()["total"] == 1 and resumo.json()["pagina"] == 1
        assert resumo.json()["itens"][0]["BancoDadosId"] == banco
        serie = cliente.get(f"/api/operacao/crescimento/bancos/{banco}/serie",
                            params={"granularidade": "hora", "pagina": 2, "tamanho": 1})
        assert serie.status_code == 200, serie.text
        assert serie.json()["total"] == 2 and serie.json()["itens"][0]["variacao_anterior"]["AbsolutaMiB"] == -50
        banco_alheio = espaco["fontes"][1 - indice][2]
        assert cliente.get(f"/api/operacao/crescimento/bancos/{banco_alheio}/serie").status_code == 404
    fonte, _instancia, banco, _execucao = espaco["fontes"][0]
    entrar(_grant(1, Perfil.LEITOR_CATALOGO, ambiente=espaco["ambientes"][0]))
    espaco["cur"].execute("UPDATE ctrl.Fonte SET Ambiente=? WHERE FonteId=?", espaco["ambientes"][1], fonte)
    espaco["conn"].commit()
    assert cliente.get("/api/operacao/crescimento/resumo").json()["total"] == 0
    assert cliente.get(f"/api/operacao/crescimento/bancos/{banco}/serie").status_code == 404
    entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fonte), revisao=2)
    assert cliente.get(f"/api/operacao/crescimento/bancos/{banco}/serie").status_code == 200


def test_saude_e_backups_separam_operacao_de_catalogo(fontes_homonimas, acesso_cliente):
    _nome, fontes, _cur, _conn = fontes_homonimas
    cliente, entrar = acesso_cliente
    entrar(_grant(1, Perfil.OPERADOR_COLETAS, fonte_id=fontes[0][0]),
           _grant(2, Perfil.LEITOR_CATALOGO, fonte_id=fontes[1][0]))
    for caminho in ("/api/operacao/saude/fontes", "/api/operacao/saude/backups"):
        resposta = cliente.get(caminho)
        assert resposta.status_code == 200, resposta.text
        assert resposta.json()["total"] == 1
        assert {r["FonteId"] for r in resposta.json()["itens"]} == {fontes[0][0]}
        alheio = cliente.get(caminho, params={"fonte_id": fontes[1][0]})
        assert alheio.status_code == 200 and alheio.json()["total"] == 0
    contagens = cliente.get("/api/operacao/saude/contagens")
    assert contagens.status_code == 200, contagens.text
    assert contagens.json()["fontes"] == contagens.json()["bancos"] == 1
    assert cliente.get(f"/api/operacao/saude/fontes/{fontes[0][0]}/escopos").status_code == 200
    assert cliente.get(f"/api/operacao/saude/fontes/{fontes[1][0]}/escopos").status_code == 403
    entrar(_grant(1, Perfil.OPERADOR_COLETAS, fonte_id=fontes[1][0]))
    assert cliente.get(f"/api/operacao/saude/fontes/{fontes[0][0]}/escopos").status_code == 404
    entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fontes[0][0]))
    assert cliente.get("/api/operacao/saude/fontes").status_code == 403


@pytest.fixture
def panorama_multidominio(fontes_homonimas):
    nome, fontes, cur, conn = fontes_homonimas
    execucoes = []
    try:
        for dados in fontes:
            f, eid, _i, banco, _esquema, objeto, coluna = dados
            cur.execute(
                "INSERT clsf.CandidatoPii(ColunaId,PadraoDetectado,CategoriaLgpd,Confianca,ExecucaoDeteccaoId,StatusRevisao) "
                "VALUES(?,'acl-panorama','PESSOAL',90,?,'PENDENTE')", coluna, eid,
            )
            cur.execute(
                "INSERT seg.Permissao(BancoDadosId,NomeConcedido,NomePermissao,EstadoPermissao,DescricaoClasse,"
                "ObjetoId,NomeSecuravel,UltimaExecucaoId) VALUES(?,'conta-acl','SELECT','GRANT','OBJECT_OR_COLUMN',?,'dbo.ClienteA8',?)",
                banco, objeto, eid,
            )
            execucoes.append(int(cur.execute(
                "INSERT ctrl.ExecucaoColeta(FonteId,Dominio,Status) OUTPUT INSERTED.ExecucaoId "
                "VALUES(?,'SEGURANCA','FALHOU')", f,
            ).fetchval()))
        conn.commit()
        yield nome, fontes, cur, conn
    finally:
        conn.rollback()
        for dados in fontes:
            cur.execute("DELETE clsf.CandidatoPii WHERE ColunaId=?", dados[6])
            cur.execute("DELETE seg.Permissao WHERE BancoDadosId=?", dados[3])
        for execucao in execucoes:
            cur.execute("DELETE ctrl.ExecucaoColeta WHERE ExecucaoId=?", execucao)
        conn.commit()


def test_panorama_catalogo_nao_revela_privacidade_acessos_ou_operacao(panorama_multidominio, acesso_cliente):
    nome, fontes, _cur, _conn = panorama_multidominio
    cliente, entrar = acesso_cliente
    entrar(_grant(1, Perfil.LEITOR_CATALOGO, fonte_id=fontes[0][0]))
    lista = cliente.get("/api/panorama", params={"ambiente": "DEV", "q": nome, "tamanho": 1, "pagina": 99})
    assert lista.status_code == 200, lista.text
    dados = lista.json()
    assert dados["total"] == 1 and dados["pagina"] == 1
    assert dados["resumo"] == {"Fontes": 1, "Bancos": 1, "CandidatosPendentes": None}
    item = dados["itens"][0]
    assert item["FonteId"] == fontes[0][0]
    assert item["Objetos"] == item["Bancos"] == 1
    assert item["CandidatosPendentes"] is None and item["SegurancaExecucaoId"] is None
    assert item["SegurancaStatus"] is None and item["EstaAtiva"] is None
    assert item["areas_disponiveis"] == {
        "catalogo": True, "privacidade": False, "acessos": False, "operacao": False, "gestao": False,
    }
    detalhe = cliente.get(f"/api/panorama/fontes/{fontes[0][0]}", params={"ambiente": "DEV"})
    assert detalhe.status_code == 200, detalhe.text
    banco = detalhe.json()["itens"][0]
    assert banco["Objetos"] == banco["Colunas"] == 1
    assert banco["CandidatosPendentes"] is banco["PermissoesRegistradas"] is None
    assert banco["ColunasComMarcacao"] is banco["ColunasComRotulo"] is None
    assert detalhe.json()["dominios"] is None
    assert detalhe.json()["fonte"]["areas_disponiveis"]["operacao"] is False
    assert cliente.get(f"/api/panorama/fontes/{fontes[1][0]}", params={"ambiente": "DEV"}).status_code == 404
    assert cliente.get("/api/panorama", params={"ambiente": "DEV", "situacao": "atencao"}).status_code == 403
    for ambiente in ("PRD", "ACL_NAO_EXISTE"):
        assert cliente.get("/api/panorama", params={"ambiente": ambiente}).status_code == 404


def test_panorama_perfil_em_uma_fonte_nao_vaza_campos_da_outra(panorama_multidominio, acesso_cliente):
    nome, fontes, _cur, _conn = panorama_multidominio
    cliente, entrar = acesso_cliente
    entrar(_grant(1, Perfil.OPERADOR_COLETAS, fonte_id=fontes[0][0]),
           _grant(2, Perfil.LEITOR_CATALOGO, fonte_id=fontes[1][0]))
    lista = cliente.get("/api/panorama", params={"ambiente": "DEV", "q": nome})
    assert lista.status_code == 200, lista.text
    itens = {f["FonteId"]: f for f in lista.json()["itens"]}
    assert set(itens) == {f[0] for f in fontes}
    assert itens[fontes[0][0]]["Objetos"] is None
    assert itens[fontes[0][0]]["SegurancaStatus"] == "FALHOU"
    assert itens[fontes[1][0]]["Objetos"] == 1
    assert itens[fontes[1][0]]["SegurancaStatus"] is None
    filtro = cliente.get("/api/panorama", params={"ambiente": "DEV", "q": nome, "situacao": "atencao"})
    assert filtro.status_code == 200, filtro.text
    assert {f["FonteId"] for f in filtro.json()["itens"]} == {fontes[0][0]}
    detalhe = cliente.get(f"/api/panorama/fontes/{fontes[0][0]}", params={"ambiente": "DEV"})
    assert detalhe.status_code == 200, detalhe.text
    assert detalhe.json()["itens"] == [] and detalhe.json()["fonte"]["Bancos"] is None
    assert len(detalhe.json()["dominios"]) == 6


def test_panorama_curador_e_analista_recebem_so_contexto_da_propria_area(panorama_multidominio, acesso_cliente):
    _nome, fontes, _cur, _conn = panorama_multidominio
    cliente, entrar = acesso_cliente
    for perfil, campo, oculto in (
        (Perfil.CURADOR_PRIVACIDADE, "CandidatosPendentes", "PermissoesRegistradas"),
        (Perfil.ANALISTA_ACESSOS, "PermissoesRegistradas", "CandidatosPendentes"),
    ):
        entrar(_grant(1, perfil, fonte_id=fontes[0][0]))
        resposta = cliente.get(f"/api/panorama/fontes/{fontes[0][0]}", params={"ambiente": "DEV"})
        assert resposta.status_code == 200, resposta.text
        dados = resposta.json()
        assert dados["total"] == 1
        assert dados["fonte"]["Objetos"] is None and dados["fonte"]["ServidorObservado"] is None
        assert dados["dominios"] is None
        assert dados["fonte"]["areas_disponiveis"]["operacao"] is False
        assert dados["itens"][0][campo] == 1
        assert dados["itens"][0][oculto] is None and dados["itens"][0]["Colunas"] is None
