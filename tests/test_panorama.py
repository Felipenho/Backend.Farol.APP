"""Panorama: recorte de ambiente, contagens publicadas e evidencias distintas."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from test_multifonte import VIEWER
from test_multifonte import catalogo_em_ambientes as catalogo_em_ambientes
from test_multifonte import fontes_homonimas as fontes_homonimas

from govweb.main import app


@pytest.mark.parametrize("params", [{}, {"ambiente": ""}, {"ambiente": "bad space"},
                                   {"ambiente": "NAO_EXISTE_PANORAMA"}, {"ambiente": "DEV", "situacao": "risco"}])
def test_panorama_exige_ambiente_valido_e_nao_amplia_consulta(params):
    with TestClient(app) as cliente:
        assert cliente.get("/api/panorama", params=params, headers=VIEWER).status_code == 422


@pytest.mark.parametrize("id_fonte", ["0", "-1", "2147483648", "texto"])
def test_investigacao_recusa_identidade_invalida(id_fonte):
    with TestClient(app) as cliente:
        assert cliente.get(f"/api/panorama/fontes/{id_fonte}", params={"ambiente": "DEV"},
                           headers=VIEWER).status_code == 422


def test_panorama_autenticado_e_por_ambiente_inclusive_inativo(catalogo_em_ambientes):
    _nome, fontes, ambientes = catalogo_em_ambientes
    with TestClient(app) as cliente:
        assert cliente.get("/api/panorama?ambiente=DEV").status_code == 401
        for fonte, ambiente in zip(fontes, ambientes, strict=True):
            resposta = cliente.get("/api/panorama", params={"ambiente": ambiente.lower()}, headers=VIEWER)
            assert resposta.status_code == 200, resposta.text
            dados = resposta.json()
            assert dados["versao_contrato"] == 1
            assert dados["ambiente"]["Sigla"] == ambiente
            assert dados["resumo"] == {"Fontes": 1, "Bancos": 1, "CandidatosPendentes": 0}
            assert dados["total"] == 1
            assert [(f["FonteId"], f["Objetos"], f["Bancos"]) for f in dados["itens"]] == [(fonte[0], 1, 1)]
            assert dados["itens"][0]["SegurancaStatus"] is None
            detalhe = cliente.get(f"/api/panorama/fontes/{fonte[0]}",
                                  params={"ambiente": ambiente}, headers=VIEWER)
            assert detalhe.status_code == 200, detalhe.text
            item = detalhe.json()["itens"][0]
            assert (item["Objetos"], item["Colunas"], item["PermissoesRegistradas"],
                    item["CandidatosPendentes"]) == (1, 1, 0, 0)
            dominios = {d["Dominio"]: d for d in detalhe.json()["dominios"]}
            assert dominios["CATALOGO"]["UltimaConcluidaId"] == fonte[1]
            assert dominios["SEGURANCA"]["UltimaExecucaoId"] is None
            assert dominios["SEGURANCA"]["UltimaConcluidaEm"] is None
            outra = next(f[0] for f in fontes if f[0] != fonte[0])
            assert cliente.get(f"/api/panorama/fontes/{outra}",
                               params={"ambiente": ambiente}, headers=VIEWER).status_code == 404


def test_busca_literal_paginacao_e_resumo_nao_filtrado(fontes_homonimas):
    nome, fontes, cur, conn = fontes_homonimas
    cur.execute("UPDATE ctrl.Fonte SET NomeFonte=? WHERE FonteId=?", nome + "%_", fontes[0][0])
    conn.commit()
    with TestClient(app) as cliente:
        r = cliente.get("/api/panorama", params={"ambiente": "DEV", "q": nome, "pagina": 99, "tamanho": 1},
                        headers=VIEWER)
        assert r.status_code == 200, r.text
        assert (r.json()["total"], r.json()["pagina"], r.json()["paginas"],
                r.json()["pagina_ajustada"]) == (2, 2, 2, True)
        literal = cliente.get("/api/panorama", params={"ambiente": "DEV", "q": "%_"}, headers=VIEWER)
        assert literal.status_code == 200, literal.text
        assert [f["FonteId"] for f in literal.json()["itens"]] == [fontes[0][0]]
        assert literal.json()["resumo"] == r.json()["resumo"]
        vazia = cliente.get("/api/panorama", params={"ambiente": "DEV", "q": nome + "-ausente",
                                                   "pagina": 99}, headers=VIEWER)
        assert (vazia.json()["total"], vazia.json()["pagina"], vazia.json()["itens"]) == (0, 1, [])


def test_tentativa_falha_nao_substitui_ultima_conclusao(fontes_homonimas):
    _nome, fontes, cur, conn = fontes_homonimas
    fonte_id = fontes[0][0]
    ids = []
    try:
        for status in ("CONCLUIDO", "FALHOU"):
            row = cur.execute("""
                SET NOCOUNT ON;
                DECLARE @id BIGINT;
                EXEC ctrl.sp_IniciarExecucao @FonteId=?, @Dominio='SEGURANCA',
                    @NomeColetor='fixture-panorama', @ExecucaoId=@id OUTPUT;
                EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=@id, @Status=?;
                SELECT @id;
            """, fonte_id, status).fetchone()
            ids.append(int(row[0]))
            while cur.nextset():
                pass
        conn.commit()
        with TestClient(app) as cliente:
            r = cliente.get(f"/api/panorama/fontes/{fonte_id}", params={"ambiente": "DEV"}, headers=VIEWER)
            assert r.status_code == 200, r.text
            d = next(d for d in r.json()["dominios"] if d["Dominio"] == "SEGURANCA")
            assert d["UltimaExecucaoId"] == ids[1]
            assert d["UltimoStatus"] == "FALHOU"
            assert d["UltimaConcluidaId"] == ids[0]
            assert d["UltimaConcluidaEm"] is not None
            lista = cliente.get("/api/panorama", params={"ambiente": "DEV", "situacao": "atencao"},
                                headers=VIEWER)
            assert fonte_id in {f["FonteId"] for f in lista.json()["itens"]}
            concluida = cliente.get("/api/panorama", params={"ambiente": "DEV", "situacao": "concluida"},
                                    headers=VIEWER)
            assert fonte_id not in {f["FonteId"] for f in concluida.json()["itens"]}
    finally:
        conn.rollback()
        for eid in ids:
            cur.execute("DELETE FROM ctrl.ExecucaoColeta WHERE ExecucaoId=?", eid)
        conn.commit()


def test_bancos_vazios_e_contagens_nao_multiplicadas_por_colunas(fontes_homonimas):
    _nome, fontes, cur, conn = fontes_homonimas
    f, eid, ins, _banco, _esquema, objeto, _coluna = fontes[0]
    novo_banco = nova_coluna = None
    try:
        novo_banco = int(cur.execute("""
            INSERT INTO cat.BancoDados (InstanciaId,NomeBanco,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId)
            OUTPUT INSERTED.BancoDadosId
            VALUES (?,N'bancoA8',HASHBYTES('SHA2_256','panorama-vazio'),?,?)
        """, ins, eid, eid).fetchone()[0])
        nova_coluna = int(cur.execute("""
            INSERT INTO cat.Coluna (ObjetoId,NomeColuna,PosicaoOrdinal,TipoDado,TamanhoMaximo,
                                    HashLinha,PrimeiraExecucaoId,UltimaExecucaoId)
            OUTPUT INSERTED.ColunaId
            VALUES (?,N'outra',2,N'varchar',20,HASHBYTES('SHA2_256','panorama-coluna'),?,?)
        """, objeto, eid, eid).fetchone()[0])
        conn.commit()
        with TestClient(app) as cliente:
            r = cliente.get(f"/api/panorama/fontes/{f}", params={"ambiente": "DEV"}, headers=VIEWER)
            assert r.status_code == 200, r.text
            assert r.json()["fonte"]["Objetos"] == 1
            assert r.json()["fonte"]["Bancos"] == 2
            por_nome = {b["NomeBanco"]: b for b in r.json()["itens"]}
            assert (por_nome["BancoA8"]["Objetos"], por_nome["BancoA8"]["Colunas"]) == (1, 2)
            assert (por_nome["bancoA8"]["Objetos"], por_nome["bancoA8"]["Colunas"]) == (0, 0)
            pagina = cliente.get(f"/api/panorama/fontes/{f}",
                                 params={"ambiente": "DEV", "pagina": 99, "tamanho": 1}, headers=VIEWER)
            assert (pagina.json()["total"], pagina.json()["pagina"]) == (2, 2)
    finally:
        conn.rollback()
        if nova_coluna:
            cur.execute("DELETE FROM cat.Coluna WHERE ColunaId=?", nova_coluna)
        if novo_banco:
            cur.execute("DELETE FROM cat.BancoDados WHERE BancoDadosId=?", novo_banco)
        conn.commit()


def test_candidatos_contam_sugestoes_sem_duplicar_objetos_e_colunas(fontes_homonimas):
    nome, fontes, cur, conn = fontes_homonimas
    fonte_id, eid, _ins, banco_id, _esq, objeto_id, coluna_id = fontes[0]
    try:
        cur.execute("""
            INSERT INTO clsf.CandidatoPii
                (ColunaId,PadraoDetectado,CategoriaLgpd,Confianca,ExecucaoDeteccaoId,StatusRevisao)
            VALUES (?,N'panorama-um','PESSOAL',80,?,'PENDENTE'),
                   (?,N'panorama-dois','PESSOAL',90,?,'PENDENTE');
            INSERT INTO seg.Permissao
                (BancoDadosId,NomeConcedido,NomePermissao,EstadoPermissao,
                 DescricaoClasse,ObjetoId,NomeSecuravel,UltimaExecucaoId)
            VALUES (?,N'leitor-panorama','SELECT','GRANT','OBJECT_OR_COLUMN',?,N'dbo.ClienteA8',?);
        """, coluna_id, eid, coluna_id, eid, banco_id, objeto_id, eid)
        conn.commit()
        with TestClient(app) as cliente:
            lista = cliente.get("/api/panorama", params={"ambiente": "DEV", "q": nome}, headers=VIEWER)
            assert lista.status_code == 200, lista.text
            fontes_por_id = {f["FonteId"]: f for f in lista.json()["itens"]}
            assert fontes_por_id[fonte_id]["CandidatosPendentes"] == 2
            assert fontes_por_id[fontes[1][0]]["CandidatosPendentes"] == 0
            detalhe = cliente.get(f"/api/panorama/fontes/{fonte_id}",
                                  params={"ambiente": "DEV"}, headers=VIEWER)
            assert detalhe.status_code == 200, detalhe.text
            banco = detalhe.json()["itens"][0]
            assert (banco["Objetos"], banco["Colunas"], banco["CandidatosPendentes"],
                    banco["PermissoesRegistradas"]) == (1, 1, 2, 1)
    finally:
        conn.rollback()
        cur.execute("DELETE FROM clsf.CandidatoPii WHERE ColunaId=?", coluna_id)
        cur.execute("DELETE FROM seg.Permissao WHERE BancoDadosId=?", banco_id)
        conn.commit()
