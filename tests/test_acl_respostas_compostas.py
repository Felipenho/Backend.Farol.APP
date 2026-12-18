"""Regressoes adicionais da revisao de ACL03, somente no SQL da suite.

Historico privado e colecoes vazias possuem a regressao integral em
 test_acl_consultas.py; aqui ficam diagnosticos agregados e contagem de FK.
"""
from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
from test_acl_consultas import acesso as acesso
from test_acl_consultas import grant, ok
from test_multifonte import fontes_homonimas as fontes_homonimas

from govweb.autorizacao import Perfil
from govweb.main import app
from govweb.seguranca import obter_usuario_atual


def _legado(monkeypatch):
    usuario = SimpleNamespace(email="legado-composto@teste.invalid", papel="VIEWER",
                              sujeito_id="dev:legado-composto", politica=None)
    monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: usuario)


def test_alerta_sem_dominio_canonico_exige_auditoria_para_textos(fontes_homonimas, acesso, monkeypatch):
    _, _, cur, conn = fontes_homonimas
    cliente, entrar = acesso
    privado = "detalhe-restrito-" + uuid4().hex
    alerta_id = None
    try:
        alerta_id = int(cur.execute(
            "INSERT ctrl.Alerta(Origem,Titulo,Texto) OUTPUT INSERTED.AlertaId VALUES('SCHEDULER',?,?)",
            "titulo-" + privado, "texto-" + privado,
        ).fetchval())
        conn.commit()
        entrar(grant(Perfil.OPERADOR_COLETAS))
        resposta = cliente.get("/api/operacao/alertas")
        itens = ok(resposta)["itens"]
        alerta = next(r for r in itens if r["AlertaId"] == alerta_id)
        assert alerta["Texto"] is None
        assert privado not in resposta.text
        assert alerta["Origem"] == "SCHEDULER" and alerta["CriadoEm"]

        entrar(grant(Perfil.ADMINISTRADOR))
        alerta = next(r for r in ok(cliente.get("/api/operacao/alertas"))["itens"]
                      if r["AlertaId"] == alerta_id)
        assert alerta["Titulo"] == "titulo-" + privado
        assert alerta["Texto"] == "texto-" + privado

        _legado(monkeypatch)
        alerta = next(r for r in ok(cliente.get("/api/operacao/alertas"))["itens"]
                      if r["AlertaId"] == alerta_id)
        assert alerta["Titulo"] == "titulo-" + privado
        assert alerta["Texto"] == "texto-" + privado
    finally:
        conn.rollback()
        if alerta_id is not None:
            cur.execute("DELETE ctrl.Alerta WHERE AlertaId=?", alerta_id)
            conn.commit()


@pytest.mark.parametrize("dominio,perfil", [
    ("SEGURANCA", Perfil.ANALISTA_ACESSOS),
    ("CLASSIFICACAO", Perfil.CURADOR_PRIVACIDADE),
])
def test_saude_global_nao_contorna_leitura_do_dominio(fontes_homonimas, acesso, monkeypatch, dominio, perfil):
    _, fontes, cur, conn = fontes_homonimas
    cliente, entrar = acesso
    fid, eid, *_ = fontes[0]
    privado = "erro-restrito-" + uuid4().hex
    cur.execute("UPDATE ctrl.ExecucaoColeta SET Dominio=?, Status='FALHOU', MensagemErro=? WHERE ExecucaoId=?",
                dominio, privado, eid)
    conn.commit()
    # O acesso ao dominio na fonte B nao autoriza os erros da fonte A, mesmo
    # quando a operacao possui escopo GLOBAL.
    entrar(grant(Perfil.OPERADOR_COLETAS), grant(perfil, fontes[1][0], identificador=2))
    for rota in ("/api/operacao/saude", f"/api/operacao/saude/fontes/{fid}/escopos"):
        resposta = cliente.get(rota)
        linhas = ok(resposta)["itens"]
        linha = next(r for r in linhas if r["FonteId"] == fid and r["Dominio"] == dominio)
        assert linha["UltimoStatus"] == "FALHOU"
        assert linha["UltimoErro"] is None
        assert privado not in resposta.text
    detalhe = ok(cliente.get(f"/api/execucoes/{eid}"))
    assert detalhe["MensagemErro"] is None

    entrar(grant(Perfil.OPERADOR_COLETAS), grant(perfil, fid, identificador=2))
    assert ok(cliente.get(f"/api/execucoes/{eid}"))["MensagemErro"] == privado

    _legado(monkeypatch)
    for rota in ("/api/operacao/saude", f"/api/operacao/saude/fontes/{fid}/escopos"):
        linhas = ok(cliente.get(rota))["itens"]
        linha = next(r for r in linhas if r["FonteId"] == fid and r["Dominio"] == dominio)
        assert linha["UltimoErro"] == privado


def test_contador_restricoes_usa_mesmo_recorte_da_estrutura(fontes_homonimas, acesso, monkeypatch):
    _, fontes, cur, conn = fontes_homonimas
    cliente, entrar = acesso
    fid, eid, _, _, _, oid, _ = fontes[0]
    destino_oculto = fontes[1][5]
    token = uuid4().hex
    restricoes = []
    try:
        for tipo, destino, nome in (("CHECK", None, "check-local"),
                                    ("FK", oid, "fk-local"),
                                    ("FK", destino_oculto, "fk-oculta"),
                                    ("FK", None, "fk-sem-identidade")):
            restricoes.append(int(cur.execute(
                "INSERT cat.Restricao(ObjetoId,NomeRestricao,TipoRestricao,ObjetoReferenciadoId,"
                "HashLinha,PrimeiraExecucaoId,UltimaExecucaoId) "
                "OUTPUT INSERTED.RestricaoId VALUES(?,?,?,?,HASHBYTES('SHA2_256',?),?,?)",
                oid, nome + "-" + token, tipo, destino, nome, eid, eid,
            ).fetchval()))
        conn.commit()

        def fotografia():
            geral = ok(cliente.get(f"/api/catalogo/ativos/{oid}"))
            estrutura = ok(cliente.get(f"/api/catalogo/ativos/{oid}/estrutura"))
            assert geral["qtde_restricoes"] == len(estrutura["restricoes"])
            return {r["RestricaoId"] for r in estrutura["restricoes"]}

        entrar(grant(Perfil.LEITOR_CATALOGO, fid))
        assert fotografia() == set(restricoes[:2])
        entrar(grant(Perfil.LEITOR_CATALOGO))
        # Mesmo leitura global nao inventa identidade para uma FK nao resolvida.
        assert fotografia() == set(restricoes[:3])
        _legado(monkeypatch)
        assert fotografia() == set(restricoes)
    finally:
        conn.rollback()
        for rid in restricoes:
            cur.execute("DELETE cat.Restricao WHERE RestricaoId=?", rid)
        conn.commit()
