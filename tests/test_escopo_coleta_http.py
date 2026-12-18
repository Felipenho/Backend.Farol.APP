"""ADR-0047: runtime SQL minimo, descoberta privada, CAS e cadastro atomico."""
from __future__ import annotations

import json

import pytest
from test_acl_gestao_execucao import cenario as cenario

from govweb import rotas_gestao

BASE = "/api/gestao"


@pytest.fixture
def coleta(cenario, monkeypatch):
    c = cenario
    monkeypatch.setattr(rotas_gestao, "_exigir_scheduler_interativo", lambda cur: None)
    cid = int(c.cur.execute(
        "INSERT ctrl.Credencial(NomeCredencial,TipoFonte,TipoAutenticacao,OrigemSegredo,UsuarioSql,SegredoCifrado) "
        "OUTPUT INSERTED.CredencialId VALUES(?,'SQLSERVER','SENHA','METASTORE','test',0x1234)",
        c.prefixo,
    ).fetchval())
    c.cid = cid
    c.cur.execute("UPDATE ctrl.Fonte SET CredencialId=? WHERE FonteId=?", cid, c.fontes[0])
    c.grant("GESTOR_FONTES", ambiente="HMG")
    c.grant("USUARIO_CREDENCIAL", credencial=cid)
    c.login()
    try:
        yield c
    finally:
        for fonte in c.fontes:
            c.cur.execute("DELETE ctrl.FonteEscopoColeta WHERE FonteId=?", fonte)


def _fonte(c):
    return c.cur.execute("SELECT NomeServidor FROM ctrl.Fonte WHERE FonteId=?", c.fontes[0]).fetchval()


def _descobrir(c, nomes=("BancoA", "BancoB"), *, novo=False):
    corpo = {"nome_servidor": _fonte(c) if not novo else c.prefixo+".novo.invalid,1433",
             "credencial_id": c.cid, "ambiente": "HMG", "descobrir_bancos": True}
    if not novo:
        corpo["fonte_id"] = c.fontes[0]
    r = c.client.post(BASE+"/fontes/testar-conexao", json=corpo)
    assert r.status_code == 201, r.text
    sid = r.json()["solicitacao_id"]
    c.cur.execute(
        "UPDATE ctrl.DescobertaBancosSolicitacao SET Estado='DISPONIVEL',CapturadoEm=SYSUTCDATETIME(),"
        "BancosJson=? WHERE SolicitacaoId=?",
        json.dumps([{"nome": n, "estado": "ONLINE", "elegivel": True, "motivo": None} for n in nomes]), sid,
    )
    c.cur.execute(
        "UPDATE ctrl.SolicitacaoExecucao SET Status='CONSUMIDA',ConsumidaEm=SYSUTCDATETIME(),"
        "ResultadoResumo='OK: teste' WHERE SolicitacaoId=?", sid,
    )
    return sid, corpo


def _get(c):
    r = c.client.get(f"{BASE}/fontes/{c.fontes[0]}/escopo-coleta")
    assert r.status_code == 200, r.text
    return r.json()


def _put(c, *, bancos=(), modo="SELECIONADOS", sid=None, versao=None):
    corpo = {"modo": modo, "bancos": list(bancos), "versao_esperada": versao or _get(c)["versao_escopo"]}
    if sid:
        corpo["descoberta_solicitacao_id"] = sid
    return c.client.put(f"{BASE}/fontes/{c.fontes[0]}/escopo-coleta", json=corpo)


def test_politica_padrao_vazia_cas_e_versao_conexao_independente(coleta):
    c = coleta
    inicial = _get(c)
    assert inicial["modo"] == "TODOS" and inicial["bancos"] == []
    versao_fonte = bytes(c.cur.execute("SELECT VersaoFonte FROM ctrl.Fonte WHERE FonteId=?", c.fontes[0]).fetchval())
    r = _put(c)
    assert r.status_code == 200, r.text
    assert r.json()["modo"] == "SELECIONADOS" and r.json()["bancos"] == []
    assert bytes(c.cur.execute("SELECT VersaoFonte FROM ctrl.Fonte WHERE FonteId=?", c.fontes[0]).fetchval()) == versao_fonte
    assert _put(c, modo="TODOS", versao=inicial["versao_escopo"]).status_code == 409
    token = r.json()["versao_escopo"]
    assert _put(c, versao=token).json()["versao_escopo"] == token
    assert c.client.get(f"{BASE}/fontes/{c.fontes[1]}/escopo-coleta").status_code == 404


def test_descoberta_selecao_exata_e_sem_sql_dinamico(coleta):
    c = coleta
    nomes = ("BancoA", "bancoa", "Banco ] ' ; --")
    sid, _ = _descobrir(c, nomes)
    r = c.client.get(f"{BASE}/solicitacoes/{sid}/bancos")
    assert r.status_code == 200 and r.json()["estado"] == "DISPONIVEL", r.text
    assert [x["nome"] for x in r.json()["itens"]] == list(nomes)
    assert _put(c, bancos=nomes, sid=sid).status_code == 200
    assert set(_get(c)["bancos"]) == set(nomes)
    assert _put(c, bancos=("BANCOA",), sid=sid).status_code == 422
    assert _put(c, bancos=("BancoA",)).status_code == 200  # reduzir nao requer nova conexao


@pytest.mark.parametrize("mudanca", ["prazo", "credencial", "outro_destino"])
def test_descoberta_expirada_ou_contexto_divergente_nao_amplia(coleta, mudanca):
    c = coleta
    sid, _ = _descobrir(c)
    if mudanca == "prazo":
        c.cur.execute("UPDATE ctrl.SolicitacaoExecucao SET ConsumidaEm=DATEADD(MINUTE,-11,SYSUTCDATETIME()) "
                      "WHERE SolicitacaoId=?", sid)
        assert c.client.get(f"{BASE}/solicitacoes/{sid}/bancos").json()["estado"] == "EXPIRADA"
    elif mudanca == "credencial":
        c.cur.execute("UPDATE ctrl.Credencial SET Descricao='outra versao' WHERE CredencialId=?", c.cid)
        assert c.client.get(f"{BASE}/solicitacoes/{sid}/bancos").status_code == 404
    else:
        c.cur.execute("UPDATE ctrl.SolicitacaoExecucao SET ServidorAlvo='outro.invalid,1433' "
                      "WHERE SolicitacaoId=?", sid)
    assert _put(c, bancos=("BancoA",), sid=sid).status_code in {404, 422}
    assert _get(c)["modo"] == "TODOS"


def test_descoberta_nao_e_visivel_com_outro_solicitante(coleta):
    c = coleta
    sid, _ = _descobrir(c)
    c.cur.execute("UPDATE ctrl.SolicitacaoExecucao SET SolicitadoPor='outra-identidade@test' "
                  "WHERE SolicitacaoId=?", sid)
    assert c.client.get(f"{BASE}/solicitacoes/{sid}/bancos").status_code == 404
    c.cur.execute("UPDATE ctrl.SolicitacaoExecucao SET SolicitadoPor=? WHERE SolicitacaoId=?", c.prefixo+"@test", sid)


def test_criacao_com_selecao_e_atomica(coleta):
    c = coleta
    sid, teste = _descobrir(c, novo=True)
    corpo = {"tipo_fonte": "SQLSERVER", "nome_fonte": c.prefixo+"nova",
             "nome_servidor": teste["nome_servidor"], "ambiente": "HMG", "credencial_id": c.cid,
             "escopo_bancos": {"modo": "SELECIONADOS", "bancos": ["NaoDescoberto"],
                              "descoberta_solicitacao_id": sid}}
    r = c.client.post(BASE+"/fontes", json=corpo)
    assert r.status_code == 422, r.text
    assert not c.cur.execute("SELECT 1 FROM ctrl.Fonte WHERE NomeServidor=?", teste["nome_servidor"]).fetchone()
    corpo["escopo_bancos"]["bancos"] = ["BancoA"]
    r = c.client.post(BASE+"/fontes", json=corpo)
    assert r.status_code == 201, r.text
    fid = r.json()["FonteId"]
    c.fontes.append(fid)
    assert json.loads(c.cur.execute("SELECT BancosJson FROM ctrl.FonteEscopoColeta WHERE FonteId=?", fid).fetchval()) == ["BancoA"]


@pytest.mark.parametrize("corpo", [
    {"modo": "TODOS", "bancos": ["BancoA"]},
    {"modo": "SELECIONADOS", "bancos": ["BancoA", "BancoA"]},
    {"modo": "SELECIONADOS", "bancos": ["a\u0000b"]},
    {"modo": "SELECIONADOS", "bancos": ["a"*129]},
    {"modo": "SELECIONADOS", "bancos": ["Banco"+str(i) for i in range(1001)]},
])
def test_payload_politica_invalido_e_recusado(coleta, corpo):
    c = coleta
    r = c.client.put(f"{BASE}/fontes/{c.fontes[0]}/escopo-coleta",
                     json={**corpo, "versao_esperada": _get(c)["versao_escopo"]})
    assert r.status_code == 422


def test_editar_metadados_nao_redefine_selecao(coleta):
    c = coleta
    assert _put(c).status_code == 200
    resposta = c.client.get(f"/api/fontes/{c.fontes[0]}")
    assert resposta.status_code == 200, resposta.text
    fonte = resposta.json()
    r = c.client.put(f"{BASE}/fontes/{c.fontes[0]}", json={
        "tipo_fonte": fonte["TipoFonte"], "nome_fonte": fonte["NomeFonte"],
        "nome_servidor": fonte["NomeServidor"], "ambiente": fonte["Ambiente"],
        "credencial_id": fonte["CredencialId"], "descricao": "Editado sem alterar bancos",
        "versao_esperada": fonte["versao_fonte"],
    })
    assert r.status_code == 200, r.text
    assert _get(c)["modo"] == "SELECIONADOS" and _get(c)["bancos"] == []


def test_descoberta_nao_e_compartilhada_nem_com_administrador(coleta, monkeypatch):
    from types import SimpleNamespace
    from uuid import uuid4

    from govweb import acesso_repositorio as repo
    from govweb.acesso_http import politica_de_snapshot
    from govweb.main import app
    from govweb.seguranca import obter_usuario_atual

    c = coleta
    sid, corpo = _descobrir(c)
    # A segunda identidade tem permissao de gerir mas nao possui o recibo da primeira.
    outra = str(uuid4())
    segundo_id = None
    try:
        c.cur.execute("INSERT web.Pessoa(PessoaId,Rotulo) VALUES(?,'outra')", outra)
        c.cur.execute("INSERT web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo) "
                      "VALUES(?,'ADMINISTRADOR','GLOBAL')", outra)
        geracao = int(c.cur.execute("SELECT GeracaoAtiva FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval())
        user = SimpleNamespace(email="outra@test", sujeito_id="pessoa:"+outra, papel="VIEWER",
                               pessoa_id=outra, politica=politica_de_snapshot(repo.carregar_politica(outra)),
                               grupos_oidc=(), grupos_oidc_validos_ate=None, geracao_oidc=geracao)
        monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: user)
        assert c.client.get(f"{BASE}/solicitacoes/{sid}/bancos").status_code == 404
        assert _put(c, bancos=("BancoA",), sid=sid).status_code == 404
        segundo = c.client.post(BASE+"/fontes/testar-conexao", json=corpo)
        assert segundo.status_code == 201, segundo.text
        segundo_id = segundo.json()["solicitacao_id"]
        assert segundo_id != sid
    finally:
        c.cur.execute("DELETE web.AutorizacaoSolicitacao WHERE PessoaId=?", outra)
        if segundo_id:
            c.cur.execute("DELETE ctrl.SolicitacaoExecucao WHERE SolicitacaoId=?", segundo_id)
        c.cur.execute("DELETE web.AtribuicaoAcesso WHERE PessoaId=?", outra)
        c.cur.execute("DELETE web.Pessoa WHERE PessoaId=?", outra)


def test_leitor_legado_pode_consultar_mas_nao_editar(coleta, monkeypatch):
    from govweb.identidade import Usuario
    from govweb.main import app
    from govweb.seguranca import obter_usuario_atual

    c = coleta
    user = Usuario("leitor@test", "VIEWER", "dev:leitor")
    monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: user)
    assert _get(c)["modo"] == "TODOS"
    assert _put(c).status_code == 403
