"""Isolamento de gestao e decisao SQL imediatamente antes de executar."""
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pyodbc
import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb import acesso_repositorio as repo
from govweb.acesso_http import politica_de_snapshot
from govweb.main import app
from govweb.seguranca import obter_usuario_atual


@pytest.fixture
def cenario(monkeypatch, instalacao_operacional):
    conn = _connect(TEST_DB)
    cur = conn.cursor()
    prefixo = uuid4().hex
    pessoa = str(uuid4())
    cur.execute("INSERT web.Pessoa(PessoaId,Rotulo) VALUES(?,?)", pessoa, prefixo)
    fontes = []
    for ambiente in ("HMG", "PRD"):
        fontes.append(int(cur.execute(
            "INSERT ctrl.Fonte(TipoFonte,Hospedagem,NomeFonte,NomeServidor,Ambiente) "
            "OUTPUT INSERTED.FonteId VALUES('SQLSERVER','VM',?,?,?)",
            prefixo+ambiente, prefixo+ambiente+".invalid,1433", ambiente,
        ).fetchval()))
    def grant(perfil, ambiente=None, fonte=None, grupo=None, credencial=None):
        tipo = "AMBIENTE" if ambiente else "FONTE" if fonte else "CREDENCIAL" if credencial else "GLOBAL"
        return int(cur.execute(
            "INSERT web.AtribuicaoAcesso(PessoaId,GrupoId,Perfil,TipoEscopo,AmbienteSigla,FonteId,CredencialId) "
            "OUTPUT INSERTED.AtribuicaoId VALUES(?,?,?,?,?,?,?)",
            None if grupo else pessoa, grupo, perfil, tipo, ambiente, fonte, credencial,
        ).fetchval())
    def login(grupos=(), expira=None):
        rev = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
        snap = repo.carregar_politica(pessoa, grupos_oidc=grupos, revisao_grupos_oidc=rev)
        user = SimpleNamespace(email=prefixo+"@test", sujeito_id="pessoa:"+pessoa, papel="VIEWER",
                               pessoa_id=pessoa, politica=politica_de_snapshot(snap),
                               grupos_oidc=grupos, grupos_oidc_validos_ate=expira,
                               geracao_oidc=int(cur.execute("SELECT GeracaoAtiva FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval()))
        monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: user)
        return user
    def executar(sid, dominio="CATALOGO"):
        cur.execute("UPDATE ctrl.SolicitacaoExecucao SET Status='EXECUTANDO',ClaimedBy='test-worker' "
                    "WHERE SolicitacaoId=?",sid)
        cur.execute("EXEC web.sp_AutorizarInicioTrabalho 'SOLICITACAO',?,?, 'test-worker'",
                    sid, dominio)
        while cur.nextset():
            pass
    with TestClient(app) as client:
        yield SimpleNamespace(cur=cur, pessoa=pessoa, fontes=fontes, grant=grant,
                              login=login, client=client, executar=executar, prefixo=prefixo)
    cur.execute("DELETE web.AutorizacaoSolicitacao WHERE PessoaId=?",pessoa)
    for fid in fontes:
        cur.execute("DELETE web.AutoridadeAgenda WHERE FonteId=?",fid)
        cur.execute("DELETE ctrl.Agenda WHERE FonteId=?",fid)
        cur.execute("DELETE ctrl.SolicitacaoExecucao WHERE FonteId=?",fid)
    cur.execute("DELETE web.AtribuicaoAcesso WHERE PessoaId=?",pessoa)
    # Group rows can be independent; their names identify this fixture precisely.
    cur.execute("DELETE web.AtribuicaoAcesso WHERE GrupoId IN "
                "(SELECT GrupoId FROM web.GrupoAcesso WHERE Nome=?)",prefixo)
    cur.execute("DELETE web.GrupoAcesso WHERE Nome=?",prefixo)
    for fid in fontes:
        cur.execute("DELETE ctrl.Fonte WHERE FonteId=?",fid)
    cur.execute("DELETE ctrl.SolicitacaoExecucao WHERE SolicitadoPor=?",prefixo+"@test")
    cur.execute("DELETE ctrl.Credencial WHERE NomeCredencial=?",prefixo)
    cur.execute("DELETE ctrl.Janela WHERE Nome=?",prefixo)
    cur.execute("DELETE web.Pessoa WHERE PessoaId=?",pessoa)
    conn.close()


def pedido(c, fid):
    r = c.client.post("/api/gestao/solicitacoes",json={"fonte_id":fid,"dominios":["CATALOGO"]})
    assert r.status_code == 201, r.text
    return r.json()["criadas"][0]["solicitacao_id"]


def test_operador_hmg_nao_coleta_prd_nem_administra(cenario):
    c=cenario
    c.grant("OPERADOR_COLETAS",ambiente="HMG")
    c.grant("LEITOR_CATALOGO",ambiente="PRD")
    c.login()
    assert c.client.get("/api/gestao/parametros/sistema").status_code==403
    assert c.client.post("/api/gestao/solicitacoes",json={"fonte_id":c.fontes[1],"dominios":["CATALOGO"]}).status_code==403
    sid=pedido(c,c.fontes[0])
    c.executar(sid)
    assert c.client.get(f"/api/gestao/solicitacoes/{sid}").status_code==200
    c.login()
    data=c.client.get("/api/gestao/solicitacoes").json()
    assert data["total"]==1 and data["itens"][0]["SolicitacaoId"]==sid


def test_revogacao_antes_inicio_impede_cada_dominio(cenario):
    c=cenario
    aid=c.grant("OPERADOR_COLETAS",fonte=c.fontes[0])
    c.login()
    sid=pedido(c,c.fontes[0])
    c.cur.execute("UPDATE web.AtribuicaoAcesso SET RevogadaEm=SYSUTCDATETIME() WHERE AtribuicaoId=?",aid)
    with pytest.raises(pyodbc.Error,match="AUTORIZACAO_REVOGADA"):
        c.executar(sid)
    c.login()
    assert c.client.get(f"/api/gestao/solicitacoes/{sid}").status_code==404


@pytest.mark.parametrize("mudanca",["expiracao","revisao","grupo_inativo","pessoa_inativa","geracao_oidc"])
def test_prova_grupo_externo_nao_sobrevive_invalidez(cenario,mudanca):
    c=cenario
    gid=int(c.cur.execute("INSERT web.GrupoAcesso(Nome) OUTPUT INSERTED.GrupoId VALUES(?)",c.prefixo).fetchval())
    c.grant("OPERADOR_COLETAS",ambiente="HMG",grupo=gid)
    c.login((gid,),datetime.now(UTC)+timedelta(minutes=5))
    sid=pedido(c,c.fontes[0])
    if mudanca=="expiracao":
        c.cur.execute("UPDATE web.AutorizacaoSolicitacao SET GruposValidosAte=DATEADD(SECOND,-1,SYSUTCDATETIME()) WHERE SolicitacaoId=?",sid)
    elif mudanca=="revisao":
        c.cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    elif mudanca=="geracao_oidc":
        c.cur.execute("UPDATE sso.Configuracao SET GeracaoAtiva=GeracaoAtiva+1 WHERE ConfiguracaoId=1")
    elif mudanca=="grupo_inativo":
        c.cur.execute("UPDATE web.GrupoAcesso SET Ativo=0 WHERE GrupoId=?",gid)
    else:
        c.cur.execute("UPDATE web.Pessoa SET Ativa=0 WHERE PessoaId=?",c.pessoa)
    with pytest.raises(pyodbc.Error,match="AUTORIZACAO_REVOGADA"):
        c.executar(sid)


def test_concessao_direta_independente_sustenta_pedido_sem_prova_externa(cenario):
    c=cenario
    c.grant("OPERADOR_COLETAS",fonte=c.fontes[0])
    c.login()
    sid=pedido(c,c.fontes[0])
    c.cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    c.executar(sid)
    assert c.cur.execute("SELECT COUNT(*) FROM web.InicioTrabalhoAutorizado "
                         "WHERE Tipo='SOLICITACAO' AND RecursoId=?",sid).fetchval()==1


def test_mover_fonte_muda_heranca_antes_do_inicio(cenario):
    c=cenario
    c.grant("OPERADOR_COLETAS",ambiente="HMG")
    c.login()
    sid=pedido(c,c.fontes[0])
    c.cur.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?",c.fontes[0])
    with pytest.raises(pyodbc.Error,match="AUTORIZACAO_REVOGADA"):
        c.executar(sid)


def test_modo_local_nao_executa_pedido_legado(cenario):
    c=cenario
    sid=int(c.cur.execute("INSERT ctrl.SolicitacaoExecucao(FonteId,Dominio,SolicitadoPor) "
                         "OUTPUT INSERTED.SolicitacaoId VALUES(?,'CATALOGO','legado')",c.fontes[0]).fetchval())
    with pytest.raises(pyodbc.Error,match="AUTORIZACAO_REVOGADA"):
        c.executar(sid)


def test_tipo_interno_nao_herda_grant_de_fonte(cenario):
    c=cenario
    c.grant("OPERADOR_COLETAS",fonte=c.fontes[0])
    c.login()
    assert c.client.post("/api/gestao/solicitacoes",json={"dominios":["EXPURGO"]}).status_code==403
    opts=c.client.get("/api/gestao/opcoes-execucao").json()
    assert opts["dominios_coleta"] and not opts["rotinas_internas"]


def test_gestor_nao_testa_sem_ambiente_e_credencial_autorizada(cenario):
    c=cenario
    c.grant("GESTOR_FONTES",ambiente="HMG")
    c.login()
    endpoint="/api/gestao/fontes/testar-conexao"
    assert c.client.post(endpoint,json={"nome_servidor":"server.invalid,1433"}).status_code==422
    assert c.client.post(endpoint,json={"nome_servidor":"server.invalid,1433","ambiente":"PRD"}).status_code==403
    assert c.client.post(endpoint,json={"nome_servidor":"server.invalid,1433","ambiente":"HMG","credencial_id":2147483647}).status_code==404
    assert c.client.get("/api/gestao/credenciais").json()["itens"]==[]


@pytest.mark.parametrize("mudanca", ["revogada", "ambiente", "versao", "legada"])
def test_autoridade_agenda_e_explicita_e_reavaliada(cenario, mudanca):
    c=cenario
    c.grant("OPERADOR_COLETAS",ambiente="HMG")
    c.login()
    jid=int(c.cur.execute("INSERT ctrl.Janela(Nome,ExpressaoCron,FusoHorario) "
                         "OUTPUT INSERTED.JanelaId VALUES(?,'0 * * * *','UTC')",c.prefixo).fetchval())
    r=c.client.post("/api/gestao/agendas",json={"fonte_id":c.fontes[0],"dominio":"CATALOGO","janela_id":jid})
    assert r.status_code==201,r.text
    aid=r.json()["AgendaId"]
    c.cur.execute("EXEC web.sp_AutorizarInicioTrabalho 'AGENDA',?,'CATALOGO'",aid)
    while c.cur.nextset():
        pass
    if mudanca=="revogada":
        c.cur.execute("UPDATE web.AutoridadeAgenda SET RevogadaEm=SYSUTCDATETIME() WHERE AgendaId=?",aid)
    elif mudanca=="ambiente":
        c.cur.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?",c.fontes[0])
    elif mudanca=="versao":
        c.cur.execute("UPDATE ctrl.Agenda SET Observacao='nova configuracao' WHERE AgendaId=?",aid)
    else:
        c.cur.execute("DELETE web.AutoridadeAgenda WHERE AgendaId=?",aid)
    with pytest.raises(pyodbc.Error,match="AUTORIZACAO_REVOGADA"):
        c.cur.execute("EXEC web.sp_AutorizarInicioTrabalho 'AGENDA',?,'CATALOGO'",aid)
        while c.cur.nextset():
            pass


def test_horario_compartilhado_exige_todos_alvos_inclusive_inativos(cenario):
    c=cenario
    c.grant("OPERADOR_COLETAS",ambiente="HMG")
    c.login()
    jid=int(c.cur.execute("INSERT ctrl.Janela(Nome,ExpressaoCron,FusoHorario) "
                         "OUTPUT INSERTED.JanelaId VALUES(?,'0 * * * *','UTC')",c.prefixo).fetchval())
    for fid in c.fontes:
        c.cur.execute("INSERT ctrl.Agenda(FonteId,Dominio,JanelaId,EstaAtiva) VALUES(?,'CATALOGO',?,0)",fid,jid)
    token=c.cur.execute("SELECT CONVERT(VARCHAR(16),CONVERT(BINARY(8),VersaoJanela),2) "
                        "FROM ctrl.Janela WHERE JanelaId=?",jid).fetchval()
    r=c.client.put(f"/api/gestao/janelas/{jid}",json={
        "nome":c.prefixo,"expressao_cron":"0 2 * * *","fuso_horario":"UTC",
        "ativo":True,"versao_esperada":"j1:"+token,"impacto_esperado":2})
    assert r.status_code in (403,404),r.text
    assert "impacto_atual" not in r.text


def test_teste_de_conexao_e_proprio_e_amarrado_a_versao_da_credencial(cenario,monkeypatch):
    from govweb import rotas_gestao
    c=cenario
    monkeypatch.setattr(rotas_gestao,"_exigir_scheduler_interativo",lambda cur:None)
    cid=int(c.cur.execute(
        "INSERT ctrl.Credencial(NomeCredencial,TipoFonte,TipoAutenticacao,OrigemSegredo,UsuarioSql,SegredoCifrado) "
        "OUTPUT INSERTED.CredencialId VALUES(?,'SQLSERVER','SENHA','METASTORE','test',0x1234)",c.prefixo).fetchval())
    c.grant("GESTOR_FONTES",ambiente="HMG")
    c.grant("USUARIO_CREDENCIAL",credencial=cid)
    c.login()
    result=c.client.post("/api/gestao/fontes/testar-conexao",json={
        "nome_servidor":"test.invalid,1433","ambiente":"HMG","credencial_id":cid})
    assert result.status_code==201,result.text
    sid=result.json()["solicitacao_id"]
    c.executar(sid,"TESTE_CONEXAO")
    assert c.client.get(f"/api/gestao/solicitacoes/{sid}").status_code==200
    campos=c.client.get(f"/api/gestao/credenciais/{cid}").json()
    assert "UsuarioSql" not in campos and "IdentidadeTenant" not in campos
    c.cur.execute("UPDATE ctrl.Credencial SET Descricao='nova versao' WHERE CredencialId=?",cid)
    assert c.client.get(f"/api/gestao/solicitacoes/{sid}").status_code==404
    with pytest.raises(pyodbc.Error,match="AUTORIZACAO_REVOGADA"):
        c.executar(sid,"TESTE_CONEXAO")


def test_claim_binario_antigo_e_barrado_pelo_banco(cenario):
    c = cenario
    c.grant("OPERADOR_COLETAS", fonte=c.fontes[0])
    c.login()
    sid = pedido(c, c.fontes[0])
    with pytest.raises(pyodbc.Error, match="Atualize o coletor"):
        c.cur.execute("EXEC ctrl.sp_ReivindicarSolicitacao @Instancia='antigo', "
                      "@FontePreferida=?, @VersaoContrato=3", c.fontes[0])
        while c.cur.nextset():
            pass
    assert c.cur.execute("SELECT Status FROM ctrl.SolicitacaoExecucao WHERE SolicitacaoId=?", sid).fetchval()=="PENDENTE"
    # A nova replica pode reivindicar, mas ainda precisa provar a autorizacao
    # atual no procedimento distinto de inicio.
    row = c.cur.execute("EXEC ctrl.sp_ReivindicarSolicitacao @Instancia='novo', "
                        "@FontePreferida=?, @VersaoContrato=3, @VersaoAutorizacao=1",
                        c.fontes[0]).fetchone()
    assert row.SolicitacaoId == sid
    while c.cur.nextset():
        pass


def test_dedupe_teste_nao_reutiliza_prova_de_outra_pessoa(cenario, monkeypatch):
    from govweb import rotas_gestao
    c = cenario
    monkeypatch.setattr(rotas_gestao, "_exigir_scheduler_interativo", lambda cur: None)
    cid = int(c.cur.execute(
        "INSERT ctrl.Credencial(NomeCredencial,TipoFonte,TipoAutenticacao,OrigemSegredo,UsuarioSql,SegredoCifrado) "
        "OUTPUT INSERTED.CredencialId VALUES(?,'SQLSERVER','SENHA','METASTORE','test',0x1234)",
        c.prefixo).fetchval())
    c.grant("GESTOR_FONTES", ambiente="HMG")
    c.grant("USUARIO_CREDENCIAL", credencial=cid)
    c.login()
    corpo = {"nome_servidor":"teste.invalid,1433", "ambiente":"HMG", "credencial_id":cid}
    primeiro = c.client.post("/api/gestao/fontes/testar-conexao", json=corpo)
    assert primeiro.status_code == 201, primeiro.text
    primeiro_id = primeiro.json()["solicitacao_id"]
    repetido = c.client.post("/api/gestao/fontes/testar-conexao", json=corpo)
    assert repetido.status_code == 201, repetido.text
    assert repetido.json()["solicitacao_id"] == primeiro_id
    outra = str(uuid4())
    segundo_id = None
    try:
        c.cur.execute("INSERT web.Pessoa(PessoaId,Rotulo) VALUES(?,'outra')", outra)
        c.cur.execute("INSERT web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo) VALUES(?,'ADMINISTRADOR','GLOBAL')", outra)
        user = SimpleNamespace(email="outra@test", sujeito_id="pessoa:"+outra, papel="VIEWER",
                               pessoa_id=outra, politica=politica_de_snapshot(repo.carregar_politica(outra)),
                               grupos_oidc=(), grupos_oidc_validos_ate=None, geracao_oidc=0)
        monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: user)
        assert c.client.get(f"/api/gestao/solicitacoes/{primeiro_id}").status_code == 404
        segundo = c.client.post("/api/gestao/fontes/testar-conexao", json=corpo)
        assert segundo.status_code == 201, segundo.text
        segundo_id = segundo.json()["solicitacao_id"]
        assert segundo_id != primeiro_id
    finally:
        c.cur.execute("DELETE web.AutorizacaoSolicitacao WHERE PessoaId=?", outra)
        if segundo_id is not None:
            c.cur.execute("DELETE ctrl.SolicitacaoExecucao WHERE SolicitacaoId=?", segundo_id)
        c.cur.execute("DELETE web.AtribuicaoAcesso WHERE PessoaId=?", outra)
        c.cur.execute("DELETE web.Pessoa WHERE PessoaId=?", outra)

def test_autorizacao_obrigatoria_sem_prova_nao_inicia(cenario):
    c = cenario
    sid = c.cur.execute(
        "INSERT ctrl.SolicitacaoExecucao(FonteId,Dominio,SolicitadoPor) "
        "OUTPUT INSERTED.SolicitacaoId VALUES(?,'CATALOGO','sem-prova')", c.fontes[0]
    ).fetchval()
    with pytest.raises(pyodbc.Error, match="AUTORIZACAO_REVOGADA"):
        c.executar(sid)
    assert c.cur.execute(
        "SELECT COUNT(*) FROM web.InicioTrabalhoAutorizado WHERE Tipo='SOLICITACAO' AND RecursoId=?", sid
    ).fetchval() == 0
    assert c.cur.execute("SELECT OBJECT_ID('web.ModoAutorizacaoExecucao')").fetchval() is None


def test_execucao_bloqueada_antes_do_primeiro_acesso(cenario):
    c = cenario
    anterior = c.cur.execute("SELECT RevisaoAtivaId FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval()
    provisao = c.cur.execute("SELECT ProvisionadaEm FROM authlocal.Instalacao WHERE Id=1").fetchval()
    try:
        c.cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=NULL WHERE ConfiguracaoId=1")
        c.cur.execute("UPDATE authlocal.Instalacao SET ProvisionadaEm=NULL WHERE Id=1")
        with pytest.raises(pyodbc.Error, match="INSTALACAO_NAO_CONCLUIDA"):
            c.cur.execute("EXEC web.sp_ExigirInstalacaoOperacional")
        with pytest.raises(pyodbc.Error, match="INSTALACAO_NAO_CONCLUIDA"):
            c.cur.execute("EXEC web.sp_AutorizarInicioTrabalho 'AGENDA',0,'EXPURGO'")
    finally:
        c.cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=? WHERE ConfiguracaoId=1", anterior)
        c.cur.execute("UPDATE authlocal.Instalacao SET ProvisionadaEm=? WHERE Id=1", provisao)


def test_cli_exige_role_explicita_e_revogacao_e_imediata(cenario):
    c = cenario
    nome = "cli_aut01_" + uuid4().hex
    c.cur.execute(f"CREATE USER [{nome}] WITHOUT LOGIN")
    # EXECUTE isolado nao basta: o procedimento verifica a autoridade dedicada.
    c.cur.execute(f"GRANT EXECUTE ON web.sp_AutorizarOperacaoCli TO [{nome}]")
    def chamar():
        with _connect(TEST_DB) as conn:
            cur = conn.cursor()
            cur.execute(f"EXECUTE AS USER='{nome}'")
            try:
                cur.execute("EXEC web.sp_AutorizarOperacaoCli 'EXPURGO'")
                while cur.nextset():
                    pass
            finally:
                cur.execute("REVERT")
    try:
        with pytest.raises(pyodbc.Error, match="CLI_NAO_AUTORIZADA"):
            chamar()
        c.cur.execute(f"ALTER ROLE farol_operador_cli ADD MEMBER [{nome}]")
        chamar()
        assert c.cur.execute(
            "SELECT COUNT(*) FROM web.InicioTrabalhoAutorizado WHERE Tipo='CLI' AND PrincipalSql=?", nome
        ).fetchval() == 1
        c.cur.execute(f"ALTER ROLE farol_operador_cli DROP MEMBER [{nome}]")
        with pytest.raises(pyodbc.Error, match="CLI_NAO_AUTORIZADA"):
            chamar()
    finally:
        c.cur.execute(f"DROP USER [{nome}]")


@pytest.mark.parametrize("restricao", [None, "origem", "destino", "credencial", "versao", "expirado"])
def test_editar_fonte_muda_ambiente_e_credencial_com_prova_da_origem(cenario, monkeypatch, restricao):
    """O teste pertence a fonte atual; mover exige ainda autoridade no destino."""
    from govweb import rotas_gestao

    c = cenario
    monkeypatch.setattr(rotas_gestao, "_exigir_scheduler_interativo", lambda cur: None)
    fonte_id = c.fontes[0]
    cid = int(c.cur.execute(
        "INSERT ctrl.Credencial(NomeCredencial,TipoFonte,TipoAutenticacao,OrigemSegredo,UsuarioSql,SegredoCifrado) "
        "OUTPUT INSERTED.CredencialId VALUES(?,'SQLSERVER','SENHA','METASTORE','test',0x1234)",
        c.prefixo,
    ).fetchval())
    grants = {
        "origem": c.grant("GESTOR_FONTES", ambiente="HMG"),
        "destino": c.grant("GESTOR_FONTES", ambiente="PRD"),
        "credencial": c.grant("USUARIO_CREDENCIAL", credencial=cid),
    }
    c.login()
    fonte = c.client.get(f"/api/fontes/{fonte_id}")
    assert fonte.status_code == 200, fonte.text
    fonte = fonte.json()
    teste = c.client.post("/api/gestao/fontes/testar-conexao", json={
        "fonte_id": fonte_id, "nome_servidor": fonte["NomeServidor"],
        "ambiente": "PRD", "credencial_id": cid,
    })
    assert teste.status_code == 201, teste.text
    sid = teste.json()["solicitacao_id"]
    assert c.cur.execute(
        "SELECT Ambiente FROM web.AutorizacaoSolicitacao WHERE SolicitacaoId=?", sid,
    ).fetchval() == "HMG"
    c.executar(sid, "TESTE_CONEXAO")
    # Resultado controlado: coletor e conexao externa nao participam desta prova SQL/API.
    c.cur.execute(
        "UPDATE ctrl.SolicitacaoExecucao SET Status='CONSUMIDA',ResultadoResumo='OK: fixture', "
        "ConsumidaEm=SYSUTCDATETIME() WHERE SolicitacaoId=?", sid,
    )
    if restricao in grants:
        c.cur.execute(
            "UPDATE web.AtribuicaoAcesso SET RevogadaEm=SYSUTCDATETIME() WHERE AtribuicaoId=?",
            grants[restricao],
        )
    elif restricao == "versao":
        c.cur.execute("UPDATE ctrl.Credencial SET Descricao='rotacionada' WHERE CredencialId=?", cid)
    elif restricao == "expirado":
        c.cur.execute(
            "UPDATE ctrl.SolicitacaoExecucao SET ConsumidaEm=DATEADD(MINUTE,-11,SYSUTCDATETIME()) "
            "WHERE SolicitacaoId=?", sid,
        )
    c.login()
    resposta = c.client.put(f"/api/gestao/fontes/{fonte_id}", json={
        "tipo_fonte": "SQLSERVER", "hospedagem": "VM", "nome_fonte": fonte["NomeFonte"],
        "nome_servidor": fonte["NomeServidor"], "ambiente": "PRD", "credencial_id": cid,
        "versao_esperada": fonte["versao_fonte"],
    })
    if restricao is None:
        assert resposta.status_code == 200, resposta.text
        assert resposta.json()["Ambiente"] == "PRD"
        assert resposta.json()["CredencialId"] == cid
        # A transferencia invalida a prova antiga para usos posteriores.
        assert c.cur.execute(
            "SELECT web.fn_SolicitacaoAutorizada(?,SYSUTCDATETIME())", sid,
        ).fetchval() == 0
    else:
        esperado = 422 if restricao in {"versao", "expirado"} else 403 if restricao == "destino" else 404
        assert resposta.status_code == esperado, resposta.text
        ambiente, credencial = c.cur.execute(
            "SELECT Ambiente,CredencialId FROM ctrl.Fonte WHERE FonteId=?", fonte_id,
        ).fetchone()
        assert ambiente == "HMG" and credencial is None
