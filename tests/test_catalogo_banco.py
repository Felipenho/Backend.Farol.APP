"""Catalogo por geracao: HTTP real e SQL descartavel, sem publicar grants BANCO."""
from contextlib import contextmanager
from types import SimpleNamespace

import conftest
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_autorizacao_granular_sql import concessao, usuario
from test_autorizacao_granular_sql import geracoes as geracoes

from govweb import rotas
from govweb.autorizacao import Perfil


@contextmanager
def cliente(u):
    app = FastAPI()
    app.include_router(rotas.router, prefix="/api")
    app.dependency_overrides[rotas.obter_usuario_atual] = lambda: u
    with TestClient(app) as client:
        yield client


@pytest.fixture
def catalogo_banco(geracoes):
    g = geracoes
    itens = {}
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        instancias = {}
        for fonte in (g.a, g.b):
            execucao = int(cur.execute(
                "INSERT ctrl.ExecucaoColeta(FonteId,Dominio,Status,EncerradoEm) OUTPUT INSERTED.ExecucaoId "
                "VALUES(?,'CATALOGO','CONCLUIDO',SYSUTCDATETIME())", fonte,
            ).fetchval())
            instancia = int(cur.execute(
                "INSERT cat.Instancia(FonteId,NomeServidor,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId) "
                "OUTPUT INSERTED.InstanciaId VALUES(?,'sql-sintetico',HASHBYTES('SHA2_256','i'),?,?)",
                fonte, execucao, execucao,
            ).fetchval())
            instancias[fonte] = (instancia, execucao)
        for chave, fonte, rid, nome in (
            ("atual", g.a, g.atual, "Alfa"), ("irmao", g.a, g.irmao, "Beta"),
            ("outra", g.b, g.outra, "Alfa"),
        ):
            instancia, execucao = instancias[fonte]
            banco = int(cur.execute(
                "INSERT cat.BancoDados(InstanciaId,NomeBanco,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) "
                "OUTPUT INSERTED.BancoDadosId VALUES(?,?,HASHBYTES('SHA2_256','b'),?,?,?)",
                instancia, nome, execucao, execucao, rid,
            ).fetchval())
            cur.execute("UPDATE cat.RecursoBancoObservacao SET BancoDadosId=? WHERE RecursoBancoId=?",
                        banco, rid)
            esquema = int(cur.execute(
                "INSERT cat.Esquema(BancoDadosId,NomeEsquema,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) "
                "OUTPUT INSERTED.EsquemaId VALUES(?,'dbo',HASHBYTES('SHA2_256','e'),?,?,?)",
                banco, execucao, execucao, rid,
            ).fetchval())
            objeto = int(cur.execute(
                "INSERT cat.Objeto(EsquemaId,ObjetoIdOrigem,NomeObjeto,TipoObjeto,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) "
                "OUTPUT INSERTED.ObjetoId VALUES(?,701,'TabelaGranular','U',HASHBYTES('SHA2_256','o'),?,?,?)",
                esquema, execucao, execucao, rid,
            ).fetchval())
            coluna = int(cur.execute(
                "INSERT cat.Coluna(ObjetoId,NomeColuna,PosicaoOrdinal,TipoDado,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) "
                "OUTPUT INSERTED.ColunaId VALUES(?,'CampoGranular',1,'int',HASHBYTES('SHA2_256','c'),?,?,?)",
                objeto, execucao, execucao, rid,
            ).fetchval())
            itens[chave] = SimpleNamespace(fonte=fonte, banco=banco, objeto=objeto, coluna=coluna, rid=rid)
        # Uma coluna antiga nao pode herdar a permissao do objeto atual.
        cur.execute(
            "INSERT cat.Coluna(ObjetoId,NomeColuna,PosicaoOrdinal,TipoDado,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) "
            "VALUES(?,'SigiloAntigo',2,'int',HASHBYTES('SHA2_256','antigo'),?,?,?)",
            itens["atual"].objeto, instancias[g.a][1], instancias[g.a][1], g.antigo,
        )
    try:
        yield SimpleNamespace(g=g, **itens)
    finally:
        # Testes legados escolhem a primeira arvore publicada; estas fixtures
        # devem deixar de aparecer quando o teste termina.
        with conftest._connect(conftest.TEST_DB) as conn:
            conn.cursor().execute("UPDATE cat.Instancia SET EstaPresente=0 WHERE FonteId IN (?,?)", g.a,g.b)


def test_arvore_tipos_e_busca_nao_contam_banco_irmao_ou_homonimo(catalogo_banco):
    c = catalogo_banco
    with cliente(usuario(concessao(1, banco=c.atual.rid))) as client:
        raiz = client.get("/api/catalogo/arvore").json()
        assert [(i["FonteId"], i["Objetos"]) for i in raiz["itens"]] == [(c.atual.fonte, 1)]
        bancos = client.get("/api/catalogo/arvore", params={"fonte_id": c.atual.fonte}).json()
        assert [(i["Nome"], i["RecursoBancoId"]) for i in bancos["itens"]] == [("Alfa", c.atual.rid)]
        tipos = client.get("/api/catalogo/tipos", params={
            "fonte_id": c.atual.fonte, "banco": "Alfa", "esquema": "dbo",
        })
        assert tipos.status_code == 200, tipos.text
        assert tipos.json()["total"] == 1
        for termo, tipo in (("TabelaGranular", "objeto"), ("CampoGranular", "coluna")):
            busca = client.get("/api/catalogo/busca", params={"q": termo, "tamanho": 1})
            assert busca.status_code == 200, busca.text
            dados = busca.json()
            assert dados["total"] == 1
            assert [(r["ObjetoId"], r["TipoResultado"], r["RecursoBancoId"]) for r in dados["itens"]] == [
                (c.atual.objeto, tipo, c.atual.rid),
            ]
        assert client.get("/api/catalogo/busca", params={"q": "SigiloAntigo"}).json()["total"] == 0


def test_ficha_e_colunas_usam_identidade_propria_e_capacidade_do_ativo(catalogo_banco):
    c = catalogo_banco
    with cliente(usuario(concessao(1, banco=c.atual.rid))) as client:
        resposta = client.get(f"/api/catalogo/ativos/{c.atual.objeto}")
        assert resposta.status_code == 200, resposta.text
        ativo = resposta.json()
        assert ativo["RecursoBancoId"] == c.atual.rid
        assert ativo["capacidades"] == ["catalogo.ler"]
        assert ativo["qtde_colunas"] == 1
        assert ativo["perfil"] is None and ativo["perfil_disponivel"] is False
        colunas = client.get(f"/api/catalogo/ativos/{c.atual.objeto}/colunas").json()
        assert colunas["total"] == 1
        assert [i["ColunaId"] for i in colunas["itens"]] == [c.atual.coluna]
        assert colunas["itens"][0]["RecursoBancoId"] == c.atual.rid
        assert colunas["itens"][0]["EstaMascarada"] is None
        for oculto in (c.irmao.objeto, c.outra.objeto):
            assert client.get(f"/api/catalogo/ativos/{oculto}").status_code == 404


def test_grant_amplo_preserva_catalogo_existente_sem_inferir_privacidade(catalogo_banco):
    c = catalogo_banco
    with cliente(usuario(concessao(1, fonte=c.atual.fonte))) as client:
        raiz = client.get("/api/catalogo/arvore").json()
        assert [(i["FonteId"], i["Objetos"]) for i in raiz["itens"]] == [(c.atual.fonte, 2)]
        resultado = client.get(f"/api/catalogo/ativos/{c.atual.objeto}").json()
        assert resultado["qtde_colunas"] == 2
        assert resultado["areas_disponiveis"]["privacidade"] is False
    with cliente(usuario(concessao(2, Perfil.EXPORTADOR, banco=c.atual.rid))) as client:
        assert client.get("/api/catalogo/arvore").status_code == 403


def test_diagrama_e_estrutura_nao_expõem_coluna_de_outra_geracao(catalogo_banco):
    c = catalogo_banco
    with cliente(usuario(concessao(1, banco=c.atual.rid))) as client:
        resposta = client.get('/api/catalogo/diagrama', params={
            'fonte_id': c.atual.fonte, 'banco': 'Alfa', 'esquema': 'dbo',
        })
        assert resposta.status_code == 200, resposta.text
        dados = resposta.json()
        assert dados['total_tabelas'] == 1
        assert [col['ColunaId'] for col in dados['tabelas'][0]['colunas']] == [c.atual.coluna]
        assert dados['pii'] is None
        estrutura = client.get(f'/api/catalogo/ativos/{c.atual.objeto}/estrutura')
        assert estrutura.status_code == 200, estrutura.text
        assert estrutura.json()['publicacao']['FonteAtual'] is None


def test_panorama_conta_registros_autorizados_sem_conceder_fonte(catalogo_banco):
    from govweb import rotas_panorama
    c = catalogo_banco
    app = FastAPI()
    app.include_router(rotas_panorama.router, prefix='/api')
    app.dependency_overrides[rotas.obter_usuario_atual] = lambda: usuario(concessao(1, banco=c.atual.rid))
    with TestClient(app) as client:
        resposta = client.get('/api/panorama', params={'ambiente': 'HMG'})
        assert resposta.status_code == 200, resposta.text
        dados = resposta.json()
        assert dados['resumo'] == {'Fontes': 1, 'Bancos': 1, 'CandidatosPendentes': None}
        assert dados['total'] == 1
        fonte = dados['itens'][0]
        assert fonte['FonteId'] == c.atual.fonte
        assert fonte['Bancos'] == fonte['Objetos'] == 1
        assert fonte['contexto_parcial'] is True
        assert fonte['ServidorObservado'] is None and fonte['SegurancaStatus'] is None
        assert fonte['areas_disponiveis']['catalogo'] is False
        assert fonte['areas_navegaveis']['catalogo'] is True
        detalhe = client.get(f'/api/panorama/fontes/{c.atual.fonte}', params={'ambiente': 'HMG'})
        assert detalhe.status_code == 200, detalhe.text
        banco = detalhe.json()['itens'][0]
        assert banco['RecursoBancoId'] == c.atual.rid
        assert banco['NomeBanco'] == 'Alfa'
        assert banco['Objetos'] == banco['Colunas'] == 1
        assert banco['PermissoesRegistradas'] is None
        assert detalhe.json()['dominios'] is None
        assert client.get('/api/panorama', params={'ambiente': 'PRD'}).status_code == 404
        assert client.get('/api/panorama', params={'ambiente': 'HMG', 'situacao': 'sem_coleta'}).status_code == 403


def test_historico_filtra_versao_antes_de_diff_total_e_cabecalho(catalogo_banco):
    c=catalogo_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE cat.Objeto SET NomeObjeto='NomeAntigoRestrito',RecursoBancoId=?,HashLinha=HASHBYTES('SHA2_256','old') WHERE ObjetoId=?",c.g.antigo,c.atual.objeto)
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE cat.Objeto SET NomeObjeto='NomeAtualVisivel',RecursoBancoId=?,HashLinha=HASHBYTES('SHA2_256','new') WHERE ObjetoId=?",c.atual.rid,c.atual.objeto)
    with cliente(usuario(concessao(1,banco=c.atual.rid))) as client:
        r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}/historico')
        assert r.status_code==200,r.text
        assert r.json()['objeto']['NomeObjeto']=='NomeAtualVisivel'
        assert 'NomeAntigoRestrito' not in r.text and 'SigiloAntigo' not in r.text
        assert r.json()['areas_disponiveis']=={'catalogo':True,'privacidade':False}
        assert client.get(f'/api/catalogo/ativos/{c.atual.objeto}/historico?tipo=lgpd').status_code==403
    with cliente(usuario(concessao(1,banco=c.g.antigo))) as client:
        r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}/historico')
        assert r.status_code==200,r.text
        assert r.json()['objeto']=={'ObjetoId':c.atual.objeto,'NomeObjeto':'NomeAntigoRestrito','EstaNoCatalogo':False}
        assert 'NomeAtualVisivel' not in r.text
        assert client.get(f'/api/catalogo/ativos/{c.atual.objeto}').status_code==404


def test_linhagem_exige_as_duas_geracoes_do_fato_e_csv_intersecao(catalogo_banco):
    c=catalogo_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        cur=conn.cursor()
        alvo=int(cur.execute("INSERT cat.Objeto(EsquemaId,ObjetoIdOrigem,NomeObjeto,TipoObjeto,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) "
            "OUTPUT INSERTED.ObjetoId SELECT EsquemaId,702,'DependenciaVisivel','U',HASHBYTES('SHA2_256','dep'),PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId FROM cat.Objeto WHERE ObjetoId=?",c.atual.objeto).fetchval())
        for rid,classe in ((c.atual.rid,'OBJETO_SQL'),(c.g.antigo,'LEGADA')):
            cur.execute("INSERT linh.DependenciaObjeto(ObjetoReferenciadorId,ObjetoReferenciadoId,EsquemaReferenciado,EntidadeReferenciada,ColunaReferenciada,EstaResolvida,ClasseDependencia,"
                "HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoOrigemId,RecursoBancoDestinoId) "
                "SELECT ObjetoId,?,'dbo','DependenciaVisivel',?,1,?,HASHBYTES('SHA2_256',?),PrimeiraExecucaoId,UltimaExecucaoId,?,? FROM cat.Objeto WHERE ObjetoId=?",
                alvo,classe,classe,classe,rid,c.atual.rid,c.atual.objeto)
    with cliente(usuario(concessao(1,banco=c.atual.rid),concessao(2,Perfil.EXPORTADOR,banco=c.atual.rid))) as client:
        r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}/linhagem')
        assert r.status_code==200,r.text
        assert r.json()['total_depende_de']==1
        assert r.json()['depende_de'][0]['ClasseDependencia']=='OBJETO_SQL'
        for rota in ['linhagem-grafo','impacto?direcao=upstream','impacto/csv?direcao=upstream']:
            r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}/{rota}')
            assert r.status_code==200,r.text
            assert 'LEGADA' not in r.text
            assert 'DependenciaVisivel' in r.text
    with cliente(usuario(concessao(1,banco=c.atual.rid),concessao(2,Perfil.EXPORTADOR,banco=c.irmao.rid))) as client:
        assert client.get(f'/api/catalogo/ativos/{c.atual.objeto}/impacto/csv').status_code==403


def test_acessos_filtram_fato_proprio_antes_das_listas_e_exportacao(catalogo_banco):
    c=catalogo_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        cur=conn.cursor()
        for item,rid,nome in ((c.atual,c.atual.rid,'PessoaVisivel'),(c.atual,c.g.antigo,'PessoaAntiga'),(c.irmao,c.irmao.rid,'PessoaIrma')):
            cur.execute("INSERT seg.Permissao(BancoDadosId,NomeConcedido,NomePermissao,EstadoPermissao,DescricaoClasse,ObjetoId,NomeSecuravel,UltimaExecucaoId,RecursoBancoId) "
                        "VALUES (?,?,'SELECT','GRANT','OBJECT_OR_COLUMN',?,'dbo.TabelaGranular',1,?)",item.banco,nome,item.objeto,rid)
    with cliente(usuario(concessao(1,Perfil.ANALISTA_ACESSOS,banco=c.atual.rid),concessao(2,Perfil.EXPORTADOR,banco=c.atual.rid))) as client:
        for rota in ['seguranca/matriz','seguranca/matriz/csv',f'catalogo/ativos/{c.atual.objeto}/acessos']:
            r=client.get('/api/'+rota)
            assert r.status_code==200,r.text
            assert 'PessoaVisivel' in r.text
            assert 'PessoaAntiga' not in r.text and 'PessoaIrma' not in r.text


def test_perfil_qualidade_exige_recibo_da_propria_geracao(catalogo_banco):
    c=catalogo_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        cur=conn.cursor()
        cur.execute("INSERT qual.PerfilTabela(ObjetoId,ExecucaoId,LinhasEstimadas,EspacoUsadoKB,RecursoBancoId) "
                    "SELECT ObjetoId,UltimaExecucaoId,777,1024,? FROM cat.Objeto WHERE ObjetoId=?",c.g.antigo,c.atual.objeto)
    with cliente(usuario(concessao(1,banco=c.atual.rid))) as client:
        r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}')
        assert r.status_code==200,r.text
        assert r.json()['perfil'] is None and not r.json()['perfil_disponivel']
        with conftest._connect(conftest.TEST_DB) as conn:
            conn.cursor().execute('UPDATE qual.PerfilTabela SET RecursoBancoId=? WHERE ObjetoId=?',c.atual.rid,c.atual.objeto)
        r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}')
        assert r.status_code==200,r.text
        assert r.json()['perfil_disponivel']
        assert r.json()['perfil']['LinhasEstimadas']==777
        assert r.json()['perfil']['RecursoBancoId']==c.atual.rid


def test_classificacao_e_flags_nao_herdam_escopo_do_objeto_atual(catalogo_banco):
    c=catalogo_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        cur=conn.cursor()
        cur.execute("INSERT clsf.MarcacaoCatalogo(ObjetoId,DominioDado,AtualizadoPor,RecursoBancoId,NomeAlvoObservado,ObjetoAlvoIdObservado) "
                    "VALUES(?,'DominioVisivel','fixture',?,'TabelaGranular',?)",c.atual.objeto,c.atual.rid,c.atual.objeto)
        for rid,padrao in ((c.atual.rid,'PII-Visivel'),(c.g.antigo,'PII-Antiga')):
            cur.execute("INSERT clsf.CandidatoPii(ColunaId,PadraoDetectado,CategoriaLgpd,Confianca,ExecucaoDeteccaoId,StatusRevisao,RecursoBancoId) "
                        "SELECT ColunaId,?,'PESSOAL',80,UltimaExecucaoId,'PENDENTE',? FROM cat.Coluna WHERE ColunaId=?",padrao,rid,c.atual.coluna)
    with cliente(usuario(concessao(1,Perfil.CURADOR_PRIVACIDADE,banco=c.atual.rid))) as client:
        r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}/classificacao')
        assert r.status_code==200,r.text
        assert r.json()['total']==1
        assert r.json()['objeto']['DominioDado']=='DominioVisivel'
        assert 'PII-Visivel' in r.text and 'PII-Antiga' not in r.text
        r=client.get('/api/lgpd/colunas-sensiveis')
        assert r.status_code==200,r.text
        assert r.json()['total']==1
        assert 'PII-Antiga' not in r.text


def test_estrutura_filtra_vinculo_coluna_e_duas_pontas_de_fk(catalogo_banco):
    c=catalogo_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        cur=conn.cursor()
        indice=int(cur.execute("INSERT cat.Indice(ObjetoId,IndiceIdOrigem,NomeIndice,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) "
            "OUTPUT INSERTED.IndiceId SELECT ObjetoId,1,'IndiceAutorizado',HASHBYTES('SHA2_256','ix'),PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId "
            "FROM cat.Objeto WHERE ObjetoId=?",c.atual.objeto).fetchval())
        cur.execute("INSERT cat.ColunaIndice(IndiceId,ColunaId,OrdemChave,UltimaExecucaoId,RecursoBancoId) "
                    "SELECT ?,ColunaId,1,UltimaExecucaoId,? FROM cat.Coluna WHERE ObjetoId=?",indice,c.atual.rid,c.atual.objeto)
        for nome,destino,rid in [('FKVisivel',c.atual.objeto,c.atual.rid),('FKOculta',c.irmao.objeto,c.irmao.rid),('FKSemProva',c.atual.objeto,None)]:
            restricao=int(cur.execute("INSERT cat.Restricao(ObjetoId,NomeRestricao,TipoRestricao,ObjetoReferenciadoId,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId,RecursoBancoDestinoId) "
                "OUTPUT INSERTED.RestricaoId SELECT ObjetoId,?,'FK',?,HASHBYTES('SHA2_256',?),PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId,? FROM cat.Objeto WHERE ObjetoId=?",
                nome,destino,nome,rid,c.atual.objeto).fetchval())
            if nome=='FKVisivel':
                cur.execute("INSERT cat.ColunaChaveEstrangeira(RestricaoId,ColunaFilhaId,ColunaReferenciadaId,PosicaoOrdinal,UltimaExecucaoId,RecursoBancoId,RecursoBancoDestinoId) "
                            "SELECT ?,ColunaId,?,1,UltimaExecucaoId,?,? FROM cat.Coluna WHERE ObjetoId=?",restricao,c.atual.coluna,c.atual.rid,c.atual.rid,c.atual.objeto)
    with cliente(usuario(concessao(1,banco=c.atual.rid))) as client:
        r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}/estrutura')
        assert r.status_code==200,r.text
        dados=r.json()
        assert [i['NomeRestricao'] for i in dados['restricoes']]==['FKVisivel']
        assert [i['ColunaId'] for i in dados['indices'][0]['Colunas']]==[c.atual.coluna]
        assert [i['ColunaFilhaId'] for i in dados['restricoes'][0]['MapeamentosColunas']]==[c.atual.coluna]
        r=client.get(f'/api/catalogo/ativos/{c.atual.objeto}')
        assert r.json()['qtde_restricoes']==1 and r.json()['qtde_indices']==1
        d=client.get('/api/catalogo/diagrama',params={'fonte_id':c.atual.fonte,'banco':'Alfa','esquema':'dbo'})
        assert d.status_code==200,d.text
        assert [i['NomeRestricao'] for i in d.json()['arestas']]==['FKVisivel']


def test_papeis_e_contas_banco_nao_liberam_sinais_de_servidor(catalogo_banco):
    c=catalogo_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        cur=conn.cursor()
        for rid,nome in ((c.atual.rid,'BancoVisivel'),(c.g.antigo,'BancoAntigo')):
            cur.execute("INSERT seg.MembroRoleBanco(BancoDadosId,NomeRole,NomeMembro,UltimaExecucaoId,RecursoBancoId) VALUES(?,'db_owner',?,1,?)",c.atual.banco,nome,rid)
            cur.execute("INSERT seg.PrincipalBanco(BancoDadosId,NomePrincipal,TipoPrincipal,EhOrfao,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId,RecursoBancoId) "
                        "VALUES(?,?,'SQL_USER',1,HASHBYTES('SHA2_256',?),1,1,?)",c.atual.banco,nome,nome,rid)
        cur.execute("INSERT seg.MembroRoleServidor(InstanciaId,NomeRole,NomeMembro,UltimaExecucaoId) SELECT InstanciaId,'sysadmin','ServidorOculto',1 FROM cat.Instancia WHERE FonteId=?",c.atual.fonte)
        cur.execute("INSERT seg.PrincipalServidor(InstanciaId,NomePrincipal,TipoPrincipal,EstaDesabilitado,HashLinha,PrimeiraExecucaoId,UltimaExecucaoId) "
                    "SELECT InstanciaId,'ServidorOculto','SQL_LOGIN',1,HASHBYTES('SHA2_256','ps'),1,1 FROM cat.Instancia WHERE FonteId=?",c.atual.fonte)
        nome_fonte=cur.execute('SELECT NomeFonte FROM ctrl.Fonte WHERE FonteId=?',c.atual.fonte).fetchval()
    with cliente(usuario(concessao(1,Perfil.ANALISTA_ACESSOS,banco=c.atual.rid))) as client:
        for caminho in ['alto-privilegio','membros-role','principais-risco']:
            r=client.get('/api/seguranca/'+caminho,params={'fonte':nome_fonte})
            assert r.status_code==200,r.text
            assert 'BancoVisivel' in r.text
            assert 'BancoAntigo' not in r.text and 'ServidorOculto' not in r.text
        for caminho in ['permissoes-servidor','alto-privilegio?escopo=SERVIDOR','membros-role?escopo=SERVIDOR']:
            r=client.get('/api/seguranca/'+caminho)
            assert r.status_code==409,r.text
            assert r.json()['detail']['codigo']=='ESCOPO_FONTE_NECESSARIO'
    with cliente(usuario(concessao(1,Perfil.ANALISTA_ACESSOS,fonte=c.atual.fonte))) as client:
        r=client.get('/api/seguranca/alto-privilegio')
        assert r.status_code==200,r.text
        assert 'ServidorOculto' in r.text and 'BancoVisivel' in r.text
