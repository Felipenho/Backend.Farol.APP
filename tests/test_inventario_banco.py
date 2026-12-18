"""Banco autorizado não revela configuração da instância nem outras gerações."""
import csv
import io

import conftest
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_autorizacao_granular_sql import concessao, usuario
from test_autorizacao_granular_sql import geracoes as geracoes
from test_catalogo_banco import catalogo_banco as catalogo_banco

from govweb import rotas_inventario
from govweb.autorizacao import Perfil


@pytest.fixture
def inventario_banco(catalogo_banco):
    c = catalogo_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        for fonte in (c.g.a, c.g.b):
            eid = int(cur.execute("INSERT ctrl.ExecucaoColeta(FonteId,Dominio,Status,EncerradoEm) OUTPUT INSERTED.ExecucaoId "
                                  "VALUES(?,'CATALOGO','CONCLUIDO',SYSUTCDATETIME())", fonte).fetchval())
            cur.execute("INSERT cat.InventarioObservacao(ObservacaoId,FonteId,ObservadoEm,PublicadoEm,EndpointCadastradoColeta,"
                        "NomeServidor,EngineEdition,QuantidadeBancos,HostObservado,IpConexao,VersaoProduto) "
                        "VALUES(?,?,SYSUTCDATETIME(),SYSUTCDATETIME(),'endpoint-restrito','servidor-observado',3,2,'host-restrito','10.20.30.40','17.0')",
                        eid, fonte)
            cur.execute('INSERT cat.InventarioFonte(FonteId,ObservacaoId) VALUES(?,?)', fonte, eid)
            for item in (c.atual, c.irmao, c.outra):
                if item.fonte != fonte:
                    continue
                nome = 'Beta' if item == c.irmao else 'Alfa'
                item.inventario = int(cur.execute("INSERT cat.InventarioBanco(FonteId,NomeBanco,BancoIdOrigem,DescricaoEstado,"
                    "EhSistema,EhSnapshot,NoEscopoCatalogo,ObservacaoId,RecursoBancoId,ModeloRecuperacao) "
                    "OUTPUT INSERTED.InventarioBancoId VALUES(?,?,7,'ONLINE',0,0,1,?,?,'FULL')", fonte,nome,eid,item.rid).fetchval())
    return c


def cliente(c, *grants):
    app=FastAPI()
    app.include_router(rotas_inventario.router,prefix='/api')
    app.dependency_overrides[rotas_inventario.obter_usuario_atual]=lambda: usuario(*grants)
    return TestClient(app)


def test_inventario_detalhe_contagem_exportacao_e_filtro_tecnico(inventario_banco):
    c=inventario_banco
    with cliente(c,concessao(1,banco=c.atual.rid),concessao(2,Perfil.EXPORTADOR,banco=c.atual.rid)) as client:
        resposta=client.get('/api/inventario/sqlserver',params={'tamanho':1})
        assert resposta.status_code==200,resposta.text
        dados=resposta.json()
        assert dados['total']==1 and dados['fontes_no_recorte']==1
        assert dados['fontes_sem_inventario'] is None
        item=dados['itens'][0]
        assert item['InventarioBancoId']==c.atual.inventario
        assert item['RecursoBancoId']==c.atual.rid
        assert item['contexto_parcial'] and not item['detalhes_instancia_disponiveis']
        assert item['ModeloRecuperacao']=='FULL'
        for campo in ('EndpointConfigurado','EndpointCadastradoColeta','HostObservado','IpConexao','Produto','CoberturaInventario'):
            assert item[campo] is None
        detalhe=client.get(f'/api/inventario/sqlserver/{c.atual.inventario}')
        assert detalhe.status_code==200,detalhe.text
        assert detalhe.json()==item
        for oculto in (c.irmao.inventario,c.outra.inventario):
            assert client.get(f'/api/inventario/sqlserver/{oculto}').status_code==404
        filtro=client.get('/api/inventario/sqlserver',params={'servidor':'host-restrito'}).json()
        assert filtro['total']==0 and filtro['filtros_tecnicos_so_fontes_inteiras']
        assert client.get(f'/api/inventario/sqlserver/{c.atual.inventario}/listeners').status_code==409
        resposta_csv=client.get('/api/inventario/sqlserver/csv')
        assert resposta_csv.status_code==200,resposta_csv.text
        itens=list(csv.DictReader(io.StringIO(resposta_csv.content.decode('utf-8-sig')),delimiter=';'))
        assert len(itens)==1 and itens[0]['NomeBanco']=='Alfa'
        assert itens[0]['HostObservado']=='' and itens[0]['ListenersJson']==''
        assert 'host-restrito' not in resposta_csv.text
    with cliente(c,concessao(1,banco=c.atual.rid),concessao(2,Perfil.EXPORTADOR,banco=c.irmao.rid)) as client:
        assert client.get('/api/inventario/sqlserver/csv').text.count('Alfa')==0


def test_relacoes_ag_com_prova_positiva_e_negativa_sao_lidas_por_banco(inventario_banco):
    from uuid import uuid4
    c=inventario_banco
    with conftest._connect(conftest.TEST_DB) as conn:
        cur=conn.cursor()
        cur.execute("UPDATE cat.InventarioBanco SET AgObservacaoId=ObservacaoId,AgRecursoBancoId=RecursoBancoId WHERE FonteId=?",c.atual.fonte)
        cur.execute("UPDATE cat.InventarioObservacao SET CoberturaAg='OBSERVADA' WHERE FonteId=?",c.atual.fonte)
        for rid,nome in ((c.atual.rid,'ListenerVisivel'),(c.g.antigo,'ListenerAntigo')):
            cur.execute("INSERT cat.InventarioAg(ObservacaoId,NomeBanco,GrupoId,NomeGrupo,ListenerId,NomeDns,Porta,EnderecoIp,RecursoBancoId) "
                        "SELECT ObservacaoId,NomeBanco,?,'Grupo',?,?,1433,'10.1.2.3',? FROM cat.InventarioBanco WHERE InventarioBancoId=?",
                        str(uuid4()),nome,nome,rid,c.atual.inventario)
    with cliente(c,concessao(1,banco=c.atual.rid),concessao(2,banco=c.irmao.rid),concessao(3,Perfil.EXPORTADOR,banco=c.atual.rid)) as client:
        for item,quantidade in ((c.atual,1),(c.irmao,0)):
            r=client.get(f'/api/inventario/sqlserver/{item.inventario}')
            assert r.status_code==200,r.text
            assert r.json()['relacoes_disponiveis']
            assert r.json()['QuantidadeListeners']==quantidade
            r=client.get(f'/api/inventario/sqlserver/{item.inventario}/listeners')
            assert r.status_code==200,r.text
            assert len(r.json()['listeners'])==quantidade
            assert 'ListenerAntigo' not in r.text
        r=client.get('/api/inventario/sqlserver/csv')
        assert r.status_code==200,r.text
        assert 'ListenerVisivel' in r.text and 'ListenerAntigo' not in r.text
