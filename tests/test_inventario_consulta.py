"""Contrato publico com grants reais, filtros, cardinalidade e exportacao."""
import csv
import io
import json
import uuid

import pytest
from conftest import TEST_DB, _connect
from test_api import DEV_VIEWER, cliente


@pytest.fixture(scope='module')
def inventario():
    with _connect(TEST_DB) as conn:
        cur = conn.cursor()
        fontes, bancos = [], []
        for n in range(3):
            fonte = int(cur.execute("INSERT ctrl.Fonte (TipoFonte,NomeFonte,NomeServidor,Ambiente,Localizacao,ModeloServico) "
                                    "OUTPUT INSERTED.FonteId VALUES ('SQLSERVER',?,?,'HMG','CLOUD','IAAS')",
                                    f'inv-{uuid.uuid4().hex}',f'inv-{uuid.uuid4().hex}.local,1433').fetchval())
            fontes.append(fonte)
            if n == 2:
                continue
            exec_id = int(cur.execute("INSERT ctrl.ExecucaoColeta (FonteId,Dominio,Status) OUTPUT INSERTED.ExecucaoId "
                                      "VALUES (?,'CATALOGO','EXECUTANDO')", fonte).fetchval())
            cur.execute("INSERT prep.stg_InventarioFonte "
                        "(ExecucaoId,FonteId,ObservadoEm,EndpointCadastradoColeta,NomeServidor,EngineEdition,VersaoPrincipal,"
                        "BancosConcluidos,QuantidadeBancos,CoberturaAg,QuantidadeAg) "
                        "VALUES (?,?,SYSUTCDATETIME(),'endpoint-na-coleta','instancia',?,12,1,2,'OBSERVADA',3)",
                        exec_id, fonte, 5 if n == 1 else 3)
            for banco in ('master', '=Banco_[teste]%'):
                cur.execute("INSERT prep.stg_InventarioBanco (ExecucaoId,FonteId,NomeBanco,BancoIdOrigem,"
                            "DescricaoEstado,EhSistema,EhSnapshot,NoEscopoCatalogo,EhSomenteLeitura) "
                            "VALUES (?,?,?,1,'ONLINE',?,0,?,0)", exec_id, fonte, banco, banco == 'master', banco != 'master')
            grupo = str(uuid.uuid4())
            for listener, ips in [('listener-a', ['10.0.0.1', '10.0.0.2']), ('listener-b', ['10.1.0.1'])]:
                for ip in ips:
                    cur.execute("INSERT prep.stg_InventarioAg (ExecucaoId,FonteId,NomeBanco,GrupoId,NomeGrupo,ListenerId,NomeDns,Porta,EnderecoIp) "
                                "VALUES (?,?,'=Banco_[teste]%',?,'grupo',?,?,1433,?)", exec_id, fonte, grupo, listener, listener, ip)
            cur.execute('EXEC cat.sp_PublicarInventario @ExecucaoId=?,@FonteId=?', exec_id, fonte)
            while cur.nextset():
                pass
            # A publicacao terminou; a fixture nao deve simular um coletor
            # perpetuamente ativo e bloquear a migracao OIDC em outros modulos.
            cur.execute("EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=?, @Status='CONCLUIDO'", exec_id)
            while cur.nextset():
                pass
            bancos += [r[0] for r in cur.execute('SELECT InventarioBancoId FROM cat.InventarioBanco WHERE FonteId=? ORDER BY NomeBanco', fonte).fetchall()]
        return fontes, bancos


def test_inventario_consulta_pagina_e_escopo(inventario):
    fontes, _ = inventario
    assert cliente.get('/api/inventario/sqlserver').status_code == 401
    r = cliente.get('/api/inventario/sqlserver', headers=DEV_VIEWER,
                    params={'fonte_id': fontes[0], 'pagina': 99, 'tamanho': 1})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body['total'] == 2 and body['pagina'] == 2 and body['pagina_ajustada']
    assert len(body['itens']) == 1
    assert body['fontes_no_recorte'] == 1 and body['fontes_sem_inventario'] == 0
    assert body['itens'][0]['ObservadoEmUtc'].endswith('Z')
    for params in ({'ambiente': 'INEXISTENTE'}, {'tipo_banco': 'qualquer'}, {'localizacao': 'HMG'}):
        assert cliente.get('/api/inventario/sqlserver', headers=DEV_VIEWER, params=params).status_code == 422
    vazio = cliente.get('/api/inventario/sqlserver', headers=DEV_VIEWER, params={'fonte_id': fontes[2]}).json()
    assert vazio['itens'] == [] and vazio['fontes_sem_inventario'] == 1


def test_inventario_listeners_nao_multiplicam_bancos_e_csv_preserva_pares(inventario):
    fontes, _ = inventario
    params = {'fonte_id': fontes[0], 'banco': '[teste]%'}
    r = cliente.get('/api/inventario/sqlserver', headers=DEV_VIEWER, params=params)
    assert r.status_code == 200, r.text
    assert r.json()['total'] == 1
    banco = r.json()['itens'][0]
    assert banco['QuantidadeListeners'] == 2
    assert banco['EhSomenteLeitura'] is False and banco['EhClusterizada'] is None
    d = cliente.get(f"/api/inventario/sqlserver/{banco['InventarioBancoId']}/listeners", headers=DEV_VIEWER)
    assert d.status_code == 200, d.text
    assert [len(l['enderecos']) for l in d.json()['listeners']] == [2,1]
    resposta_csv = cliente.get('/api/inventario/sqlserver/csv', headers=DEV_VIEWER, params=params)
    assert resposta_csv.status_code == 200
    rows = list(csv.DictReader(io.StringIO(resposta_csv.content.decode('utf-8-sig')), delimiter=';'))
    assert len(rows) == 1 and rows[0]['NomeBanco'] == "'=Banco_[teste]%"
    assert [len(l['enderecos']) for l in json.loads(rows[0]['ListenersJson'])] == [2,1]
    assert rows[0]['InventarioBancoId'] == str(banco['InventarioBancoId'])


def test_produto_azure_nao_e_inferido_da_build_e_homonimos_sao_distintos(inventario):
    fontes, _ = inventario
    ids = []
    for i in range(2):
        body = cliente.get('/api/inventario/sqlserver', headers=DEV_VIEWER,
                           params={'fonte_id': fontes[i], 'tipo_banco': 'SISTEMA'}).json()
        assert body['total'] == 1
        banco = body['itens'][0]
        ids.append(banco['InventarioBancoId'])
        assert banco['Produto'] == ('SQL Server 2014' if i == 0 else 'Azure SQL Database')
    assert ids[0] != ids[1]
    assert cliente.get('/api/inventario/sqlserver/9223372036854775807', headers=DEV_VIEWER).status_code == 404
