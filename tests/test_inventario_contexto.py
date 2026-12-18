"""INV01: cadastro separado, concorrencia e compatibilidade com clientes anteriores."""
import uuid

from test_api import DEV_ADMIN, DEV_OPERADOR, DEV_VIEWER, _aprovar_servidor, cliente


def _empresa():
    resposta = cliente.post('/api/gestao/empresas', headers=DEV_ADMIN,
                            json={'nome': f'Empresa {uuid.uuid4().hex}'})
    assert resposta.status_code == 201, resposta.text
    return resposta.json()


def test_inventario_empresa_exige_admin_e_controla_concorrencia():
    for papel in (DEV_VIEWER, DEV_OPERADOR):
        assert cliente.post('/api/gestao/empresas', headers=papel,
                            json={'nome': 'sem permissão'}).status_code == 403
    empresa = _empresa()
    assert cliente.get('/api/empresas', headers=DEV_VIEWER).status_code == 200
    corpo = {'nome': empresa['Nome'], 'esta_ativa': False,
             'versao_esperada': empresa['VersaoEmpresa']}
    rota = f"/api/gestao/empresas/{empresa['EmpresaId']}"
    atualizada = cliente.put(rota, headers=DEV_ADMIN, json=corpo)
    assert atualizada.status_code == 200, atualizada.text
    assert atualizada.json()['EstaAtiva'] is False
    conflito = cliente.put(rota, headers=DEV_ADMIN, json=corpo)
    assert conflito.status_code == 409
    assert conflito.json()['codigo'] == 'EMPRESA_VERSAO_DIVERGENTE'
    duplicada = cliente.post('/api/gestao/empresas', headers=DEV_ADMIN, json={'nome': empresa['Nome']})
    assert duplicada.status_code == 409
    assert duplicada.json()['codigo'] == 'EMPRESA_NOME_REPETIDO'
    assert cliente.post('/api/gestao/empresas', headers=DEV_ADMIN,
                        json={'nome': '  '}).status_code == 422


def test_inventario_fonte_preserva_contexto_omitido_e_limpa_null_explicito():
    empresa = _empresa()
    servidor = f"inventario-{uuid.uuid4().hex}.local,1433"
    _aprovar_servidor(servidor)
    antigo = {'nome_fonte': 'Inventário', 'nome_servidor': servidor,
              'ambiente': 'HMG', 'hospedagem': 'VM', 'esta_ativa': False}
    resposta = cliente.post('/api/gestao/fontes', headers=DEV_ADMIN, json={
        **antigo, 'empresa_id': empresa['EmpresaId'],
        'localizacao': ' cloud ', 'modelo_servico': 'iaas',
    })
    assert resposta.status_code == 201, resposta.text
    fonte = resposta.json()
    assert (fonte['Ambiente'], fonte['Localizacao'], fonte['ModeloServico']) == ('HMG', 'CLOUD', 'IAAS')
    rota = f"/api/gestao/fontes/{fonte['FonteId']}"
    atualizado = cliente.put(rota, headers=DEV_ADMIN,
        json={**antigo, 'versao_esperada': fonte['versao_fonte']})
    assert atualizado.status_code == 200, atualizado.text
    fonte = atualizado.json()
    assert fonte['EmpresaId'] == empresa['EmpresaId']
    assert fonte['Localizacao'] == 'CLOUD'
    assert fonte['ModeloServico'] == 'IAAS'
    detalhe = cliente.get(f"/api/fontes/{fonte['FonteId']}", headers=DEV_VIEWER).json()
    assert detalhe['EmpresaId'] == empresa['EmpresaId']
    limpo = cliente.put(rota, headers=DEV_ADMIN, json={
        **antigo, 'versao_esperada': fonte['versao_fonte'],
        'empresa_id': None, 'localizacao': None, 'modelo_servico': None,
    })
    assert limpo.status_code == 200, limpo.text
    assert limpo.json()['Localizacao'] is None
    assert limpo.json()['ModeloServico'] is None
    # Hospedagem VM nunca implica Cloud/IaaS por conta propria.
    assert limpo.json()['Hospedagem'] == 'VM'
    for campo, valor in [('empresa_id', 2147483647), ('localizacao', 'HMG'), ('modelo_servico', 'VM')]:
        invalido = cliente.put(rota, headers=DEV_ADMIN, json={
            **antigo, 'versao_esperada': limpo.json()['versao_fonte'], campo: valor,
        })
        assert invalido.status_code == 422, invalido.text
