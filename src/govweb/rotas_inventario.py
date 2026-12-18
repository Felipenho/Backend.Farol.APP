"""Inventario SQL Server: contrato tipado, recorte consistente e exportacao limitada."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, StringConstraints, field_validator

from .acesso_contexto import possui_alcance_banco, predicado_contexto_fonte
from .acesso_http import (
    exigir_em_algum_escopo,
    predicado_banco,
    predicado_exportacao_banco,
    predicado_fonte,
    resolver_ambiente_filtrado,
)
from .autorizacao import Acao
from .contexto_ambiente import FiltroAmbienteLeitura
from .db import leitura_snapshot, linhas_como_dict
from .esquemas import RESPOSTAS_COMUNS
from .paginacao import parametros_pagina
from .rotas import _csv_resposta
from .seguranca import obter_usuario_atual

router = APIRouter(tags=['Coleta'], dependencies=[Depends(obter_usuario_atual)], responses=RESPOSTAS_COMUNS)
TextoFiltro = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]


class BancoInventario(BaseModel):
    RecursoBancoId: int | None = None
    contexto_parcial: bool = False
    detalhes_instancia_disponiveis: bool = True
    relacoes_disponiveis: bool = True
    InventarioBancoId: int
    FonteId: int
    NomeBanco: str
    BancoIdOrigem: int
    NomeFonte: str
    Ambiente: str | None
    EmpresaId: int | None
    Empresa: str | None
    Localizacao: str | None
    ModeloServico: str | None
    TipoFonte: str
    FonteAtiva: bool | None
    EndpointConfigurado: str | None
    EndpointCadastradoColeta: str | None
    NomeServidor: str | None
    HostObservado: str | None
    NoFisico: str | None
    NomeInstancia: str | None
    CollationInstancia: str | None
    EngineEdition: int | None
    Produto: str | None
    NaturezaServidor: str | None
    VersaoProduto: str | None
    VersaoPrincipal: int | None
    NivelProduto: str | None
    NivelAtualizacao: str | None
    ReferenciaAtualizacao: str | None
    Edicao: str | None
    EhClusterizada: bool | None
    HadrHabilitado: bool | None
    IpConexao: str | None
    PortaConexao: int | None
    ProtocoloConexao: str | None
    CoberturaRede: str | None
    CoberturaAg: str | None
    PodeVerBancos: bool | None
    DescricaoEstado: str | None
    EhSistema: bool
    EhSnapshot: bool
    NoEscopoCatalogo: bool
    EhSomenteLeitura: bool | None
    ModeloRecuperacao: str | None
    VerificacaoPaginas: str | None
    CollationBanco: str | None
    NivelCompatibilidade: int | None
    PodeAcessarBanco: bool | None
    ExecucaoObservacaoId: int
    ObservadoEmUtc: datetime
    PublicadoEmUtc: datetime
    SituacaoObservacao: str
    CoberturaInventario: str | None
    ExecucaoAgId: int | None
    AgObservadoEmUtc: datetime | None
    AgServidorObservado: str | None
    QuantidadeListeners: int | None
    BancoDadosId: int | None

    @field_validator('ObservadoEmUtc', 'PublicadoEmUtc', 'AgObservadoEmUtc')
    @classmethod
    def data_utc(cls, value):
        return value.replace(tzinfo=UTC) if value is not None and value.tzinfo is None else value


class ListaInventario(BaseModel):
    versao_contrato: int = 1
    itens: list[BancoInventario]
    total: int
    pagina: int
    tamanho: int
    paginas: int
    pagina_ajustada: bool
    fontes_no_recorte: int
    fontes_sem_inventario: int | None
    contexto_parcial: bool = False
    filtros_tecnicos_so_fontes_inteiras: bool = False


class Filtros(BaseModel):
    ambiente: str | None = None
    fonte_id: int | None = None
    empresa_id: int | None = None
    localizacao: str | None = None
    modelo_servico: str | None = None
    banco: str | None = None
    servidor: str | None = None
    estado: str | None = None
    tipo_banco: str | None = None
    situacao: str | None = None


def filtros_inventario(
    ambiente: FiltroAmbienteLeitura | None = None,
    fonte_id: int | None = Query(None, gt=0, le=2147483647), empresa_id: int | None = Query(None, gt=0, le=2147483647),
    localizacao: Literal['CLOUD', 'ON_PREMISES'] | None = None,
    modelo_servico: Literal['IAAS', 'PAAS', 'NAO_APLICAVEL'] | None = None,
    banco: TextoFiltro | None = None, servidor: TextoFiltro | None = None,
    estado: TextoFiltro | None = None,
    tipo_banco: Literal['USUARIO', 'SISTEMA', 'SNAPSHOT'] | None = None,
    situacao: Literal['OBSERVADO', 'NAO_OBSERVADO_NA_ULTIMA'] | None = None,
) -> Filtros:
    return Filtros(**locals())


def _literal(valor):
    return '%' + valor.replace('[', '[[]').replace('%', '[%]').replace('_', '[_]') + '%'


def _where(cur, filtros: Filtros, usuario, *, instancia=False, exportacao=False):
    ambiente = resolver_ambiente_filtrado(cur, usuario, filtros.ambiente)
    if instancia:
        predicado, valores = predicado_contexto_fonte(usuario, "i.FonteId", acao=Acao.CATALOGO_LER)
    else:
        construtor = predicado_exportacao_banco if exportacao else predicado_banco
        predicado, valores = construtor(usuario, Acao.CATALOGO_LER, "i.FonteId", "i.RecursoBancoId")
    partes = [f"({predicado})"]
    # Um filtro nao pode consultar um atributo que o DTO oculta: no alcance misto
    # estes filtros usam apenas a parte autorizada da fonte inteira.
    if filtros.servidor or filtros.localizacao or filtros.modelo_servico:
        integral, p_integral = predicado_fonte(usuario, Acao.CATALOGO_LER, "i.FonteId")
        partes.append(f"({integral})")
        valores.extend(p_integral)
    for coluna, valor in [('Ambiente', ambiente), ('FonteId', filtros.fonte_id),
                          ('EmpresaId', filtros.empresa_id), ('Localizacao', filtros.localizacao),
                          ('ModeloServico', filtros.modelo_servico)]:
        if valor is not None:
            partes.append(f'{coluna}=?')
            valores.append(valor)
    if filtros.servidor:
        partes.append('(NomeServidor LIKE ? OR EndpointConfigurado LIKE ? OR HostObservado LIKE ?)')
        valores.extend([_literal(filtros.servidor)] * 3)
    if not instancia:
        if filtros.banco:
            partes.append('NomeBanco LIKE ?')
            valores.append(_literal(filtros.banco))
        for coluna, valor in [('DescricaoEstado', filtros.estado), ('SituacaoObservacao', filtros.situacao)]:
            if valor is not None:
                partes.append(f'{coluna}=?')
                valores.append(valor)
        if filtros.tipo_banco:
            partes.append({'USUARIO': 'EhSistema=0 AND EhSnapshot=0', 'SISTEMA': 'EhSistema=1',
                           'SNAPSHOT': 'EhSnapshot=1'}[filtros.tipo_banco])
    return ' AND '.join(partes) or '1=1', valores


_CAMPOS_DTO = {"contexto_parcial", "detalhes_instancia_disponiveis", "relacoes_disponiveis"}
_COLUNAS = ','.join(c for c in BancoInventario.model_fields if c not in _CAMPOS_DTO)
_CAMPOS_INSTANCIA = {
    "Localizacao", "ModeloServico", "FonteAtiva", "EndpointConfigurado", "EndpointCadastradoColeta",
    "HostObservado", "NoFisico", "NomeInstancia", "CollationInstancia", "EngineEdition", "Produto",
    "NaturezaServidor", "VersaoProduto", "VersaoPrincipal", "NivelProduto", "NivelAtualizacao",
    "ReferenciaAtualizacao", "Edicao", "EhClusterizada", "HadrHabilitado", "IpConexao", "PortaConexao",
    "ProtocoloConexao", "CoberturaRede", "CoberturaAg", "PodeVerBancos", "CoberturaInventario",
    "ExecucaoAgId", "AgObservadoEmUtc", "AgServidorObservado", "QuantidadeListeners",
}


def _projecao(usuario):
    sql, params = predicado_fonte(usuario, Acao.CATALOGO_LER, "i.FonteId")
    return f"{_COLUNAS}, i.AgIdentidadeComprovada, __fonte_inteira=CONVERT(bit,CASE WHEN ({sql}) THEN 1 ELSE 0 END)", params


def _projetar_linha(linha):
    linha = dict(linha)
    parcial = not bool(linha.pop("__fonte_inteira"))
    relacoes_disponiveis = not parcial or bool(linha.pop("AgIdentidadeComprovada", False))
    linha.pop("AgIdentidadeComprovada", None)
    linha.update(contexto_parcial=parcial, detalhes_instancia_disponiveis=not parcial,
                 relacoes_disponiveis=relacoes_disponiveis)
    if parcial:
        campos_ag = {"CoberturaAg", "ExecucaoAgId", "AgObservadoEmUtc", "AgServidorObservado", "QuantidadeListeners"}
        for campo in _CAMPOS_INSTANCIA:
            if not (relacoes_disponiveis and campo in campos_ag):
                linha[campo] = None
    return linha

_ORDEM = 'NomeBanco,NomeFonte,FonteId,InventarioBancoId'


def _banco(cur, inventario_id, usuario):
    permitido, params = predicado_banco(usuario, Acao.CATALOGO_LER, "i.FonteId", "i.RecursoBancoId")
    projecao, p_projecao = _projecao(usuario)
    cur.execute(f"SELECT {projecao} FROM pub.vInventarioSqlServer i "
                f"WHERE InventarioBancoId=? AND ({permitido})",
                *p_projecao, inventario_id, *params)
    rows = linhas_como_dict(cur)
    if not rows:
        raise HTTPException(404, "Recurso nao encontrado")
    return BancoInventario(**_projetar_linha(rows[0]))



def _relacoes(cur, ids, usuario, *, exportacao=False):
    """Leitura em lotes, sem N+1; usada tanto no detalhe quanto no CSV."""
    construir = predicado_exportacao_banco if exportacao else predicado_banco
    acl, params = construir(usuario, Acao.CATALOGO_LER, "v.FonteId", "v.RecursoBancoId")
    resultado = {i: {'grupos': [], 'listeners': []} for i in ids}
    for start in range(0, len(ids), 500):
        lote = ids[start:start + 500]
        marcadores = ','.join('?' for _ in lote)
        cur.execute('SELECT InventarioBancoId,CONVERT(VARCHAR(36),GrupoId) AS GrupoId,NomeGrupo '
                    f'FROM pub.vInventarioSqlServerGrupo v WHERE InventarioBancoId IN ({marcadores}) AND ({acl}) '
                    'ORDER BY InventarioBancoId,NomeGrupo,GrupoId', *lote, *params)
        for grupo in linhas_como_dict(cur):
            resultado[grupo.pop('InventarioBancoId')]['grupos'].append(grupo)
        cur.execute('SELECT InventarioBancoId,CONVERT(VARCHAR(36),GrupoId) AS GrupoId,NomeGrupo,'
                    f'ListenerId,NomeDns,Porta FROM pub.vInventarioSqlServerListener v WHERE InventarioBancoId IN ({marcadores}) AND ({acl}) '
                    'ORDER BY InventarioBancoId,NomeGrupo,ListenerId', *lote, *params)
        listeners = {}
        for listener in linhas_como_dict(cur):
            banco_id = listener.pop('InventarioBancoId')
            listener['enderecos'] = []
            listeners[(banco_id, listener['ListenerId'])] = listener
            resultado[banco_id]['listeners'].append(listener)
        cur.execute('SELECT InventarioBancoId,ListenerId,EnderecoIp,MascaraIp,EstadoIp '
                    f'FROM pub.vInventarioSqlServerListenerIp v WHERE InventarioBancoId IN ({marcadores}) AND ({acl}) '
                    'ORDER BY InventarioBancoId,ListenerId,EnderecoIp,MascaraIp', *lote, *params)
        for ip in linhas_como_dict(cur):
            chave = (ip.pop('InventarioBancoId'), ip.pop('ListenerId'))
            listeners[chave]['enderecos'].append(ip)
    return resultado


@router.get('/inventario/sqlserver', response_model=ListaInventario)
def listar(filtros: Filtros = Depends(filtros_inventario), pag: dict = Depends(parametros_pagina),
           usuario=Depends(obter_usuario_atual)):
    exigir_em_algum_escopo(usuario, Acao.CATALOGO_LER)
    with leitura_snapshot() as cur:
        where, valores = _where(cur, filtros, usuario)
        base = f'FROM pub.vInventarioSqlServer i WHERE {where}'
        total = int(cur.execute(f'SELECT COUNT_BIG(*) {base}', *valores).fetchval())
        paginas = max(1, (total + pag['tamanho'] - 1) // pag['tamanho'])
        pagina = min(pag['pagina'], paginas)
        projecao, p_projecao = _projecao(usuario)
        cur.execute(f'SELECT {projecao} {base} ORDER BY {_ORDEM} OFFSET ? ROWS FETCH NEXT ? ROWS ONLY',
                    *p_projecao, *valores, (pagina - 1) * pag['tamanho'], pag['tamanho'])
        itens = [_projetar_linha(linha) for linha in linhas_como_dict(cur)]
        contexto, params = _where(cur, filtros, usuario, instancia=True)
        resumo = cur.execute('SELECT COUNT_BIG(*),COALESCE(SUM(CASE WHEN ExecucaoObservacaoId IS NULL THEN 1 ELSE 0 END),0) '
                             f'FROM pub.vInventarioSqlServerInstancia i WHERE {contexto}', *params).fetchone()
        return ListaInventario(itens=itens, total=total, pagina=pagina, tamanho=pag['tamanho'], paginas=paginas,
                               pagina_ajustada=pagina != pag['pagina'], fontes_no_recorte=resumo[0],
                               fontes_sem_inventario=None if possui_alcance_banco(usuario, Acao.CATALOGO_LER) else resumo[1],
                               contexto_parcial=possui_alcance_banco(usuario, Acao.CATALOGO_LER),
                               filtros_tecnicos_so_fontes_inteiras=bool((filtros.servidor or filtros.localizacao or filtros.modelo_servico) and possui_alcance_banco(usuario, Acao.CATALOGO_LER)))


@router.get('/inventario/sqlserver/csv')
def exportar(filtros: Filtros = Depends(filtros_inventario), usuario=Depends(obter_usuario_atual)):
    exigir_em_algum_escopo(usuario, Acao.CATALOGO_LER)
    exigir_em_algum_escopo(usuario, Acao.DADOS_EXPORTAR)
    with leitura_snapshot() as cur:
        where, valores = _where(cur, filtros, usuario, exportacao=True)
        projecao, p_projecao = _projecao(usuario)
        cur.execute(f'SELECT TOP (5001) {projecao} FROM pub.vInventarioSqlServer i WHERE {where} ORDER BY {_ORDEM}', *p_projecao, *valores)
        rows = [_projetar_linha(linha) for linha in linhas_como_dict(cur)]
        if len(rows) > 5000:
            raise HTTPException(413, 'O recorte excede 5.000 bancos. Refine os filtros para exportar o resultado completo.')
        relacoes = _relacoes(cur, [r['InventarioBancoId'] for r in rows if r['relacoes_disponiveis']], usuario, exportacao=True)
        linhas = []
        for row in rows:
            publico = BancoInventario(**row).model_dump(mode='json')
            relacao = relacoes.get(row['InventarioBancoId'])
            publico.update(GruposJson=json.dumps(relacao['grupos'], ensure_ascii=False) if relacao else None,
                           ListenersJson=json.dumps(relacao['listeners'], ensure_ascii=False) if relacao else None)
            linhas.append(publico)
    return _csv_resposta('inventario-sqlserver.csv', list(BancoInventario.model_fields) + ['GruposJson', 'ListenersJson'], linhas)


@router.get('/inventario/sqlserver/{inventario_id}', response_model=BancoInventario)
def detalhe(inventario_id: int = Path(gt=0, le=9223372036854775807),
            usuario=Depends(obter_usuario_atual)):
    with leitura_snapshot() as cur:
        return _banco(cur, inventario_id, usuario)


@router.get('/inventario/sqlserver/{inventario_id}/listeners')
def listeners(inventario_id: int = Path(gt=0, le=9223372036854775807),
              usuario=Depends(obter_usuario_atual)) -> dict:
    with leitura_snapshot() as cur:
        banco = _banco(cur, inventario_id, usuario)
        if not banco.relacoes_disponiveis:
            raise HTTPException(409, {"codigo": "COBERTURA_BANCO_INDISPONIVEL",
                                     "mensagem": "Relacoes de alta disponibilidade ainda nao possuem cobertura neste alcance."})
        return {'cobertura': banco.CoberturaAg, 'observado_em_utc': banco.AgObservadoEmUtc,
                'execucao_ag_id': banco.ExecucaoAgId, 'servidor_observado': banco.AgServidorObservado,
                **_relacoes(cur, [inventario_id], usuario)[inventario_id]}
