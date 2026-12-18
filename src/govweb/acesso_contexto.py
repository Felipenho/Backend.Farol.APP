"""Pais navegaveis de recursos autorizados; contexto nunca concede acesso a fonte."""
from datetime import UTC, datetime

from fastapi import HTTPException

from .acesso_http import predicado_banco, predicado_fonte
from .autorizacao import ACOES_CONTEXTO_FONTE, ACOES_POR_PERFIL, Acao, TipoEscopo

_ALIAS = "__farol_contexto_banco"
ACOES_AREAS = {
    "catalogo": Acao.CATALOGO_LER,
    "privacidade": Acao.PRIVACIDADE_LER,
    "acessos": Acao.ACESSOS_LER,
    "operacao": Acao.OPERACAO_LER,
    "gestao": Acao.FONTE_GERIR,
}


def possui_alcance_banco(usuario, acao=None, *, agora=None) -> bool:
    """Somente otimiza a consulta; a autorizacao final usa o predicado SQL."""
    politica = getattr(usuario, "politica", None)
    if politica is None or not politica.pessoa_ativa:
        return False
    acoes = ACOES_CONTEXTO_FONTE if acao in (None, "fonte.ler") else {Acao(acao)}
    instante = agora or datetime.now(UTC)
    return any(
        item.escopo.tipo == TipoEscopo.BANCO and item.vigente(instante)
        and acoes.intersection(ACOES_POR_PERFIL[item.perfil])
        for item in politica.atribuicoes
    )


def predicado_contexto_fonte(usuario, coluna_fonte_id: str, *, acao="fonte.ler", agora=None):
    """Fonte inteira OU pai de banco atual visivel na area solicitada.

    Nao usar este predicado para dados/metricas da fonte, coleta ou configuracao.
    Apenas a projecao minima dos pais pode usar o ramo de descendencia.
    """
    instante = agora or datetime.now(UTC)
    amplo, params = predicado_fonte(usuario, acao, coluna_fonte_id, agora=instante)
    if coluna_fonte_id.split(".")[0].casefold() == _ALIAS:
        raise ValueError("Alias reservado ao contexto de banco")
    if amplo == "1=1" or not possui_alcance_banco(usuario, acao, agora=instante):
        return amplo, params
    acoes = ACOES_CONTEXTO_FONTE if acao == "fonte.ler" else {Acao(acao)}
    partes, valores = [], []
    for leitura in sorted(acoes):
        if not possui_alcance_banco(usuario, leitura, agora=instante):
            continue
        sql, p = predicado_banco(usuario, leitura, _ALIAS + ".FonteId",
                                 _ALIAS + ".RecursoBancoId", agora=instante)
        partes.append(f"({sql})")
        valores.extend(p)
    if not partes:
        return amplo, params
    restrito = (
        f"EXISTS (SELECT 1 FROM pub.vRecursoBancoAtual {_ALIAS} "
        f"WHERE {_ALIAS}.FonteId={coluna_fonte_id} AND ({' OR '.join(partes)}))"
    )
    return f"(({amplo}) OR ({restrito}))", [*params, *valores]


def resolver_contexto_fonte(cur, usuario, fonte_id: int, acao="fonte.ler") -> dict:
    """Retorna apenas identificacao do pai; nao retorna um recurso autorizado."""
    if type(fonte_id) is not int or fonte_id <= 0:
        raise ValueError("FonteId deve ser inteiro positivo")
    sql, params = predicado_contexto_fonte(usuario, "f.FonteId", acao=acao)
    linha = cur.execute(
        f"SELECT f.FonteId,f.Ambiente FROM ctrl.Fonte f WHERE f.FonteId=? AND ({sql})",
        fonte_id, *params,
    ).fetchone()
    if linha is None:
        raise HTTPException(404, "Recurso nao encontrado")
    return {"FonteId": int(linha.FonteId), "Ambiente": linha.Ambiente}


def areas_navegaveis_fonte(cur, usuario, fonte_id: int, areas_disponiveis: dict) -> dict:
    """Acrescenta somente areas com descendente atual autorizado, sem inferir dados."""
    resultado = dict(areas_disponiveis)
    campos, valores, nomes = [], [], []
    instante = datetime.now(UTC)
    for area, acao in ACOES_AREAS.items():
        if resultado[area] or not possui_alcance_banco(usuario, acao, agora=instante):
            continue
        sql, params = predicado_contexto_fonte(usuario, "f.FonteId", acao=acao, agora=instante)
        campos.append(f"CONVERT(bit,CASE WHEN ({sql}) THEN 1 ELSE 0 END)")
        valores.extend(params)
        nomes.append(area)
    if campos:
        linha = cur.execute(
            f"SELECT {','.join(campos)} FROM ctrl.Fonte f WHERE f.FonteId=?",
            *valores, fonte_id,
        ).fetchone()
        if linha is not None:
            resultado.update(zip(nomes, (bool(v) for v in linha), strict=True))
    return resultado
