"""UX11/UX12: resumo paginado e serie de espaco, sem alterar a leitura legada."""
from __future__ import annotations

import json
from datetime import UTC, datetime, time, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import StringConstraints

from .acesso_http import exigir_em_algum_escopo, predicado_banco, resolver_ambiente_filtrado
from .autorizacao import Acao
from .contexto_ambiente import FiltroAmbienteLeitura
from .crescimento import comparar, ponto_publico, segmentos_identidade
from .db import leitura_snapshot, linhas_como_dict
from .esquemas import RESPOSTAS_COMUNS
from .paginacao import parametros_pagina
from .seguranca import obter_usuario_atual

router = APIRouter(dependencies=[Depends(obter_usuario_atual)], responses=RESPOSTAS_COMUNS)
Granularidade = Literal["dia", "hora"]
FiltroBanco = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
_CONTEXTO = "BancoDadosId, RecursoBancoId, FonteId, NomeFonte, Ambiente, NomeServidor, TipoFonte, NomeBanco, EstaPresente"
_PONTO = ("BancoDadosId, RecursoBancoId, FonteId, OrdemPonto, ObservadoEm, DadosAlocadosMiB, LogAlocadoMiB, "
          "UsadoMiB, LivreMiB, Amostras, InicioEvidenciaEm, FimEvidenciaEm, FimExclusivo")


def _agora() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _periodo(granularidade: Granularidade, dias: int) -> tuple[datetime, datetime, datetime]:
    agora = _agora()
    if granularidade == "dia":
        inicio = datetime.combine(agora.date() - timedelta(days=dias - 1), time.min)
        fim = datetime.combine(agora.date() + timedelta(days=1), time.min)
    else:
        inicio, fim = agora - timedelta(days=dias), agora
    return inicio, fim, agora


def _view(granularidade: Granularidade) -> str:
    return "pub.vEspacoBancoDiario" if granularidade == "dia" else "pub.vEspacoBancoAmostra"


def _filtro_contexto(ambiente: str | None, fonte_id: int | None, banco: str | None,
                     incluir_removidos: bool, usuario) -> tuple[str, list]:
    predicado, valores = predicado_banco(usuario, Acao.CATALOGO_LER, "b.FonteId",
                                         "b.RecursoBancoId", historico=True)
    filtros = [predicado]
    if not incluir_removidos:
        filtros.append("EstaPresente=1")
    if ambiente is not None:
        filtros.append("Ambiente=?")
        valores.append(ambiente)
    if fonte_id is not None:
        filtros.append("FonteId=?")
        valores.append(fonte_id)
    if banco is not None:
        # Busca literal por trecho. %, _ e [ nao ampliam o filtro acidentalmente.
        literal = banco.replace("[", "[[]").replace("%", "[%]").replace("_", "[_]")
        filtros.append("NomeBanco LIKE ?")
        valores.append(f"%{literal}%")
    return " AND ".join(filtros) or "1=1", valores


def _paginacao(total: int, pag: dict) -> dict:
    paginas = max(1, (total + pag["tamanho"] - 1) // pag["tamanho"])
    pagina = min(pag["pagina"], paginas)
    return {"total": total, "pagina": pagina, "tamanho": pag["tamanho"],
            "paginas": paginas, "pagina_ajustada": pagina != pag["pagina"]}


def _envelope(itens: list, pag: dict, granularidade: Granularidade,
              inicio: datetime, fim: datetime) -> dict:
    return {"versao_contrato": 1, "granularidade": granularidade, "unidade": "MiB",
            "inicio_utc": inicio.isoformat() + "Z", "fim_utc": fim.isoformat() + "Z",
            **pag, "itens": itens}


def _identidades(cur, bancos: list[dict]) -> dict[int, list[dict]]:
    if not bancos:
        return {}
    ids = sorted({b["BancoDadosId"] for b in bancos if b["RecursoBancoId"] is None})
    if not ids:
        return {}
    marcadores = ",".join("?" for _ in ids)
    cur.execute(f"""
        SELECT BancoDadosId, FonteId, InicioEm, FimEm, Conhecida, Assinatura
        FROM pub.vEspacoBancoIdentidade WHERE BancoDadosId IN ({marcadores})
        ORDER BY BancoDadosId, InicioEm, FimEm
    """, *ids)
    versoes: dict[int, list] = {i: [] for i in ids}
    for versao in linhas_como_dict(cur):
        versoes[versao["BancoDadosId"]].append(versao)
    fontes = sorted({b["FonteId"] for b in bancos})
    cur.execute(f"""
        SELECT FonteId, AlteradoEm FROM pub.vEspacoFonteMudancaDestino
        WHERE FonteId IN ({','.join('?' for _ in fontes)})
        ORDER BY FonteId, AlteradoEm
    """, *fontes)
    mudancas: dict[int, list] = {f: [] for f in fontes}
    for mudanca in linhas_como_dict(cur):
        mudancas[mudanca["FonteId"]].append(mudanca["AlteradoEm"])
    return {b["BancoDadosId"]: segmentos_identidade(
        versoes[b["BancoDadosId"]], sorted(set(mudancas[b["FonteId"]])),
    ) for b in bancos if b["RecursoBancoId"] is None}


def _chave(item):
    return item["BancoDadosId"], item["RecursoBancoId"]


def _pares(bancos, alias="p"):
    # Identificadores constantes dos handlers; valores sempre parametrizados.
    if alias != "p":
        raise ValueError("Alias de pontos nao autorizado")
    return (
        "EXISTS (SELECT 1 FROM OPENJSON(?) WITH (banco bigint, recurso bigint) k "
        "WHERE k.banco=p.BancoDadosId AND (k.recurso=p.RecursoBancoId OR "
        "(k.recurso IS NULL AND p.RecursoBancoId IS NULL)))",
        json.dumps([{"banco": b["BancoDadosId"], "recurso": b["RecursoBancoId"]} for b in bancos]),
    )


def _ponto_publico(ponto, identidades, *, hoje, diario):
    legado = ponto_publico(ponto, identidades.get(ponto["BancoDadosId"], []),
                           hoje=hoje, diario=diario)
    recurso = ponto["RecursoBancoId"]
    if recurso is not None:
        # A prova imutavel gravada no fato substitui heuristicas do pai atual.
        legado["TrechoId"] = f"banco:{recurso}"
    return {**legado, "RecursoBancoId": recurso}


@router.get("/operacao/crescimento/resumo", tags=["Operacao"],
            summary="Espaco dos bancos: resumo paginado por identidade")
def crescimento_resumo(
    granularidade: Granularidade = "dia", dias: int = Query(30, ge=1, le=730),
    ambiente: FiltroAmbienteLeitura | None = None,
    fonte_id: int | None = Query(None, gt=0), banco: FiltroBanco | None = None,
    incluir_removidos: bool = False, pag: dict = Depends(parametros_pagina),
    usuario=Depends(obter_usuario_atual),
) -> dict:
    exigir_em_algum_escopo(usuario, Acao.CATALOGO_LER)
    inicio, fim, agora = _periodo(granularidade, dias)
    view = _view(granularidade)
    with leitura_snapshot() as cur:
        ambiente = resolver_ambiente_filtrado(cur, usuario, ambiente)
        filtro, valores = _filtro_contexto(ambiente, fonte_id, banco, incluir_removidos, usuario)
        base = (f"FROM pub.vEspacoBancoContextoRecurso b WHERE {filtro} AND EXISTS ("
                f"SELECT 1 FROM {view} p WHERE p.BancoDadosId=b.BancoDadosId "
                "AND p.FonteId=b.FonteId AND (p.RecursoBancoId=b.RecursoBancoId OR "
                "(p.RecursoBancoId IS NULL AND b.RecursoBancoId IS NULL)) "
                "AND p.ObservadoEm>=? AND p.ObservadoEm<?)")
        cur.execute(f"SELECT COUNT_BIG(*) {base}", *valores, inicio, fim)
        pagina = _paginacao(int(cur.fetchone()[0]), pag)
        offset = (pagina["pagina"] - 1) * pagina["tamanho"]
        cur.execute(f"""
            SELECT {_CONTEXTO} {base}
            ORDER BY NomeBanco, NomeFonte, FonteId, BancoDadosId, RecursoBancoId
            OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
        """, *valores, inicio, fim, offset, pagina["tamanho"])
        bancos = linhas_como_dict(cur)
        if not bancos:
            return _envelope([], pagina, granularidade, inicio, fim)
        identidades = _identidades(cur, bancos)
        pares, params_pares = _pares(bancos)
        acesso, params_acesso = predicado_banco(
            usuario, Acao.CATALOGO_LER, "p.FonteId", "p.RecursoBancoId", historico=True,
        )
        # O SQL reduz cada banco a tres pontas no maximo. Nunca transportar toda
        # a serie para produzir a pagina resumida. Nulos nao viram zero nem base.
        cur.execute(f"""
            WITH pontos AS (
                SELECT {_PONTO},
                       Pontos=COUNT_BIG(*) OVER (PARTITION BY BancoDadosId, RecursoBancoId),
                       PrimeiraValida=ROW_NUMBER() OVER (PARTITION BY BancoDadosId, RecursoBancoId ORDER BY
                           CASE WHEN UsadoMiB IS NULL THEN 1 ELSE 0 END, ObservadoEm, OrdemPonto),
                       UltimaValida=ROW_NUMBER() OVER (PARTITION BY BancoDadosId, RecursoBancoId ORDER BY
                           CASE WHEN UsadoMiB IS NULL THEN 1 ELSE 0 END, ObservadoEm DESC, OrdemPonto DESC),
                       Ultima=ROW_NUMBER() OVER (PARTITION BY BancoDadosId, RecursoBancoId ORDER BY ObservadoEm DESC, OrdemPonto DESC)
                FROM {view} p WHERE {pares} AND {acesso}
                  AND ObservadoEm>=? AND ObservadoEm<?
            )
            SELECT {_PONTO}, Pontos, PrimeiraValida, UltimaValida, Ultima
            FROM pontos WHERE PrimeiraValida=1 OR UltimaValida=1 OR Ultima=1
            ORDER BY BancoDadosId, RecursoBancoId, ObservadoEm, OrdemPonto
        """, params_pares, *params_acesso, inicio, fim)
        pontas = {_chave(b): [] for b in bancos}
        for ponto in linhas_como_dict(cur):
            pontas[_chave(ponto)].append(ponto)
        itens = []
        for contexto in bancos:
            pontos = pontas[_chave(contexto)]
            primeiro = next(p for p in pontos if p["PrimeiraValida"] == 1)
            ultimo_valido = next(p for p in pontos if p["UltimaValida"] == 1)
            ultimo = next(p for p in pontos if p["Ultima"] == 1)
            opcoes = {"hoje": agora.date(), "diario": granularidade == "dia"}
            itens.append({**contexto, "Pontos": ultimo["Pontos"],
                          "ultimo": _ponto_publico(ultimo, identidades, **opcoes),
                          "variacao": comparar(_ponto_publico(primeiro, identidades, **opcoes),
                                               _ponto_publico(ultimo_valido, identidades, **opcoes))})
        return _envelope(itens, pagina, granularidade, inicio, fim)


@router.get("/operacao/crescimento/bancos/{banco_id}/serie", tags=["Operacao"],
            summary="Serie paginada de um banco; identidade e recorte explicitos")
def crescimento_serie(
    banco_id: int = Path(gt=0), granularidade: Granularidade = "dia",
    recurso_banco_id: int | None = Query(None, gt=0, le=9_007_199_254_740_991),
    apenas_sem_identidade: bool = False,
    dias: int = Query(30, ge=1, le=730), ambiente: FiltroAmbienteLeitura | None = None,
    fonte_id: int | None = Query(None, gt=0), banco: FiltroBanco | None = None,
    incluir_removidos: bool = False, pag: dict = Depends(parametros_pagina),
    usuario=Depends(obter_usuario_atual),
) -> dict:
    inicio, fim, agora = _periodo(granularidade, dias)
    view = _view(granularidade)
    with leitura_snapshot() as cur:
        ambiente = resolver_ambiente_filtrado(cur, usuario, ambiente)
        filtro, valores = _filtro_contexto(ambiente, fonte_id, banco, incluir_removidos, usuario)
        if recurso_banco_id is not None and apenas_sem_identidade:
            raise HTTPException(422, "Selecione uma geracao ou apenas dados sem identificacao.")
        if recurso_banco_id is not None:
            filtro += " AND b.RecursoBancoId=?"
            valores.append(recurso_banco_id)
        elif apenas_sem_identidade:
            filtro += " AND b.RecursoBancoId IS NULL"
        cur.execute(f"SELECT {_CONTEXTO} FROM pub.vEspacoBancoContextoRecurso b "
                    f"WHERE BancoDadosId=? AND {filtro}", banco_id, *valores)
        bancos = linhas_como_dict(cur)
        if not bancos:
            raise HTTPException(404, "Banco nao encontrado no recorte selecionado.")
        if len(bancos) != 1:
            raise HTTPException(409, "Ha mais de uma identificacao deste banco; selecione uma na lista.")
        contexto = bancos[0]
        identidades = _identidades(cur, bancos)
        pares, params_pares = _pares(bancos)
        acesso, params_acesso = predicado_banco(
            usuario, Acao.CATALOGO_LER, "p.FonteId", "p.RecursoBancoId", historico=True,
        )
        base = f"FROM {view} p WHERE {pares} AND {acesso} AND ObservadoEm>=? AND ObservadoEm<?"
        params = [params_pares, *params_acesso, inicio, fim]
        cur.execute(f"SELECT COUNT_BIG(*) {base}", *params)
        pagina = _paginacao(int(cur.fetchone()[0]), pag)
        offset = (pagina["pagina"] - 1) * pagina["tamanho"]
        # A unica linha extra fornece a comparacao anterior na fronteira da
        # pagina. Continua dentro do periodo declarado; nao e uma base oculta.
        tem_base = offset > 0
        cur.execute(f"SELECT {_PONTO} {base} ORDER BY ObservadoEm, OrdemPonto "
                    "OFFSET ? ROWS FETCH NEXT ? ROWS ONLY", *params,
                    max(0, offset - 1), pagina["tamanho"] + int(tem_base))
        pontos = [_ponto_publico(p, identidades, hoje=agora.date(), diario=granularidade == "dia")
                  for p in linhas_como_dict(cur)]
        anterior = pontos.pop(0) if tem_base and pontos else None
        itens = []
        for ponto in pontos:
            itens.append({**ponto, "variacao_anterior": comparar(anterior, ponto),
                          "variacao_dia_anterior": comparar(anterior, ponto, dia_anterior=True)
                          if granularidade == "dia" else None})
            anterior = ponto
        return {**_envelope(itens, pagina, granularidade, inicio, fim), "banco": contexto}
