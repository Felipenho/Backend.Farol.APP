"""Paginacao server-side obrigatoria (docs/11 §3.1): pagina/tamanho, teto 500."""
from __future__ import annotations

from fastapi import Query


def parametros_pagina(
    pagina: int = Query(1, ge=1),
    tamanho: int = Query(50, ge=1, le=500),
) -> dict:
    return {"pagina": pagina, "tamanho": tamanho, "offset": (pagina - 1) * tamanho}


def envelope(itens: list, total: int, pag: dict) -> dict:
    return {"itens": itens, "total": total, "pagina": pag["pagina"], "tamanho": pag["tamanho"]}
