"""Recorte de leitura por ambiente, inclusive inativo; nunca amplia filtro invalido."""
from __future__ import annotations

from typing import Annotated

from fastapi import HTTPException
from pydantic import StringConstraints

FiltroAmbienteLeitura = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=20,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]*$",
    ),
]


def resolver_ambiente_leitura(cur, ambiente: str | None) -> str | None:
    """Valida o recorte sem ocultar ambientes inativos nem ampliar uma URL invalida."""
    if ambiente is None:
        return None
    row = cur.execute("SELECT Sigla FROM ctrl.Ambiente WHERE Sigla = ?", ambiente).fetchone()
    if row is None:
        raise HTTPException(422, "Ambiente nao cadastrado; escolha um ambiente ou remova o filtro.")
    return str(row.Sigla)
