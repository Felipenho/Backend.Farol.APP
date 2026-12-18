"""Identidade canonica e compatibilidade legada das fontes.

`FonteId` e a identidade estavel. O nome existe somente como adaptador para
clientes antigos e nunca pode escolher silenciosamente entre fontes homonimas.
"""
from __future__ import annotations

from typing import Literal

from fastapi import HTTPException

OrigemIdentidadeFonte = Literal[
    "catalogo", "colunas_sensiveis", "fila_curadoria",
    "matriz_acesso", "alto_privilegio", "permissoes_servidor", "membros_role", "principais_risco",
]

# SQL inteiramente estatico: a origem nunca vem do request. As consultas
# separadas evitam ampliar o universo da resolucao e evitam interpolar nomes de
# objetos, mesmo que a escolha abaixo ja seja limitada pelo Literal.
_CONSULTAS_POR_ORIGEM: dict[OrigemIdentidadeFonte, str] = {
    "catalogo": """
        SELECT TOP (2) FonteId
        FROM (
            SELECT DISTINCT FonteId
            FROM pub.vCatalogoDados
            WHERE NomeFonte = ?
        ) AS publicadas
        ORDER BY FonteId
    """,
    "colunas_sensiveis": """
        SELECT TOP (2) FonteId
        FROM (
            SELECT DISTINCT FonteId
            FROM pub.vColunasSensiveis
            WHERE NomeFonte = ?
        ) AS publicadas
        ORDER BY FonteId
    """,
    "fila_curadoria": """
        SELECT TOP (2) FonteId
        FROM (
            SELECT DISTINCT FonteId
            FROM pub.vFilaCuradoriaPii
            WHERE NomeFonte = ?
        ) AS publicadas
        ORDER BY FonteId
    """,
    "matriz_acesso": """
        SELECT TOP (2) FonteId
        FROM (
            SELECT DISTINCT FonteId
            FROM pub.vMatrizAcesso
            WHERE NomeFonte = ?
        ) AS publicadas
        ORDER BY FonteId
    """,
    "alto_privilegio": """
        SELECT TOP (2) FonteId
        FROM (
            SELECT DISTINCT FonteId
            FROM pub.vAltoPrivilegio
            WHERE NomeFonte = ?
        ) AS publicadas
        ORDER BY FonteId
    """,
    "permissoes_servidor": """
        SELECT TOP (2) FonteId
        FROM (
            SELECT DISTINCT FonteId
            FROM pub.vPermissaoServidor
            WHERE NomeFonte = ?
        ) AS publicadas
        ORDER BY FonteId
    """,
    "membros_role": """
        SELECT TOP (2) FonteId
        FROM (
            SELECT DISTINCT FonteId
            FROM pub.vMembroRole
            WHERE NomeFonte = ?
        ) AS publicadas
        ORDER BY FonteId
    """,
    "principais_risco": """
        SELECT TOP (2) FonteId
        FROM (
            SELECT DISTINCT FonteId
            FROM pub.vPrincipalRisco
            WHERE NomeFonte = ?
        ) AS publicadas
        ORDER BY FonteId
    """,
}


def resolver_fonte_id(
    cur,
    fonte_id: int | None,
    fonte: str | None,
    *,
    origem: OrigemIdentidadeFonte = "catalogo",
) -> int | None:
    """Resolve um nome legado somente quando ele identifica uma fonte publicada.

    O caminho canonico por ID nao paga consulta adicional. Se ambos os
    parametros forem enviados, o ID prevalece. A equivalencia do nome fica a
    cargo da collation do SQL Server, a mesma regra usada pelo catalogo.
    """
    if fonte_id is not None:
        return fonte_id
    if fonte is None:
        return None

    cur.execute(_CONSULTAS_POR_ORIGEM[origem], fonte)
    ids = [int(linha[0]) for linha in cur.fetchall()]
    if len(ids) > 1:
        raise HTTPException(
            status_code=409,
            detail="Nome de fonte ambiguo; informe fonte_id para selecionar a fonte.",
        )
    return ids[0] if ids else None
