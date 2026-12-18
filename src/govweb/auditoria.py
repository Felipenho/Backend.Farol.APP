"""Trilha de escrita da UI: toda mutacao registra quem/o-que/antes/depois."""
from __future__ import annotations

import json

from .db import cursor
from .identidade import Usuario


def registrar(usuario: Usuario, acao: str, entidade: str, entidade_id: str | None,
              antes: dict | None, depois: dict | None, correlacao_id: str | None,
              cur=None) -> None:
    def _inserir(cursor_atual) -> None:
        cursor_atual.execute(
            "INSERT INTO web.AuditoriaAcao (Usuario, Acao, Entidade, EntidadeId,"
            " DadosAntes, DadosDepois, CorrelacaoId, SujeitoId) VALUES (?,?,?,?,?,?,?,?)",
            usuario.email, acao, entidade, entidade_id,
            json.dumps(antes, ensure_ascii=False, default=str) if antes is not None else None,
            json.dumps(depois, ensure_ascii=False, default=str) if depois is not None else None,
            correlacao_id, usuario.sujeito_id,
        )

    if cur is not None:
        _inserir(cur)
        return

    # Compatibilidade para eventos sem mutacao associada. Rotas de escrita
    # passam explicitamente o cursor de `transacao()`.
    with cursor() as cursor_atual:
        _inserir(cursor_atual)
