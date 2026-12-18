"""Rotas de administracao (admin-only): usuarios (espelho JIT) e auditoria da UI."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from .acesso_http import exigir_recurso
from .autorizacao import Acao, Recurso, TipoEscopo
from .db import leitura_snapshot, linhas_como_dict
from .esquemas import RESPOSTAS_COMUNS
from .paginacao import envelope, parametros_pagina
from .seguranca import Usuario, obter_usuario_atual

router = APIRouter(prefix="/admin", tags=["Administracao"],
                   dependencies=[Depends(obter_usuario_atual)],
                   responses=RESPOSTAS_COMUNS)


@router.get("/usuarios")
def listar_usuarios(ator: Usuario = Depends(obter_usuario_atual)) -> dict:
    exigir_recurso(ator, Acao.ADMIN_USUARIOS, Recurso(TipoEscopo.GLOBAL))
    with leitura_snapshot() as cur:
        cur.execute("SELECT UsuarioId, Email, SujeitoId, Papel, CriadoEm, UltimoAcessoEm "
                    "FROM web.Usuario ORDER BY Email, UsuarioId")
        return {"itens": linhas_como_dict(cur)}


@router.get("/auditoria")
def listar_auditoria(pag: dict = Depends(parametros_pagina),
                     usuario: str | None = None, entidade: str | None = None,
                     acao: str | None = None, correlacao_id: str | None = None,
                     sujeito_id: str | None = Query(default=None, min_length=1, max_length=100),
                     ator: Usuario = Depends(obter_usuario_atual)) -> dict:
    exigir_recurso(ator, Acao.ADMIN_AUDITORIA, Recurso(TipoEscopo.GLOBAL))
    filtros, params = [], []
    if sujeito_id:
        filtros.append("SujeitoId = ?"); params.append(sujeito_id)
    if usuario:
        filtros.append("Usuario LIKE ?"); params.append(f"%{usuario}%")
    if entidade:
        filtros.append("Entidade = ?"); params.append(entidade)
    if acao:
        filtros.append("Acao = ?"); params.append(acao.upper())
    if correlacao_id:
        # P10 (pedido do cliente): "ver o fluxo inteiro" - todas as acoes da mesma
        # requisicao compartilham o CorrelacaoId; a coluna ja aparecia na tela
        filtros.append("CorrelacaoId = ?"); params.append(correlacao_id)
    where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
    sql = f"""SELECT AcaoId, Usuario, SujeitoId, Acao, Entidade, EntidadeId,
                     CONVERT(NVARCHAR(MAX), DadosAntes)  AS DadosAntes,
                     CONVERT(NVARCHAR(MAX), DadosDepois) AS DadosDepois,
                     CorrelacaoId, RealizadoEm
              FROM web.AuditoriaAcao {where}"""
    with leitura_snapshot() as cur:
        total_sql = f"SELECT COUNT(*) FROM web.AuditoriaAcao {where}"
        cur.execute(total_sql, *params)
        total = int(cur.fetchone()[0])
        cur.execute(f"{sql} ORDER BY RealizadoEm DESC, AcaoId DESC OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
                    *params, pag["offset"], pag["tamanho"])
        return envelope(linhas_como_dict(cur), total, pag)
