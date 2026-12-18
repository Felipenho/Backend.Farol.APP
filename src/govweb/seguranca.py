"""Autenticacao do Farol: sessoes OIDC/local ou laboratorio explicitamente DEV.

O BFF encaminha a sessao opaca do backend em OIDC; tokens avulsos e headers de
desenvolvimento nao autenticam esse modo. DEV permanece somente para testes e
laboratorio com frontend privado, sem identidade corporativa ou fallback.
As permissoes OIDC/local sao reavaliadas pela politica granular (ADR-0046).
"""
from __future__ import annotations

import logging

from fastapi import Depends, HTTPException, Request

from .config import get_settings
from .db import transacao
from .identidade import Usuario, sujeito_dev

logger = logging.getLogger("govweb.seguranca")

PAPEIS = frozenset({"VIEWER", "OPERADOR", "CURADOR", "ADMIN"})


def _jit_usuario(usuario: Usuario) -> None:
    """Espelho por sujeito estavel; nunca reivindicar legado por email."""
    with transacao() as cur:
        # Serializa o primeiro acesso e a mudanca de papel da MESMA identidade.
        # O indice unico filtrado admite legados NULL sem misturar seus autores.
        linha = cur.execute(
            "SELECT UsuarioId, Papel FROM web.Usuario WITH (UPDLOCK, SERIALIZABLE) "
            "WHERE SujeitoId = ?", usuario.sujeito_id,
        ).fetchone()
        if linha is None:
            cur.execute(
                "INSERT INTO web.Usuario (Email, Papel, SujeitoId, UltimoAcessoEm) "
                "VALUES (?,?,?,SYSUTCDATETIME())",
                usuario.email, usuario.papel, usuario.sujeito_id,
            )
        else:
            cur.execute(
                "UPDATE web.Usuario SET Email=?, Papel=?, UltimoAcessoEm=SYSUTCDATETIME() "
                "WHERE UsuarioId=?", usuario.email, usuario.papel, linha.UsuarioId,
            )
            if linha.Papel != usuario.papel:
                from . import auditoria

                auditoria.registrar(
                    usuario, "MUDANCA_PAPEL", "web.Usuario", str(linha.UsuarioId),
                    antes={"papel": linha.Papel},
                    depois={"papel": usuario.papel, "origem": "JIT"},
                    correlacao_id=None, cur=cur,
                )


def obter_usuario_atual(request: Request) -> Usuario:
    s = get_settings()

    if s.auth_mode == "oidc":
        from .oidc_runtime import autenticar_oidc

        return getattr(request.state, "usuario_oidc", None) or autenticar_oidc(request)

    if s.auth_mode == "dev":
        # FAIL CLOSED (auditoria 2026-07-22): o proxy injeta os headers para
        # TODA sessao valida - request sem eles e anomalo (acesso direto ao
        # backend ou regressao do proxy) e NUNCA vira admin por default.
        email = request.headers.get("X-Dev-Email")
        if not email:
            raise HTTPException(401, "Sessao dev ausente (X-Dev-Email)")
        papel = request.headers.get("X-Dev-Papel", "VIEWER").upper()
        if papel not in PAPEIS:
            raise HTTPException(401, f"Papel dev invalido: {papel}")
        if len(email) > 256:
            raise HTTPException(401, "Identificacao dev invalida")
        usuario = Usuario(email=email, papel=papel, sujeito_id=sujeito_dev(email))
    else:
        # Defesa inclusive contra um objeto Settings construido sem validacao.
        # Modo removido/desconhecido nunca escolhe uma autenticacao alternativa.
        raise HTTPException(503, "Modo de autenticacao indisponivel")

    try:
        _jit_usuario(usuario)
    except Exception:
        logger.exception("JIT de usuario falhou (seguindo sem espelho)")
    return usuario


def exigir_operador(usuario: Usuario = Depends(obter_usuario_atual)) -> Usuario:
    if not usuario.pode_operar():
        raise HTTPException(403, "Permissao negada: requer papel OPERADOR ou ADMIN")
    return usuario


def exigir_curador(usuario: Usuario = Depends(obter_usuario_atual)) -> Usuario:
    if not usuario.pode_curar():
        raise HTTPException(403, "Permissao negada: requer papel CURADOR ou ADMIN")
    return usuario


def exigir_admin(usuario: Usuario = Depends(obter_usuario_atual)) -> Usuario:
    if not usuario.eh_admin():
        raise HTTPException(403, "Permissao negada: requer papel ADMIN")
    return usuario
