"""Registro de identidade OIDC verificada, ainda sem ligacao ao login ativo.

O chamador valida criptografia/issuer/audience/prova antes desta fronteira.
Nao associa contas por e-mail, claims de papel ou web.Usuario.Papel.
"""
from __future__ import annotations

from hashlib import sha256
from uuid import UUID, uuid4

from . import auditoria
from .db import transacao
from .identidade import Usuario


class ColisaoIdentidadeError(RuntimeError):
    """O indice hash encontrou textos diferentes; nunca reutilizar a pessoa."""


def texto_exato(valor: str, limite: int, campo: str) -> str:
    if not isinstance(valor, str) or not valor or "\x00" in valor:
        raise ValueError(f"{campo} invalido")
    try:
        tamanho = len(valor.encode("utf-16-le")) // 2
    except UnicodeEncodeError as exc:
        raise ValueError(f"{campo} invalido") from exc
    if tamanho > limite:
        raise ValueError(f"{campo} excede o limite")
    return valor


def hash_exato(valor: str) -> bytes:
    """Mesmos bytes de CONVERT(VARBINARY(MAX), NVARCHAR) no SQL Server."""
    return sha256(valor.encode("utf-16-le")).digest()


def registrar_identidade_verificada(
    issuer: str, subject: str, rotulo: str | None = None, *, correlacao_id: str | None = None,
) -> str:
    with transacao() as cur:
        return registrar_identidade_verificada_no_cursor(
            cur, issuer, subject, rotulo, correlacao_id=correlacao_id,
        )


def registrar_identidade_verificada_no_cursor(
    cur, issuer: str, subject: str, rotulo: str | None = None, *, correlacao_id: str | None = None,
) -> str:
    """Registra na transacao do chamador; ativacao pode desfazer uma conta sem admin."""
    issuer = texto_exato(issuer, 2048, "issuer")
    subject = texto_exato(subject, 255, "subject")
    rotulo = texto_exato(rotulo.strip() if rotulo else "Conta autenticada", 256, "rotulo")
    row = cur.execute(
        "SELECT IdentidadeId, PessoaId, Issuer, Subject FROM web.IdentidadeExterna "
        "WITH (UPDLOCK, HOLDLOCK) WHERE IssuerHash=? AND SubjectHash=?",
        hash_exato(issuer), hash_exato(subject),
    ).fetchone()
    if row is not None:
        if row.Issuer != issuer or row.Subject != subject:
            raise ColisaoIdentidadeError("Colisao na chave de identidade externa")
        pessoa_id = str(UUID(str(row.PessoaId)))
        cur.execute("UPDATE web.Pessoa SET Rotulo=? WHERE PessoaId=?", rotulo, pessoa_id)
        cur.execute(
            "UPDATE web.IdentidadeExterna SET UltimoLoginEm=SYSUTCDATETIME() WHERE IdentidadeId=?",
            row.IdentidadeId,
        )
        return pessoa_id

    pessoa_id = str(uuid4())
    cur.execute("INSERT INTO web.Pessoa(PessoaId, Rotulo) VALUES(?,?)", pessoa_id, rotulo)
    row = cur.execute(
        "INSERT INTO web.IdentidadeExterna(PessoaId, Issuer, Subject) "
        "OUTPUT INSERTED.IdentidadeId VALUES(?,?,?)", pessoa_id, issuer, subject,
    ).fetchone()
    auditoria.registrar(
        Usuario(rotulo, "VIEWER", "farol:" + pessoa_id),
        "REGISTRAR_IDENTIDADE", "web.IdentidadeExterna", str(row.IdentidadeId), None,
        {"PessoaId": pessoa_id, "Issuer": issuer}, correlacao_id, cur=cur,
    )
    return pessoa_id
