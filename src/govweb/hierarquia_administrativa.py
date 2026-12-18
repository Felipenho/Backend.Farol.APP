"""Autoridade de propriedade local, separada de perfis e claims (IDS02).

Leituras projetam capacidades na fotografia atual. Escritas revalidam a sessao
sob a ordem PoliticaAcesso -> Conta -> Sessao; nunca conferem poder por rotulo,
PessoaId isolado, claim ou parametro HTTP. A infraestrutura/DBA continua sendo
uma fronteira privilegiada fora do RBAC humano.
"""
from __future__ import annotations

import json
from uuid import UUID

PROPRIETARIO_NECESSARIO = "Somente o proprietário autenticado pela conta local pode realizar esta ação."
CONTA_LOCAL_PROTEGIDA = "A conta principal local é permanente e não pode ser desativada."
ATRIBUICAO_LOCAL_PROTEGIDA = "A administração da conta principal local é permanente."
ULTIMA_ANCORA = "Mantenha um administrador global direto e permanente no provedor corporativo."


class ProprietarioNecessarioError(PermissionError):
    """A acao exige a sessao local vigente do titular da instalacao."""
    codigo = "PROPRIETARIO_NECESSARIO"


class MfaRecenteNecessarioError(ProprietarioNecessarioError):
    codigo = "MFA_RECENTE_NECESSARIO"


def proprietario_no_cursor(cur, ator, *, bloquear: bool = False) -> bool:
    from .local_repositorio import obter_sessao_no_cursor

    referencia = getattr(ator, "referencia_sessao_local", None)
    pessoa_id = getattr(ator, "pessoa_id", None)
    if (getattr(ator, "metodo_autenticacao", None) != "local"
            or not referencia or not pessoa_id or getattr(ator, "politica", None) is None):
        return False
    sessao = obter_sessao_no_cursor(cur, referencia, bloquear=bloquear)
    if sessao is None or sessao["autenticacao"] != "local" or sessao["pessoa_id"] != pessoa_id:
        return False
    if getattr(ator, "sujeito_id", None) != "farol:" + pessoa_id:
        return False
    return bool(cur.execute(
        "SELECT 1 FROM authlocal.Conta c JOIN authlocal.Instalacao i ON i.Id=c.Id "
        "JOIN web.Pessoa p ON p.PessoaId=c.PessoaId AND p.Ativa=1 "
        "WHERE c.Id=1 AND c.PessoaId=? AND i.ProvisionadaEm IS NOT NULL", pessoa_id,
    ).fetchval())


def exigir_proprietario_no_cursor(cur, ator) -> None:
    if cur.connection.autocommit is True:
        raise ValueError("A autoridade de proprietário exige transação de escrita")
    if not proprietario_no_cursor(cur, ator, bloquear=True):
        raise ProprietarioNecessarioError(PROPRIETARIO_NECESSARIO)
    from .local_repositorio import _agora, obter_sessao_no_cursor
    sessao = obter_sessao_no_cursor(cur, ator.referencia_sessao_local, bloquear=True)
    if sessao is None or sessao["mfa_recente_ate"] <= _agora(cur):
        raise MfaRecenteNecessarioError("Confirme novamente seu segundo fator para realizar esta ação.")


def pessoa_local_no_cursor(cur, pessoa_id) -> bool:
    return pessoa_id is not None and bool(cur.execute(
        "SELECT 1 FROM authlocal.Conta WHERE Id=1 AND PessoaId=?", pessoa_id,
    ).fetchval())


def grupo_protegido_no_cursor(cur, grupo_id) -> bool:
    # Ativo do grupo/membro/vinculo nao entra: reativar tambem concede poder.
    # Validade e invalidacao de grants nao sao editaveis pelo runtime.
    return bool(cur.execute(
        "SELECT 1 FROM web.AtribuicaoAcesso WHERE GrupoId=? AND Perfil='ADMINISTRADOR' "
        "AND TipoEscopo='GLOBAL' AND RevogadaEm IS NULL AND InvalidadaEm IS NULL "
        "AND (ValidaAte IS NULL OR ValidaAte>SYSUTCDATETIME())", grupo_id,
    ).fetchval())


def exigir_gestao_grupo_no_cursor(cur, ator, grupo_id) -> None:
    if grupo_protegido_no_cursor(cur, grupo_id):
        exigir_proprietario_no_cursor(cur, ator)


def ancoras_no_cursor(cur) -> dict[int, str]:
    """A mesma ancora direta por issuer preservada pelo guard transacional."""
    from .identidade_repositorio import hash_exato

    bruto = cur.execute(
        "SELECT r.ConfiguracaoJson FROM sso.Configuracao c "
        "JOIN sso.Revisao r ON r.RevisaoId=c.RevisaoAtivaId WHERE c.ConfiguracaoId=1",
    ).fetchval()
    if bruto is None:
        return {}
    issuer = json.loads(bruto)["issuer"]
    rows = cur.execute(
        "SELECT DISTINCT a.AtribuicaoId,p.PessoaId FROM web.Pessoa p "
        "JOIN web.IdentidadeExterna i ON i.PessoaId=p.PessoaId "
        "JOIN web.AtribuicaoAcesso a ON a.PessoaId=p.PessoaId "
        "WHERE p.Ativa=1 AND i.IssuerHash=? AND CONVERT(VARBINARY(MAX),i.Issuer)=? "
        "AND a.Perfil='ADMINISTRADOR' AND a.TipoEscopo='GLOBAL' AND a.GrupoId IS NULL "
        "AND a.RevogadaEm IS NULL AND a.ValidaAte IS NULL AND a.InvalidadaEm IS NULL",
        hash_exato(issuer), issuer.encode("utf-16-le"),
    ).fetchall()
    return {int(r.AtribuicaoId): str(UUID(str(r.PessoaId))) for r in rows}


def capacidade_grupo_no_cursor(cur, ator, grupo_id, *, proprietario=None) -> dict:
    protegido = grupo_protegido_no_cursor(cur, grupo_id)
    if proprietario is None:
        proprietario = proprietario_no_cursor(cur, ator)
    permitido = not protegido or proprietario
    return {"administracao_global_protegida": protegido, "pode_alterar_estado": permitido,
            "pode_gerir_membros": permitido, "pode_gerir_vinculos": permitido,
            "motivo_bloqueio": None if permitido else PROPRIETARIO_NECESSARIO}


def motivo_revogacao(registro, *, proprietario, pessoa_local, ancoras) -> str | None:
    if registro["RevogadaEm"] is not None:
        return "Esta atribuição já foi revogada."
    if registro["Perfil"] == "ADMINISTRADOR":
        if pessoa_local:
            return ATRIBUICAO_LOCAL_PROTEGIDA
        if not proprietario:
            return PROPRIETARIO_NECESSARIO
        if len(ancoras) == 1 and registro["AtribuicaoId"] in ancoras:
            return ULTIMA_ANCORA
    return None
