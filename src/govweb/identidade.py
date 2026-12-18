"""Identidade autenticada; rotulo legivel nao define a autoria (ADR-0042)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256

from .autorizacao import ACOES_POR_PERFIL, Acao, Politica, Recurso, TipoEscopo


@dataclass(frozen=True)
class Usuario:
    email: str
    papel: str
    sujeito_id: str
    politica: Politica | None = field(default=None, repr=False)
    pessoa_id: str | None = None
    grupos_oidc: tuple[int, ...] = ()
    geracao_oidc: int | None = None
    grupos_oidc_validos_ate: datetime | None = None
    issuer_oidc: str | None = field(default=None, repr=False)
    claims_oidc: dict | None = field(default=None, repr=False)
    metodo_autenticacao: str = "oidc"
    referencia_sessao_local: str | None = field(default=None, repr=False, compare=False)

    def _possui_acao(self, acao: Acao) -> bool:
        if self.politica is None or not self.politica.pessoa_ativa:
            return False
        agora = datetime.now(UTC)
        return any(acao in ACOES_POR_PERFIL[a.perfil]
                   and a.vigente(agora)
                   for a in self.politica.atribuicoes)

    def pode_operar(self) -> bool:
        if self.politica is not None:
            return self._possui_acao(Acao.OPERACAO_COLETAR) or self._possui_acao(Acao.FONTE_GERIR)
        return self.papel in {"OPERADOR", "ADMIN"}

    def pode_curar(self) -> bool:
        if self.politica is not None:
            return self._possui_acao(Acao.PRIVACIDADE_CURAR)
        return self.papel in {"CURADOR", "ADMIN"}

    def eh_admin(self) -> bool:
        if self.politica is not None:
            return self.politica.avaliar(Acao.ADMIN_PERMISSOES, Recurso(TipoEscopo.GLOBAL),
                                        agora=datetime.now(UTC)).permitido
        return self.papel == "ADMIN"


def sujeito_dev(email: str) -> str:
    # DEV nao tem diretorio de pessoas. O endereco e a chave da conta sintetica,
    # em namespace proprio; nao ha inferencia de identidade humana ou Entra.
    return "dev:" + sha256(email.strip().casefold().encode("utf-8")).hexdigest()
