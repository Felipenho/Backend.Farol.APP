"""Decisao pura de delegacao limitada (ADR-0046), ainda sem endpoint publicado.

O repositorio resolve o alvo e os limites na mesma transacao da politica.
A autoridade de proprietario exigida para o perfil global e uma guarda adicional
no repositorio; esta decisao pura nao autentica sessao local.
Uma decisao sempre usa uma unica autoridade; nunca soma poderes entre escopos.
A procedencia nao cria dependencia recursiva da concessao anterior.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .autorizacao import (
    Atribuicao,
    Escopo,
    LimitesDelegacao,
    Perfil,
    Politica,
    Recurso,
    TipoEscopo,
)


@dataclass(frozen=True, slots=True)
class DecisaoDelegacao:
    permitido: bool
    motivo: str
    autoridade_id: int | None = None
    ambiente_limite: str | None = None


def escopo_do_recurso(recurso: Recurso) -> Escopo:
    """Retira o contexto resolvido sem converter um filho em escopo de pai."""
    if type(recurso) is not Recurso:
        raise ValueError("Recurso deve ser resolvido pelo servidor")
    return Escopo(
        recurso.tipo,
        ambiente=recurso.ambiente if recurso.tipo == TipoEscopo.AMBIENTE else None,
        fonte_id=recurso.fonte_id if recurso.tipo == TipoEscopo.FONTE else None,
        credencial_id=recurso.credencial_id,
        recurso_banco_id=recurso.recurso_banco_id,
    )


def _validar(politica: Politica, agora: datetime) -> None:
    if type(politica) is not Politica:
        raise ValueError("Politica autenticada obrigatoria")
    if not isinstance(agora, datetime) or agora.utcoffset() is None:
        raise ValueError("Instante exige data com fuso horario")


def _prazo_coberto(autoridade: Atribuicao, valida_ate: datetime | None) -> bool:
    return (autoridade.valida_ate is None
            or (valida_ate is not None and valida_ate <= autoridade.valida_ate))


def _limite(autoridade: Atribuicao) -> str | None:
    return (autoridade.escopo.ambiente if autoridade.escopo.tipo == TipoEscopo.AMBIENTE
            else autoridade.ambiente_limite)


def _poder_coberto(autoridade: Atribuicao, perfil: Perfil,
                  delegacao: LimitesDelegacao | None) -> bool:
    limites = autoridade.delegacao
    if autoridade.perfil != Perfil.ADMIN_ESCOPO or limites is None:
        return False
    if perfil == Perfil.ADMIN_ESCOPO:
        return (limites.pode_subdelegar and delegacao is not None
                and limites.contem(delegacao))
    return perfil in limites.perfis


def avaliar_concessao(
    politica: Politica, perfil: Perfil | str, recurso: Recurso, *,
    agora: datetime, valida_ate: datetime | None = None,
    delegacao: LimitesDelegacao | None = None, destinatario_e_ator: bool = False,
) -> DecisaoDelegacao:
    _validar(politica, agora)
    if type(destinatario_e_ator) is not bool:
        raise ValueError("Relacao com destinatario deve ser resolvida pelo servidor")
    # Reusa as invariantes do grant, inclusive os perfis que nao admitem BANCO.
    proposta = Atribuicao(1, perfil, escopo_do_recurso(recurso),
                         valida_ate=valida_ate, delegacao=delegacao)
    if not politica.pessoa_ativa:
        return DecisaoDelegacao(False, "PESSOA_INATIVA")
    if valida_ate is not None and valida_ate <= agora:
        return DecisaoDelegacao(False, "VALIDADE_ENCERRADA")
    autoridades = sorted(politica.atribuicoes, key=lambda a: (
        a.perfil != Perfil.ADMINISTRADOR, a.atribuicao_id,
    ))
    for autoridade in autoridades:
        if not autoridade.cobre(recurso, agora=agora):
            continue
        if not _prazo_coberto(autoridade, valida_ate):
            continue
        if autoridade.perfil == Perfil.ADMINISTRADOR:
            return DecisaoDelegacao(True, "ADMINISTRACAO_GLOBAL", autoridade.atribuicao_id)
        if proposta.perfil == Perfil.ADMIN_ESCOPO and destinatario_e_ator:
            continue
        if _poder_coberto(autoridade, proposta.perfil, delegacao):
            return DecisaoDelegacao(True, "DELEGACAO_LIMITADA",
                                    autoridade.atribuicao_id, _limite(autoridade))
    return DecisaoDelegacao(False, "SEM_AUTORIDADE_SUFICIENTE")


def avaliar_revogacao(
    politica: Politica, atribuicao: Atribuicao, recurso: Recurso, *, agora: datetime,
) -> DecisaoDelegacao:
    """Avalia o grant inteiro. O prazo remanescente nao impede encerrar acesso.

    Proibir revogacao de autoridade do proprio snapshot tambem cobre autoridades
    recebidas de grupos. Alteracoes de membros/vinculos continuam globais.
    """
    _validar(politica, agora)
    if type(atribuicao) is not Atribuicao or atribuicao.escopo != escopo_do_recurso(recurso):
        raise ValueError("Alvo resolvido deve representar a atribuicao inteira")
    if not politica.pessoa_ativa:
        return DecisaoDelegacao(False, "PESSOA_INATIVA")
    for autoridade in sorted(politica.atribuicoes, key=lambda a: (
        a.perfil != Perfil.ADMINISTRADOR, a.atribuicao_id,
    )):
        if not autoridade.cobre(recurso, agora=agora):
            continue
        if autoridade.perfil == Perfil.ADMINISTRADOR:
            # O guard transacional da ancora e aplicado mesmo ao administrador.
            return DecisaoDelegacao(True, "ADMINISTRACAO_GLOBAL", autoridade.atribuicao_id)
        if atribuicao.perfil == Perfil.ADMIN_ESCOPO and any(
            a.atribuicao_id == atribuicao.atribuicao_id for a in politica.atribuicoes
        ):
            continue
        if not _poder_coberto(autoridade, atribuicao.perfil, atribuicao.delegacao):
            continue
        # Nao permitir a um delegado remover um grant administrativo de poder
        # superior: inclui a duracao autorizada e o limite contextual original.
        if (_limite(autoridade) is not None
                and atribuicao.ambiente_limite != _limite(autoridade)
                and atribuicao.escopo.tipo != TipoEscopo.AMBIENTE):
            continue
        if (atribuicao.perfil == Perfil.ADMIN_ESCOPO
                and not _prazo_coberto(autoridade, atribuicao.valida_ate)):
            continue
        return DecisaoDelegacao(True, "DELEGACAO_LIMITADA",
                                autoridade.atribuicao_id, _limite(autoridade))
    return DecisaoDelegacao(False, "SEM_AUTORIDADE_SUFICIENTE")
