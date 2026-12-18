"""Contrato puro de perfis e escopos (ADRs 0045/0046).

BANCO e administracao delegada dependem do gate de cobertura da API.

A origem das atribuicoes deve ser um snapshot autenticado do repositorio, nunca
o browser. Cada concessao conserva o par acao/escopo durante a avaliacao.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType

from .contrato_acesso import GRANULAR_PUBLICADO


class Acao(StrEnum):
    CATALOGO_LER = "catalogo.ler"
    PRIVACIDADE_LER = "privacidade.ler"
    PRIVACIDADE_CURAR = "privacidade.curar"
    PRIVACIDADE_CONFIGURAR = "privacidade.configurar"
    ACESSOS_LER = "acessos.ler"
    OPERACAO_LER = "operacao.ler"
    OPERACAO_COLETAR = "operacao.coletar"
    OPERACAO_AGENDAR = "operacao.agendar"
    FONTE_GERIR = "fonte.gerir"
    CREDENCIAL_USAR = "credencial.usar"
    CREDENCIAL_GERIR = "credencial.gerir"
    DADOS_EXPORTAR = "dados.exportar"
    ADMIN_USUARIOS = "admin.usuarios"
    ADMIN_AUDITORIA = "admin.auditoria"
    ADMIN_PERMISSOES = "admin.permissoes"
    PERMISSOES_GERIR = "permissoes.gerir"
    ADMIN_SSO = "admin.sso"
    ADMIN_PARAMETROS = "admin.parametros"
    ADMIN_AMBIENTES = "admin.ambientes"
    ADMIN_EMPRESAS = "admin.empresas"


# A mesma entrega publica API, sessao e capacidades; nao ha ativacao parcial.
ACOES_PUBLICADAS = tuple(
    a for a in Acao if GRANULAR_PUBLICADO or a != Acao.PERMISSOES_GERIR
)


class TipoEscopo(StrEnum):
    GLOBAL = "GLOBAL"
    AMBIENTE = "AMBIENTE"
    FONTE = "FONTE"
    BANCO = "BANCO"
    CREDENCIAL = "CREDENCIAL"


class Perfil(StrEnum):
    LEITOR_CATALOGO = "LEITOR_CATALOGO"
    OPERADOR_COLETAS = "OPERADOR_COLETAS"
    CURADOR_PRIVACIDADE = "CURADOR_PRIVACIDADE"
    ANALISTA_ACESSOS = "ANALISTA_ACESSOS"
    GESTOR_FONTES = "GESTOR_FONTES"
    EXPORTADOR = "EXPORTADOR"
    USUARIO_CREDENCIAL = "USUARIO_CREDENCIAL"
    ADMINISTRADOR = "ADMINISTRADOR"
    ADMIN_ESCOPO = "ADMIN_ESCOPO"


ACOES_POR_PERFIL = MappingProxyType({
    Perfil.ADMIN_ESCOPO: frozenset({Acao.PERMISSOES_GERIR}),
    Perfil.LEITOR_CATALOGO: frozenset({Acao.CATALOGO_LER}),
    Perfil.OPERADOR_COLETAS: frozenset({Acao.OPERACAO_LER, Acao.OPERACAO_COLETAR, Acao.OPERACAO_AGENDAR}),
    Perfil.CURADOR_PRIVACIDADE: frozenset({Acao.PRIVACIDADE_LER, Acao.PRIVACIDADE_CURAR}),
    Perfil.ANALISTA_ACESSOS: frozenset({Acao.ACESSOS_LER}),
    Perfil.GESTOR_FONTES: frozenset({Acao.FONTE_GERIR}),
    Perfil.EXPORTADOR: frozenset({Acao.DADOS_EXPORTAR}),
    Perfil.USUARIO_CREDENCIAL: frozenset({Acao.CREDENCIAL_USAR}),
    # Lista deliberada: acrescentar Acao nao concede esse poder automaticamente.
    Perfil.ADMINISTRADOR: frozenset({
        Acao.CATALOGO_LER, Acao.PRIVACIDADE_LER, Acao.PRIVACIDADE_CURAR,
        Acao.PRIVACIDADE_CONFIGURAR, Acao.ACESSOS_LER, Acao.OPERACAO_LER,
        Acao.OPERACAO_COLETAR, Acao.OPERACAO_AGENDAR, Acao.FONTE_GERIR,
        Acao.CREDENCIAL_USAR, Acao.CREDENCIAL_GERIR, Acao.DADOS_EXPORTAR,
        Acao.ADMIN_USUARIOS, Acao.ADMIN_AUDITORIA, Acao.ADMIN_PERMISSOES,
        Acao.ADMIN_SSO, Acao.ADMIN_PARAMETROS, Acao.ADMIN_AMBIENTES,
        Acao.ADMIN_EMPRESAS, Acao.PERMISSOES_GERIR,
    }),
})
_ALVOS_DADOS = frozenset({TipoEscopo.GLOBAL, TipoEscopo.AMBIENTE, TipoEscopo.FONTE})
_ALVOS_BANCO = _ALVOS_DADOS | {TipoEscopo.BANCO}
_ALVO_GLOBAL = frozenset({TipoEscopo.GLOBAL})
TIPOS_RECURSO_POR_ACAO = MappingProxyType({
    Acao.CATALOGO_LER: _ALVOS_BANCO,
    Acao.PRIVACIDADE_LER: _ALVOS_BANCO,
    Acao.PRIVACIDADE_CURAR: _ALVOS_BANCO,
    Acao.PRIVACIDADE_CONFIGURAR: _ALVO_GLOBAL,
    Acao.ACESSOS_LER: _ALVOS_BANCO,
    Acao.OPERACAO_LER: _ALVOS_BANCO,
    Acao.OPERACAO_COLETAR: _ALVOS_DADOS,
    Acao.OPERACAO_AGENDAR: _ALVOS_DADOS,
    Acao.FONTE_GERIR: _ALVOS_DADOS,
    Acao.CREDENCIAL_USAR: frozenset({TipoEscopo.CREDENCIAL}),
    Acao.CREDENCIAL_GERIR: _ALVO_GLOBAL,
    Acao.DADOS_EXPORTAR: _ALVOS_BANCO,
    Acao.ADMIN_USUARIOS: _ALVO_GLOBAL,
    Acao.ADMIN_AUDITORIA: _ALVO_GLOBAL,
    Acao.ADMIN_PERMISSOES: _ALVO_GLOBAL,
    Acao.PERMISSOES_GERIR: _ALVOS_BANCO,
    Acao.ADMIN_SSO: _ALVO_GLOBAL,
    Acao.ADMIN_PARAMETROS: _ALVO_GLOBAL,
    Acao.ADMIN_AMBIENTES: _ALVO_GLOBAL,
    Acao.ADMIN_EMPRESAS: _ALVO_GLOBAL,
})
ACOES_CONTEXTO_FONTE = frozenset({
    Acao.CATALOGO_LER, Acao.PRIVACIDADE_LER, Acao.ACESSOS_LER,
    Acao.OPERACAO_LER, Acao.FONTE_GERIR,
})


def _id_positivo(valor: int | None) -> bool:
    return type(valor) is int and valor > 0


def _ambiente_canonico(valor: str | None) -> str | None:
    if valor is None:
        return None
    if not isinstance(valor, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,19}", valor):
        raise ValueError("Identificador de ambiente invalido")
    return valor.upper()


@dataclass(frozen=True, slots=True)
class Escopo:
    tipo: TipoEscopo
    ambiente: str | None = None
    fonte_id: int | None = None
    credencial_id: int | None = None
    recurso_banco_id: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "tipo", TipoEscopo(self.tipo))
        object.__setattr__(self, "ambiente", _ambiente_canonico(self.ambiente))
        presentes = (self.ambiente is not None, self.fonte_id is not None,
                     self.credencial_id is not None, self.recurso_banco_id is not None)
        esperado = {
            TipoEscopo.GLOBAL: (False, False, False, False),
            TipoEscopo.AMBIENTE: (True, False, False, False),
            TipoEscopo.FONTE: (False, True, False, False),
            TipoEscopo.CREDENCIAL: (False, False, True, False),
            TipoEscopo.BANCO: (False, False, False, True),
        }[self.tipo]
        if presentes != esperado:
            raise ValueError("Escopo deve possuir exatamente o alvo do seu tipo")
        for valor in (self.fonte_id, self.credencial_id, self.recurso_banco_id):
            if valor is not None and not _id_positivo(valor):
                raise ValueError("Identificador deve ser inteiro positivo")

    def cobre(self, recurso: Recurso) -> bool:
        if type(recurso) is not Recurso:
            raise ValueError("Alvo deve ser um Recurso validado")
        if self.tipo == TipoEscopo.GLOBAL:
            return True
        if self.tipo == TipoEscopo.AMBIENTE:
            return recurso.tipo in {TipoEscopo.AMBIENTE, TipoEscopo.FONTE, TipoEscopo.BANCO} and self.ambiente == recurso.ambiente
        if self.tipo == TipoEscopo.FONTE:
            return recurso.tipo in {TipoEscopo.FONTE, TipoEscopo.BANCO} and self.fonte_id == recurso.fonte_id
        if self.tipo == TipoEscopo.BANCO:
            return recurso.tipo == TipoEscopo.BANCO and self.recurso_banco_id == recurso.recurso_banco_id
        return recurso.tipo == TipoEscopo.CREDENCIAL and self.credencial_id == recurso.credencial_id


@dataclass(frozen=True, slots=True)
class Recurso:
    """Alvo resolvido pelo backend; ambiente de uma fonte vem do cadastro atual."""

    tipo: TipoEscopo
    ambiente: str | None = None
    fonte_id: int | None = None
    credencial_id: int | None = None
    recurso_banco_id: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "tipo", TipoEscopo(self.tipo))
        object.__setattr__(self, "ambiente", _ambiente_canonico(self.ambiente))
        if self.tipo in {TipoEscopo.FONTE, TipoEscopo.BANCO}:
            if not _id_positivo(self.fonte_id) or self.ambiente is None or self.credencial_id is not None:
                raise ValueError("Fonte ou banco exige fonte e ambiente resolvidos pelo servidor")
            if self.tipo == TipoEscopo.BANCO:
                if not _id_positivo(self.recurso_banco_id):
                    raise ValueError("Banco exige identidade da geracao observada")
            elif self.recurso_banco_id is not None:
                raise ValueError("Fonte inteira nao possui alvo de banco")
        else:
            Escopo(self.tipo, self.ambiente, self.fonte_id, self.credencial_id, self.recurso_banco_id)


# Capacidades concediveis pelo delegado. ADMIN_ESCOPO usa a flag de subdelegacao,
# nunca uma lista que pudesse incluir ADMINISTRADOR ou recursos de credencial.
PERFIS_DELEGAVEIS = frozenset({
    Perfil.LEITOR_CATALOGO, Perfil.OPERADOR_COLETAS, Perfil.CURADOR_PRIVACIDADE,
    Perfil.ANALISTA_ACESSOS, Perfil.GESTOR_FONTES, Perfil.EXPORTADOR,
})
PERFIS_BANCO = frozenset({
    Perfil.LEITOR_CATALOGO, Perfil.CURADOR_PRIVACIDADE, Perfil.ANALISTA_ACESSOS,
    Perfil.EXPORTADOR, Perfil.ADMIN_ESCOPO,
})


@dataclass(frozen=True, slots=True)
class LimitesDelegacao:
    perfis: frozenset[Perfil]
    pode_subdelegar: bool = False

    def __post_init__(self) -> None:
        perfis = frozenset(Perfil(p) for p in self.perfis)
        if not perfis or not perfis <= PERFIS_DELEGAVEIS or type(self.pode_subdelegar) is not bool:
            raise ValueError("Limites de delegacao invalidos")
        object.__setattr__(self, "perfis", perfis)

    def contem(self, outros: LimitesDelegacao) -> bool:
        return (outros.perfis <= self.perfis
                and (not outros.pode_subdelegar or self.pode_subdelegar))


@dataclass(frozen=True, slots=True)
class Atribuicao:
    atribuicao_id: int
    perfil: Perfil
    escopo: Escopo
    origem: str = "direta"
    valida_ate: datetime | None = None
    delegacao: LimitesDelegacao | None = None
    ambiente_limite: str | None = None
    invalidada_em: datetime | None = None

    def __post_init__(self) -> None:
        if not _id_positivo(self.atribuicao_id):
            raise ValueError("Atribuicao deve ter ID positivo")
        object.__setattr__(self, "perfil", Perfil(self.perfil))
        if type(self.escopo) is not Escopo:
            raise ValueError("Atribuicao exige Escopo validado")
        if type(self.origem) is not str or not self.origem:
            raise ValueError("Origem da atribuicao invalida")
        if self.perfil == Perfil.ADMINISTRADOR:
            valido = self.escopo.tipo == TipoEscopo.GLOBAL
        elif self.perfil == Perfil.ADMIN_ESCOPO:
            valido = self.escopo.tipo in {TipoEscopo.AMBIENTE, TipoEscopo.FONTE, TipoEscopo.BANCO}
        elif self.perfil == Perfil.USUARIO_CREDENCIAL:
            valido = self.escopo.tipo == TipoEscopo.CREDENCIAL
        else:
            valido = (self.escopo.tipo != TipoEscopo.CREDENCIAL
                      and (self.escopo.tipo != TipoEscopo.BANCO or self.perfil in PERFIS_BANCO))
        if not valido:
            raise ValueError("Perfil nao permite esse tipo de escopo")
        if self.perfil == Perfil.ADMIN_ESCOPO:
            if type(self.delegacao) is not LimitesDelegacao:
                raise ValueError("Administrador de escopo exige limites explicitos")
            if self.escopo.tipo == TipoEscopo.BANCO and not self.delegacao.perfis <= PERFIS_BANCO:
                raise ValueError("Banco nao delega operacoes da fonte inteira")
        elif self.delegacao is not None:
            raise ValueError("Somente administrador de escopo possui limites de delegacao")
        object.__setattr__(self, "ambiente_limite", _ambiente_canonico(self.ambiente_limite))
        if self.ambiente_limite is not None and (
            self.escopo.tipo not in {TipoEscopo.AMBIENTE, TipoEscopo.FONTE, TipoEscopo.BANCO}
            or (self.escopo.tipo == TipoEscopo.AMBIENTE and self.escopo.ambiente != self.ambiente_limite)
        ):
            raise ValueError("Limite contextual incompativel com o escopo")
        if self.invalidada_em is not None and (
            not isinstance(self.invalidada_em, datetime) or self.invalidada_em.utcoffset() is None
        ):
            raise ValueError("Invalidacao exige data com fuso horario")
        if self.valida_ate is not None and (
            not isinstance(self.valida_ate, datetime) or self.valida_ate.utcoffset() is None
        ):
            raise ValueError("Expiracao exige data com fuso horario")

    def vigente(self, agora: datetime) -> bool:
        if not isinstance(agora, datetime) or agora.utcoffset() is None:
            raise ValueError("Instante exige data com fuso horario")
        return self.invalidada_em is None and (self.valida_ate is None or agora < self.valida_ate)

    def cobre(self, recurso: Recurso, *, agora: datetime) -> bool:
        return (self.vigente(agora) and self.escopo.cobre(recurso)
                and (self.ambiente_limite is None or self.ambiente_limite == recurso.ambiente))


@dataclass(frozen=True, slots=True)
class Decisao:
    permitido: bool
    motivo: str
    atribuicoes: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class Politica:
    revisao: int
    pessoa_ativa: bool
    atribuicoes: tuple[Atribuicao, ...]

    def __post_init__(self) -> None:
        if type(self.revisao) is not int or self.revisao < 0:
            raise ValueError("Revisao invalida")
        if type(self.pessoa_ativa) is not bool:
            raise ValueError("Estado da pessoa invalido")
        try:
            atribuicoes = tuple(self.atribuicoes)
        except TypeError as exc:
            raise ValueError("Atribuicoes devem ser uma colecao valida") from exc
        if any(type(item) is not Atribuicao for item in atribuicoes):
            raise ValueError("Politica exige atribuicoes validadas")
        if len({item.atribuicao_id for item in atribuicoes}) != len(atribuicoes):
            raise ValueError("IDs de atribuicao duplicados")
        object.__setattr__(self, "atribuicoes", atribuicoes)

    def avaliar(self, acao: Acao | str, recurso: Recurso, *, agora: datetime) -> Decisao:
        if not isinstance(agora, datetime) or agora.utcoffset() is None:
            raise ValueError("Instante da decisao exige data com fuso horario")
        if type(recurso) is not Recurso:
            raise ValueError("Alvo deve ser um Recurso validado")
        if not self.pessoa_ativa:
            return Decisao(False, "PESSOA_INATIVA")
        try:
            acao = Acao(acao)
        except ValueError:
            return Decisao(False, "ACAO_DESCONHECIDA")
        if recurso.tipo not in TIPOS_RECURSO_POR_ACAO.get(acao, frozenset()):
            return Decisao(False, "ALVO_INCOMPATIVEL")
        ids = tuple(sorted({
            item.atribuicao_id for item in self.atribuicoes
            if acao in ACOES_POR_PERFIL[item.perfil]
            and item.cobre(recurso, agora=agora)
        }))
        return Decisao(bool(ids), "CONCESSAO_APLICAVEL" if ids else "SEM_CONCESSAO", ids)

    def pode_exportar(self, leitura: Acao, recurso: Recurso, *, agora: datetime) -> bool:
        # A capacidade de exportar sozinha nao revela uma nova area/recurso.
        try:
            leitura = Acao(leitura)
        except ValueError:
            return False
        if leitura not in {Acao.CATALOGO_LER, Acao.PRIVACIDADE_LER, Acao.ACESSOS_LER, Acao.OPERACAO_LER}:
            return False
        return self.avaliar(leitura, recurso, agora=agora).permitido and self.avaliar(
            Acao.DADOS_EXPORTAR, recurso, agora=agora,
        ).permitido

    def pode_ver_contexto_fonte(self, recurso: Recurso, *, agora: datetime) -> bool:
        if type(recurso) is not Recurso:
            raise ValueError("Alvo deve ser um Recurso validado")
        if recurso.tipo != TipoEscopo.FONTE:
            return False
        return any(self.avaliar(acao, recurso, agora=agora).permitido for acao in ACOES_CONTEXTO_FONTE)

    def pode_ver_contexto_banco(self, recurso: Recurso, *, agora: datetime) -> bool:
        if type(recurso) is not Recurso:
            raise ValueError("Alvo deve ser um Recurso validado")
        if recurso.tipo != TipoEscopo.BANCO:
            return False
        return any(self.avaliar(acao, recurso, agora=agora).permitido for acao in ACOES_CONTEXTO_FONTE)
