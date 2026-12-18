"""Contrato HTTP v2 e derivacao operacional das agendas.

O banco guarda configuracao e o ultimo *disparo* reivindicado. Os estados abaixo
sao uma projecao de leitura calculada uma vez por resposta; nunca sao persistidos
nem participam do claim do scheduler.
"""
from __future__ import annotations

import math
import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any, Literal, Self
from zoneinfo import ZoneInfoNotFoundError

from croniter import CroniterError
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator

from .config import MAX_TOLERANCIA_ATRASO_MIN
from .cron import proximos_utc, validar_expressao, validar_fuso

EstadoEfetivoAgenda = Literal[
    "ATIVA",
    "PAUSADA_AGENDA",
    "PAUSADA_JANELA",
    "PAUSADA_FONTE",
    "CONFIGURACAO_INVALIDA",
]
SituacaoDisparoAgenda = Literal[
    "PAUSADO",
    "CONFIGURACAO_INVALIDA",
    "PRIMEIRO_DISPARO_PENDENTE",
    "PROGRAMADO",
    "AGUARDANDO_COLETOR",
    "ATRASADO",
]

_DOMINIOS_COLETA = frozenset(
    {"CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL"}
)
_ROTINAS_INTERNAS = frozenset({"EXPURGO", "EXPORT_LEDGER", "DIGEST_LEDGER"})
_SQL_INT_MAX = 2_147_483_647
_SQL_BIGINT_MAX = 9_223_372_036_854_775_807
_TOKEN_AGENDA = re.compile(r"^a1:([0-9a-f]{16})$", re.IGNORECASE)
_TOKEN_JANELA = re.compile(r"^j1:([0-9a-f]{16})$", re.IGNORECASE)


def token_agenda(valor: int) -> str:
    """Codifica a versao BIGINT positiva como token HTTP opaco e canonico."""
    if isinstance(valor, bool) or not isinstance(valor, int) or not 1 <= valor <= _SQL_BIGINT_MAX:
        raise ValueError("Versao de Agenda deve estar entre 1 e o limite de BIGINT")
    return f"a1:{valor:016X}"


def versao_agenda(token: str) -> int:
    """Decodifica a1 sem tornar sua representacao interna contrato do cliente."""
    if not isinstance(token, str):
        raise ValueError("Token de Agenda invalido")
    encontrado = _TOKEN_AGENDA.fullmatch(token)
    if encontrado is None:
        raise ValueError("Token de Agenda invalido")
    valor = int(encontrado.group(1), 16)
    if not 1 <= valor <= _SQL_BIGINT_MAX:
        raise ValueError("Token de Agenda fora do limite de BIGINT")
    return valor


def token_janela(valor: bytes | bytearray | memoryview) -> str:
    """Codifica o ROWVERSION de Janela como token HTTP opaco e canonico."""
    if not isinstance(valor, (bytes, bytearray, memoryview)):
        raise ValueError("ROWVERSION de Janela invalido")
    binario = bytes(valor)
    if len(binario) != 8:
        raise ValueError("ROWVERSION de Janela deve ter 8 bytes")
    return f"j1:{binario.hex().upper()}"


def rowversion_janela(token: str) -> bytes:
    """Decodifica j1 aceitando caixa diferente somente na fronteira de entrada."""
    if not isinstance(token, str):
        raise ValueError("Token de Janela invalido")
    encontrado = _TOKEN_JANELA.fullmatch(token)
    if encontrado is None:
        raise ValueError("Token de Janela invalido")
    return bytes.fromhex(encontrado.group(1))


def _normalizar_texto(valor):
    return valor.strip() if isinstance(valor, str) else valor


def _normalizar_texto_opcional(valor):
    if not isinstance(valor, str):
        return valor
    normalizado = valor.strip()
    return normalizado or None


def _token_agenda_canonico(valor):
    return token_agenda(versao_agenda(valor))


def _token_janela_canonico(valor):
    return token_janela(rowversion_janela(valor))


def _vinculo_agenda_valido(dominio: str, fonte_id: int | None) -> bool:
    return (
        dominio in _DOMINIOS_COLETA and fonte_id is not None
    ) or (
        dominio in _ROTINAS_INTERNAS and fonte_id is None
    )


class ItemAgenda(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    # Capacidade local por fonte; NULL preserva apresentacao de autenticacao legada.
    capacidades: list[str] | None = None
    execucao_autorizada: bool | None = None
    autorizacao_execucao: str | None = None

    # Identificacao e configuracao da agenda.
    AgendaId: int = Field(gt=0)
    FonteId: int | None
    NomeFonte: str
    Dominio: str
    JanelaId: int = Field(gt=0)
    NomeJanela: str
    ExpressaoCron: str
    FusoHorario: str
    JanelaAtiva: bool
    EstaAtiva: bool
    Observacao: str | None

    # Primeiro campo aditivo da view. NULL e esperado em rotina interna; numa
    # agenda externa representa configuracao inconsistente.
    FonteAtiva: bool | None

    # W12.4: aliases de validacao consomem os nomes fisicos da view, mas a
    # serializacao HTTP permanece deliberadamente em lowercase.
    versao_agenda: str = Field(
        validation_alias=AliasChoices("versao_agenda", "VersaoAgenda"),
        pattern=r"^a1:[0-9A-F]{16}$",
    )
    versao_janela: str = Field(
        validation_alias=AliasChoices("versao_janela", "VersaoJanela"),
        pattern=r"^j1:[0-9A-F]{16}$",
    )

    UltimoDisparoEm: datetime | None
    ProximoDisparoEm: datetime | None
    EstaAtivaEfetivamente: bool
    EstadoEfetivo: EstadoEfetivoAgenda
    CronValido: bool
    SituacaoDisparo: SituacaoDisparoAgenda
    AtrasoSegundos: int | None = Field(ge=0)

    @field_validator("versao_agenda", mode="before")
    @classmethod
    def normalizar_versao_agenda(cls, valor):
        return _token_agenda_canonico(valor)

    @field_validator("versao_janela", mode="before")
    @classmethod
    def normalizar_versao_janela(cls, valor):
        return _token_janela_canonico(valor)


class RespostaListaAgendas(BaseModel):
    model_config = ConfigDict(extra="forbid")

    versao_contrato: Literal[3]
    calculado_em: datetime
    tolerancia_atraso_min: int = Field(ge=0, le=MAX_TOLERANCIA_ATRASO_MIN)
    total: int = Field(ge=0)
    itens: list[ItemAgenda]


class _ContratoEstrito(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CorpoCriarAgenda(_ContratoEstrito):
    fonte_id: int | None = Field(default=None, gt=0, le=_SQL_INT_MAX)
    dominio: str = Field(min_length=1, max_length=20)
    janela_id: int = Field(gt=0, le=_SQL_INT_MAX)
    esta_ativa: bool = True
    observacao: str | None = Field(default=None, max_length=400)

    @field_validator("dominio", mode="before")
    @classmethod
    def normalizar_dominio(cls, valor):
        return valor.strip().upper() if isinstance(valor, str) else valor

    @field_validator("observacao", mode="before")
    @classmethod
    def normalizar_observacao(cls, valor):
        return _normalizar_texto_opcional(valor)

    @model_validator(mode="after")
    def validar_identidade(self) -> Self:
        if self.dominio not in _DOMINIOS_COLETA | _ROTINAS_INTERNAS:
            raise ValueError(f"Dominio invalido: {self.dominio}")
        if not _vinculo_agenda_valido(self.dominio, self.fonte_id):
            if self.dominio in _ROTINAS_INTERNAS:
                raise ValueError(f"{self.dominio} e rotina interna e exige fonte_id nulo")
            raise ValueError("fonte_id e obrigatorio para dominios de coleta")
        return self


class CorpoEditarAgenda(_ContratoEstrito):
    janela_id: int = Field(gt=0, le=_SQL_INT_MAX)
    esta_ativa: bool
    observacao: str | None = Field(default=None, max_length=400)
    versao_esperada: str = Field(pattern=r"^a1:[0-9A-F]{16}$")

    @field_validator("observacao", mode="before")
    @classmethod
    def normalizar_observacao(cls, valor):
        return _normalizar_texto_opcional(valor)

    @field_validator("versao_esperada", mode="before")
    @classmethod
    def normalizar_versao(cls, valor):
        return _token_agenda_canonico(valor)


class _DadosJanela(_ContratoEstrito):
    nome: str = Field(min_length=1, max_length=60)
    expressao_cron: str = Field(min_length=1, max_length=100)
    fuso_horario: str = Field(default="UTC", min_length=1, max_length=60)
    descricao: str | None = Field(default=None, max_length=400)
    ativo: bool = True

    @field_validator("nome", "expressao_cron", "fuso_horario", mode="before")
    @classmethod
    def normalizar_obrigatorios(cls, valor):
        return _normalizar_texto(valor)

    @field_validator("descricao", mode="before")
    @classmethod
    def normalizar_descricao(cls, valor):
        return _normalizar_texto_opcional(valor)

    @field_validator("expressao_cron")
    @classmethod
    def validar_cron(cls, valor: str) -> str:
        return validar_expressao(valor)

    @field_validator("fuso_horario")
    @classmethod
    def validar_timezone(cls, valor: str) -> str:
        return validar_fuso(valor)


class CorpoCriarJanela(_DadosJanela):
    pass


class CorpoEditarJanela(_DadosJanela):
    versao_esperada: str = Field(pattern=r"^j1:[0-9A-F]{16}$")
    impacto_esperado: int | None = Field(default=None, ge=0, le=_SQL_BIGINT_MAX)

    @field_validator("versao_esperada", mode="before")
    @classmethod
    def normalizar_versao(cls, valor):
        return _token_janela_canonico(valor)


class CorpoTesteCron(_ContratoEstrito):
    expressao_cron: str = Field(min_length=1, max_length=100)
    fuso_horario: str = Field(default="UTC", min_length=1, max_length=60)

    @field_validator("expressao_cron", "fuso_horario", mode="before")
    @classmethod
    def normalizar_textos(cls, valor):
        return _normalizar_texto(valor)

    @field_validator("expressao_cron")
    @classmethod
    def validar_cron(cls, valor: str) -> str:
        return validar_expressao(valor)

    @field_validator("fuso_horario")
    @classmethod
    def validar_timezone(cls, valor: str) -> str:
        return validar_fuso(valor)


class RespostaPreviewCron(_ContratoEstrito):
    proximos: list[str] = Field(min_length=1)


_ERROS_CRON = (
    CroniterError,
    ZoneInfoNotFoundError,
    ValueError,
    TypeError,
    OverflowError,
    IndexError,
)


def derivar_item_agenda(
    dados: Mapping[str, Any],
    *,
    calculado_em: datetime,
    tolerancia_atraso_min: int,
) -> ItemAgenda:
    """Deriva o estado sem inventar data para o primeiro disparo.

    O limite e inclusivo: exatamente na tolerancia ainda significa
    AGUARDANDO_COLETOR; somente um atraso estritamente maior vira ATRASADO.
    """
    if not 0 <= tolerancia_atraso_min <= MAX_TOLERANCIA_ATRASO_MIN:
        raise ValueError(
            "tolerancia_atraso_min deve estar entre 0 e "
            f"{MAX_TOLERANCIA_ATRASO_MIN}"
        )

    item = dict(dados)
    ultimo_disparo = item.pop("UltimaExecucaoEm")
    item["UltimoDisparoEm"] = ultimo_disparo
    item["ProximoDisparoEm"] = None
    item["AtrasoSegundos"] = None

    proximo_disparo: datetime | None = None
    cron_valido = True
    try:
        # Sem ultimo disparo, a chamada serve somente para validar cron/fuso. O
        # scheduler tentara imediatamente; publicar a proxima ocorrencia futura
        # criaria uma data que nao governa o comportamento real.
        base = ultimo_disparo if ultimo_disparo is not None else calculado_em
        calculado = proximos_utc(item["ExpressaoCron"], item["FusoHorario"], base, 1)
        if ultimo_disparo is not None:
            proximo_disparo = calculado[0]
    except _ERROS_CRON:
        cron_valido = False

    item["CronValido"] = cron_valido

    estado_pausa: EstadoEfetivoAgenda | None = None
    if not item["EstaAtiva"]:
        estado_pausa = "PAUSADA_AGENDA"
    elif not item["JanelaAtiva"]:
        estado_pausa = "PAUSADA_JANELA"
    elif item["FonteId"] is not None and item["FonteAtiva"] is False:
        estado_pausa = "PAUSADA_FONTE"

    fonte_ausente = item["FonteId"] is not None and item["FonteAtiva"] is None
    vinculo_invalido = not _vinculo_agenda_valido(item["Dominio"], item["FonteId"])
    estado_efetivo: EstadoEfetivoAgenda
    situacao: SituacaoDisparoAgenda
    if vinculo_invalido or fonte_ausente:
        estado_efetivo = "CONFIGURACAO_INVALIDA"
        situacao = "CONFIGURACAO_INVALIDA"
    elif estado_pausa is not None:
        estado_efetivo = estado_pausa
        situacao = "PAUSADO"
    elif not cron_valido:
        estado_efetivo = "CONFIGURACAO_INVALIDA"
        situacao = "CONFIGURACAO_INVALIDA"
    else:
        estado_efetivo = "ATIVA"
        if ultimo_disparo is None:
            situacao = "PRIMEIRO_DISPARO_PENDENTE"
        else:
            assert proximo_disparo is not None
            item["ProximoDisparoEm"] = proximo_disparo
            if proximo_disparo > calculado_em:
                situacao = "PROGRAMADO"
            else:
                atraso = calculado_em - proximo_disparo
                item["AtrasoSegundos"] = math.ceil(atraso.total_seconds())
                situacao = (
                    "ATRASADO"
                    if atraso > timedelta(minutes=tolerancia_atraso_min)
                    else "AGUARDANDO_COLETOR"
                )

    item["EstadoEfetivo"] = estado_efetivo
    item["EstaAtivaEfetivamente"] = estado_efetivo == "ATIVA"
    item["SituacaoDisparo"] = situacao
    return ItemAgenda.model_validate(item)
