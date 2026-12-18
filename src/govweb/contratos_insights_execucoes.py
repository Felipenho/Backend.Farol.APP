"""Recorte UTC e resposta do painel de resultados das execuções."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import AwareDatetime, BaseModel, BeforeValidator, Field

StatusResultadoExecucao = Literal["CONCLUIDO", "PARCIAL", "FALHOU", "BLOQUEADO", "IGNORADO"]
RESULTADOS_EXECUCAO = ("CONCLUIDO", "PARCIAL", "FALHOU", "BLOQUEADO", "IGNORADO")


def _iso_com_data_hora(valor):
    # AwareDatetime sozinho também aceita Unix timestamps. Este contrato exige ISO textual.
    if not isinstance(valor, str) or not re.match(r"^\d{4}-\d{2}-\d{2}T", valor):
        raise ValueError("Informe data e hora ISO 8601 com fuso horário")
    return valor


InstanteExecucao = Annotated[AwareDatetime, BeforeValidator(_iso_com_data_hora)]


@dataclass(frozen=True)
class PeriodoExecucoes:
    inicio: datetime
    fim: datetime


def periodo_execucoes(inicio: datetime | None, fim: datetime | None) -> PeriodoExecucoes | None:
    if inicio is None and fim is None:
        return None
    if inicio is None or fim is None:
        raise HTTPException(422, "Informe início e fim juntos, com fuso horário")
    try:
        inicio, fim = inicio.astimezone(UTC), fim.astimezone(UTC)
    except (ValueError, OverflowError) as exc:
        raise HTTPException(422, "Período fora do intervalo de datas permitido") from exc
    if not timedelta(0) < fim - inicio <= timedelta(days=180):
        raise HTTPException(422, "O período deve ser maior que zero e de até 180 dias")
    return PeriodoExecucoes(inicio, fim)


class RecorteInsightsExecucoes(BaseModel):
    inicio: AwareDatetime
    fim: AwareDatetime
    base: Literal["INICIO"] = "INICIO"
    fuso: Literal["UTC"] = "UTC"
    fonte_id: int | None
    ambiente: str | None
    dominio: str | None


class ResultadoInsightsExecucoes(BaseModel):
    status: StatusResultadoExecucao
    quantidade: int = Field(ge=0)


class PontoInsightsExecucoes(ResultadoInsightsExecucoes):
    dia: date


class RespostaInsightsExecucoes(BaseModel):
    versao_contrato: Literal[1] = 1
    calculado_em: AwareDatetime
    recorte: RecorteInsightsExecucoes
    resultados: list[ResultadoInsightsExecucoes]
    serie: list[PontoInsightsExecucoes]
    total: int = Field(ge=0)
    em_execucao: int = Field(ge=0)


def series_resultados(periodo: PeriodoExecucoes, linhas: list[dict]):
    """Dias UTC tocados por [início,fim), inclusive bordas parciais, com zeros explícitos."""
    por_dia = {(r["Dia"], r["Status"]): int(r["Qtde"]) for r in linhas}
    totais = dict.fromkeys(RESULTADOS_EXECUCAO, 0)
    serie = []
    dia = periodo.inicio.replace(hour=0, minute=0, second=0, microsecond=0)
    while dia < periodo.fim:
        for status in RESULTADOS_EXECUCAO:
            quantidade = por_dia.get((dia.date(), status), 0)
            totais[status] += quantidade
            serie.append(PontoInsightsExecucoes(dia=dia.date(), status=status, quantidade=quantidade))
        # O fim exclusivo pode estar no último dia representável de datetime.
        if dia.date() == periodo.fim.date():
            break
        dia += timedelta(days=1)
    return [ResultadoInsightsExecucoes(status=s, quantidade=n) for s, n in totais.items()], serie
