"""Cron TZ-AWARE. A janela (ctrl.Janela) guarda um fuso IANA; o disparo e avaliado
NESSE fuso e convertido para UTC - o referencial unico do scheduler e de
SYSUTCDATETIME.

Semantica ESPELHADA no coletor (govcollector.cron - os dois processos precisam
concordar bit a bit, senao a tela mostra uma janela e o disparo acontece noutra):
  '0 2 * * *' em America/Sao_Paulo  -> 05:00 UTC  (offset fixo -03 hoje)
  '0 2 * * *' em America/New_York   -> 07:00 UTC no inverno (EST) / 06:00 no verao (EDT)
Por isso guardamos IANA, nunca a sigla nem um offset fixo: com DST o mesmo cron
cai em UTC diferente conforme a epoca do ano.
"""
from __future__ import annotations

import datetime as dt
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from croniter import CroniterError, croniter


def validar_expressao(expressao: str) -> str:
    """Valida e devolve o cron normalizado do contrato HTTP.

    ``croniter`` aceita extensoes com segundos/ano. O Farol deliberadamente
    usa apenas os cinco campos tradicionais; a contagem explicita vem antes da
    biblioteca para backend e scheduler nao aceitarem dialetos diferentes.
    """
    if not isinstance(expressao, str):
        raise TypeError("Expressao cron deve ser texto")
    campos = expressao.strip().split()
    if len(campos) != 5:
        raise ValueError("Expressao cron deve ter exatamente 5 campos")
    normalizada = " ".join(campos)
    try:
        # Construir o iterador valida apenas a sintaxe. Pedir uma ocorrencia
        # tambem rejeita agendas impossiveis, como 31 de fevereiro, antes que
        # preview/criacao convertam uma entrada do cliente em erro 500.
        croniter(
            normalizada,
            dt.datetime(2026, 1, 1, tzinfo=dt.UTC),
        ).get_next(dt.datetime)
    except (CroniterError, IndexError, KeyError, OverflowError, ValueError) as exc:
        raise ValueError(f"Expressao cron invalida: {exc}") from exc
    return normalizada


def validar_fuso(fuso: str) -> str:
    """Valida um identificador IANA e preserva sua grafia canonica de entrada."""
    if not isinstance(fuso, str):
        raise TypeError("Fuso horario deve ser texto")
    normalizado = fuso.strip()
    if not normalizado:
        raise ValueError("Fuso horario deve ser um identificador IANA")
    try:
        ZoneInfo(normalizado)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(
            f"Fuso horario invalido (use IANA, ex.: America/Sao_Paulo): {normalizado}"
        ) from exc
    return normalizado


def fuso_valido(fuso: str) -> bool:
    try:
        validar_fuso(fuso)
        return True
    except (TypeError, ValueError):
        return False


def proximos_utc(expressao: str, fuso: str, base_utc: dt.datetime | None = None,
                 n: int = 1) -> list[dt.datetime]:
    """Proximos n disparos em UTC *naive* (comparaveis com SYSUTCDATETIME).
    base_utc: instante de partida em UTC naive (default = agora)."""
    expressao = validar_expressao(expressao)
    fuso = validar_fuso(fuso)
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ValueError("Quantidade de disparos deve ser um inteiro positivo")
    tz = ZoneInfo(fuso)
    base = base_utc or dt.datetime.now(dt.UTC).replace(tzinfo=None)
    base_local = base.replace(tzinfo=dt.UTC).astimezone(tz)
    it = croniter(expressao, base_local)
    saida = []
    for _ in range(n):
        prox_local = it.get_next(dt.datetime)            # aware, no fuso da janela
        saida.append(prox_local.astimezone(dt.UTC).replace(tzinfo=None))
    return saida


def preview(expressao: str, fuso: str, n: int = 5) -> list[str]:
    """Preview legivel dos proximos disparos NOS DOIS referenciais (fuso local +
    UTC) - e o que evita o erro classico 'quis 02:00 BRT e rodou 02:00 UTC'."""
    expressao = validar_expressao(expressao)
    fuso = validar_fuso(fuso)
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ValueError("Quantidade de disparos deve ser um inteiro positivo")
    tz = ZoneInfo(fuso)
    it = croniter(expressao, dt.datetime.now(tz))
    linhas = []
    for _ in range(n):
        loc = it.get_next(dt.datetime)                   # aware, no fuso
        utc = loc.astimezone(dt.UTC)
        linhas.append(loc.strftime("%Y-%m-%d %H:%M UTC") if fuso == "UTC"
                      else f"{loc:%Y-%m-%d %H:%M} {fuso}  ({utc:%H:%M} UTC)")
    return linhas
