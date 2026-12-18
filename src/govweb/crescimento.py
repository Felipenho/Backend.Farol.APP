"""Calculos de espaco: extremos observados e continuidade comprovavel do catalogo.

Nao identifica bancos fisicos. Uma lacuna de proveniencia e um limite explicito,
nao autorizacao para ligar pontos so porque o BancoDadosId coincide.
"""
from __future__ import annotations

import hashlib
from datetime import date, datetime, timedelta
from decimal import Decimal


def segmentos_identidade(versoes: list[dict], mudancas: list[datetime]) -> list[dict]:
    """Une versoes adjacentes iguais; reaparicao A/B/A permanece em tres trechos.

    Apos redirecionamento auditado, exige nova evidencia temporal do catalogo.
    Alteracoes externas sem trilha, inclusive DNS, nao sao demonstraveis aqui.
    """
    segmentos: list[dict] = []
    for versao in sorted(versoes, key=lambda v: (v["InicioEm"], v["FimEm"])):
        inicio, fim = versao["InicioEm"], versao["FimEm"]
        assinatura = versao["Assinatura"]
        for corte_inicio, corte_fim in zip(
            [inicio, *(m for m in mudancas if inicio < m < fim)],
            [*(m for m in mudancas if inicio < m < fim), fim], strict=True,
        ):
            ultima_mudanca = max((m for m in mudancas if m <= corte_inicio), default=None)
            conhecida = bool(versao["Conhecida"]) and (
                ultima_mudanca is None or inicio >= ultima_mudanca
            )
            # A identidade auditada e tambem uma fronteira, mesmo se o nome
            # observado voltou a ser igual ou a edicao usou um alias.
            identidade = (assinatura, ultima_mudanca) if conhecida else None
            anterior = segmentos[-1] if segmentos else None
            if (anterior and anterior["fim"] == corte_inicio
                    and anterior["identidade"] == identidade):
                anterior["fim"] = corte_fim
            else:
                segmentos.append({"inicio": corte_inicio, "fim": corte_fim,
                                  "identidade": identidade})
    for segmento in segmentos:
        identidade = segmento["identidade"]
        segmento["id"] = (
            hashlib.sha256(f"{segmento['inicio'].isoformat()}|{identidade}".encode()).hexdigest()[:24]
            if identidade is not None else None
        )
    return segmentos


def trecho_do_ponto(ponto: dict, segmentos: list[dict]) -> str | None:
    inicio, fim = ponto["InicioEvidenciaEm"], ponto["FimEvidenciaEm"]
    candidatos = [s for s in segmentos if s["inicio"] <= inicio < s["fim"]
                  and (fim <= s["fim"] if ponto["FimExclusivo"] else fim < s["fim"])]
    # Sobreposicao ou ausencia de historico nao prova identidade.
    return candidatos[0]["id"] if len(candidatos) == 1 else None


def _numero(valor) -> float | None:
    # Contrato JSON numerico; Pydantic serializa Decimal generico como string.
    return float(valor) if valor is not None else None


def ponto_publico(ponto: dict, segmentos: list[dict], *, hoje: date, diario: bool) -> dict:
    observado = ponto["ObservadoEm"]
    return {
        "ObservadoEm": observado.date().isoformat() if diario else observado.isoformat() + "Z",
        "DadosAlocadosMiB": _numero(ponto["DadosAlocadosMiB"]),
        "LogAlocadoMiB": _numero(ponto["LogAlocadoMiB"]),
        "UsadoMiB": _numero(ponto["UsadoMiB"]),
        "LivreMiB": _numero(ponto["LivreMiB"]),
        "Amostras": ponto["Amostras"],
        "DiaEmAndamento": diario and observado.date() == hoje,
        "TrechoId": trecho_do_ponto(ponto, segmentos),
    }


def comparar(base: dict | None, atual: dict, *, dia_anterior: bool = False) -> dict:
    resultado = {"BaseEm": base["ObservadoEm"] if base else None,
                 "AtualEm": atual["ObservadoEm"], "AbsolutaMiB": None,
                 "Percentual": None, "Motivo": None}
    if base is None or base["ObservadoEm"] == atual["ObservadoEm"]:
        resultado["Motivo"] = "DIA_ANTERIOR_AUSENTE" if dia_anterior else "SEM_BASE"
    elif dia_anterior and (
        date.fromisoformat(atual["ObservadoEm"]) - date.fromisoformat(base["ObservadoEm"])
        != timedelta(days=1)
    ):
        resultado["Motivo"] = "DIA_ANTERIOR_AUSENTE"
    elif base["UsadoMiB"] is None or atual["UsadoMiB"] is None:
        resultado["Motivo"] = "VALOR_DESCONHECIDO"
    elif base["TrechoId"] is None or atual["TrechoId"] is None:
        resultado["Motivo"] = "CONTINUIDADE_INDETERMINADA"
    elif base["TrechoId"] != atual["TrechoId"]:
        resultado["Motivo"] = "IDENTIDADE_ALTERADA"
    else:
        valor_base, valor_atual = Decimal(str(base["UsadoMiB"])), Decimal(str(atual["UsadoMiB"]))
        diferenca = valor_atual - valor_base
        resultado["AbsolutaMiB"] = float(diferenca)
        if valor_base != 0:
            resultado["Percentual"] = float((diferenca / valor_base * 100).quantize(Decimal("0.01")))
    return resultado
