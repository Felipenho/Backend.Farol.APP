"""Comparacoes e fronteiras temporais sem conexao ao metastore."""
from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal

import pytest

from govweb.crescimento import comparar, ponto_publico, segmentos_identidade, trecho_do_ponto


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    yield


def _dt(dia, hora=0):
    return datetime(2026, 9, dia, hora)


def _versao(inicio, fim, assinatura="A", conhecida=True):
    return {"InicioEm": inicio, "FimEm": fim, "Assinatura": assinatura, "Conhecida": conhecida}


def _ponto(dia, valor, trecho="A"):
    return {"ObservadoEm": f"2026-09-{dia:02}", "UsadoMiB": valor, "TrechoId": trecho}


@pytest.mark.parametrize(("base", "atual", "motivo"), [
    (None, _ponto(7, 10), "SEM_BASE"),
    (_ponto(7, 10), _ponto(7, 10), "SEM_BASE"),
    (_ponto(6, None), _ponto(7, 10), "VALOR_DESCONHECIDO"),
    (_ponto(6, 10), _ponto(7, None), "VALOR_DESCONHECIDO"),
    (_ponto(6, 10, None), _ponto(7, 20), "CONTINUIDADE_INDETERMINADA"),
    (_ponto(6, 10, "A"), _ponto(7, 20, "B"), "IDENTIDADE_ALTERADA"),
])
def test_comparacao_nunca_fabrica_zero_ou_continuidade(base, atual, motivo):
    resultado = comparar(base, atual)
    assert resultado["Motivo"] == motivo
    assert resultado["AbsolutaMiB"] is None
    assert resultado["Percentual"] is None


def test_queda_e_base_zero_preservam_sinal_e_percentual_indisponivel():
    queda = comparar(_ponto(6, 100), _ponto(7, 75))
    assert queda["AbsolutaMiB"] == -25 and queda["Percentual"] == -25
    zero = comparar(_ponto(6, 0), _ponto(7, 1))
    assert zero["AbsolutaMiB"] == 1 and zero["Percentual"] is None
    assert zero["Motivo"] is None


def test_lacuna_diaria_so_permite_variacao_entre_datas_observadas():
    base, atual = _ponto(4, 2), _ponto(7, 5)
    assert comparar(base, atual)["AbsolutaMiB"] == 3
    ontem = comparar(base, atual, dia_anterior=True)
    assert ontem["Motivo"] == "DIA_ANTERIOR_AUSENTE"
    assert ontem["BaseEm"] == "2026-09-04" and ontem["AbsolutaMiB"] is None
    assert comparar(_ponto(6, 2), atual, dia_anterior=True)["AbsolutaMiB"] == 3


def test_mudanca_desfeita_nao_religa_identidade_e_atributos_iguais_unem():
    trechos = segmentos_identidade([
        _versao(_dt(1), _dt(2)), _versao(_dt(2), _dt(3)),
        _versao(_dt(3), _dt(4), "B"), _versao(_dt(4), _dt(9)),
    ], [])
    assert len(trechos) == 3
    assert trechos[0]["fim"] == _dt(3)
    assert len({t["id"] for t in trechos}) == 3


def test_ausencia_historica_e_redirecionamento_suspendem_comparacao():
    trechos = segmentos_identidade([
        _versao(_dt(2), _dt(4)), _versao(_dt(4), _dt(9)),
    ], [_dt(3)])
    assert [t["id"] is None for t in trechos] == [False, True, False]
    assert trechos[0]["id"] != trechos[2]["id"]
    assert trecho_do_ponto({"InicioEvidenciaEm": _dt(1), "FimEvidenciaEm": _dt(1),
                           "FimExclusivo": False}, trechos) is None


def test_pico_que_atravessa_recriacao_ou_dia_sem_historico_nao_ganha_trecho():
    trechos = segmentos_identidade([
        _versao(_dt(6), _dt(7, 12)), _versao(_dt(7, 12), _dt(9), "B"),
    ], [])
    atravessa = {"InicioEvidenciaEm": _dt(7, 8), "FimEvidenciaEm": _dt(7, 16),
                 "FimExclusivo": False}
    assert trecho_do_ponto(atravessa, trechos) is None
    dia_completo = {"InicioEvidenciaEm": _dt(6), "FimEvidenciaEm": _dt(7), "FimExclusivo": True}
    assert trecho_do_ponto(dia_completo, trechos) == trechos[0]["id"]
    dia_completo["InicioEvidenciaEm"] = _dt(5)
    assert trecho_do_ponto(dia_completo, trechos) is None


def test_ponto_nulo_preserva_valor_e_dia_utc_sem_converter_fuso():
    bruto = {"ObservadoEm": _dt(7), "DadosAlocadosMiB": Decimal("1.5"),
             "LogAlocadoMiB": 1, "UsadoMiB": None, "LivreMiB": None, "Amostras": 2,
             "InicioEvidenciaEm": _dt(7), "FimEvidenciaEm": _dt(8), "FimExclusivo": True}
    publico = ponto_publico(bruto, [], hoje=date(2026, 9, 7), diario=True)
    assert publico["ObservadoEm"] == "2026-09-07"
    assert publico["DiaEmAndamento"] is True and publico["TrechoId"] is None
    assert publico["UsadoMiB"] is None and publico["LivreMiB"] is None
