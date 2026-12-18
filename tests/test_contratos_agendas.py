"""Contratos puros da W12.4; nao dependem de FastAPI nem do metastore."""
from __future__ import annotations

import datetime as dt

import pytest
from pydantic import ValidationError

from govweb.contratos_agendas import (
    CorpoCriarAgenda,
    CorpoCriarJanela,
    CorpoEditarAgenda,
    CorpoEditarJanela,
    CorpoTesteCron,
    derivar_item_agenda,
    rowversion_janela,
    token_agenda,
    token_janela,
    versao_agenda,
)
from govweb.cron import preview, proximos_utc, validar_expressao, validar_fuso

BIGINT_MAX = 9_223_372_036_854_775_807


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Sombreia o fixture SQL global: este arquivo prova somente fronteiras puras."""
    yield


def test_token_agenda_canonico_case_insensitive_e_limites_bigint():
    assert token_agenda(1) == "a1:0000000000000001"
    assert token_agenda(BIGINT_MAX) == "a1:7FFFFFFFFFFFFFFF"
    assert versao_agenda("A1:00000000000000af") == 175
    assert token_agenda(versao_agenda("a1:00000000000000af")) == "a1:00000000000000AF"

    for valor in (False, 0, -1, BIGINT_MAX + 1):
        with pytest.raises(ValueError):
            token_agenda(valor)
    for token in (
        "a1:0000000000000000",
        "a1:8000000000000000",
        "a1:0001",
        "f1:0000000000000001",
    ):
        with pytest.raises(ValueError):
            versao_agenda(token)


def test_token_janela_canonico_case_insensitive_e_oito_bytes():
    rowversion = bytes.fromhex("00000000000000AF")
    assert token_janela(rowversion) == "j1:00000000000000AF"
    assert rowversion_janela("J1:00000000000000af") == rowversion
    assert token_janela(rowversion_janela("j1:00000000000000af")) == "j1:00000000000000AF"

    for valor in (b"", b"1234567", b"123456789", "0000000000000001"):
        with pytest.raises(ValueError):
            token_janela(valor)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        rowversion_janela("a1:0000000000000001")


def test_criar_agenda_normaliza_identidade_e_valida_vinculo():
    coleta = CorpoCriarAgenda(
        fonte_id=7,
        dominio="  seguranca  ",
        janela_id=11,
        observacao="  coleta principal  ",
    )
    assert coleta.dominio == "SEGURANCA"
    assert coleta.observacao == "coleta principal"

    interna = CorpoCriarAgenda(
        fonte_id=None,
        dominio=" expurgo ",
        janela_id=11,
        observacao="   ",
    )
    assert interna.dominio == "EXPURGO" and interna.observacao is None

    with pytest.raises(ValidationError, match="fonte_id e obrigatorio"):
        CorpoCriarAgenda(fonte_id=None, dominio="CATALOGO", janela_id=11)
    with pytest.raises(ValidationError, match="exige fonte_id nulo"):
        CorpoCriarAgenda(fonte_id=7, dominio="EXPURGO", janela_id=11)
    with pytest.raises(ValidationError, match="Dominio invalido"):
        CorpoCriarAgenda(fonte_id=7, dominio="DETECCAO_PII", janela_id=11)


def test_editar_agenda_nao_aceita_trocar_identidade_e_canonicaliza_token():
    assert set(CorpoEditarAgenda.model_fields) == {
        "janela_id",
        "esta_ativa",
        "observacao",
        "versao_esperada",
    }
    corpo = CorpoEditarAgenda(
        janela_id=12,
        esta_ativa=False,
        observacao="  pausa aprovada  ",
        versao_esperada="A1:00000000000000af",
    )
    assert corpo.observacao == "pausa aprovada"
    assert corpo.versao_esperada == "a1:00000000000000AF"

    with pytest.raises(ValidationError, match="extra_forbidden"):
        CorpoEditarAgenda(
            janela_id=12,
            esta_ativa=True,
            observacao=None,
            versao_esperada="a1:0000000000000001",
            fonte_id=99,
            dominio="QUALIDADE",
        )


def test_janelas_normalizam_validam_iana_e_impacto_opcional():
    criada = CorpoCriarJanela(
        nome="  madrugada  ",
        expressao_cron="  0   2 *  * *  ",
        fuso_horario="  Pacific/Chatham  ",
        descricao="   ",
    )
    assert criada.nome == "madrugada"
    assert criada.expressao_cron == "0 2 * * *"
    assert criada.fuso_horario == "Pacific/Chatham"
    assert criada.descricao is None

    editada = CorpoEditarJanela(
        nome="madrugada",
        expressao_cron="0 3 * * *",
        fuso_horario="UTC",
        ativo=False,
        versao_esperada="J1:00000000000000af",
    )
    assert editada.versao_esperada == "j1:00000000000000AF"
    assert editada.impacto_esperado is None

    confirmada = editada.model_copy(update={"impacto_esperado": 0})
    assert confirmada.impacto_esperado == 0
    with pytest.raises(ValidationError):
        CorpoEditarJanela(
            nome="madrugada",
            expressao_cron="0 3 * * *",
            fuso_horario="UTC",
            versao_esperada="j1:0000000000000001",
            impacto_esperado=-1,
        )
    with pytest.raises(ValidationError, match="Fuso horario invalido"):
        CorpoCriarJanela(
            nome="invalida",
            expressao_cron="0 2 * * *",
            fuso_horario="America/Fuso_Inexistente",
        )


@pytest.mark.parametrize(
    "expressao",
    (
        "0 2 * *",
        "0 2 * * * 2026",
        "0 0 2 * * * 2026",
    ),
)
def test_cron_recusa_explicitamente_quatro_seis_e_sete_campos(expressao):
    with pytest.raises(ValueError, match="exatamente 5 campos"):
        validar_expressao(expressao)
    with pytest.raises(ValidationError, match="exatamente 5 campos"):
        CorpoTesteCron(expressao_cron=expressao, fuso_horario="UTC")


def test_cron_recusa_calendario_sem_proxima_ocorrencia():
    expressao = "0 0 31 2 *"
    with pytest.raises(ValueError):
        validar_expressao(expressao)
    with pytest.raises(ValidationError):
        CorpoTesteCron(expressao_cron=expressao, fuso_horario="UTC")


def test_preview_e_calculo_tem_backend_como_autoridade_iana():
    corpo = CorpoTesteCron(
        expressao_cron=" 0 2 * * * ",
        fuso_horario=" Pacific/Chatham ",
    )
    assert corpo.expressao_cron == "0 2 * * *"
    assert corpo.fuso_horario == validar_fuso("Pacific/Chatham")
    assert len(preview(corpo.expressao_cron, corpo.fuso_horario, 5)) == 5

    inverno = proximos_utc(
        "0 2 * * *",
        "America/New_York",
        dt.datetime(2026, 1, 1),
    )[0]
    verao = proximos_utc(
        "0 2 * * *",
        "America/New_York",
        dt.datetime(2026, 7, 1),
    )[0]
    assert inverno.hour == 7
    assert verao.hour == 6


def test_todos_os_corpos_rejeitam_campos_desconhecidos():
    casos = (
        (CorpoCriarAgenda, {"fonte_id": 1, "dominio": "CATALOGO", "janela_id": 1}),
        (
            CorpoEditarAgenda,
            {
                "janela_id": 1,
                "esta_ativa": True,
                "versao_esperada": "a1:0000000000000001",
            },
        ),
        (
            CorpoCriarJanela,
            {"nome": "diaria", "expressao_cron": "0 2 * * *", "fuso_horario": "UTC"},
        ),
        (
            CorpoEditarJanela,
            {
                "nome": "diaria",
                "expressao_cron": "0 2 * * *",
                "fuso_horario": "UTC",
                "versao_esperada": "j1:0000000000000001",
            },
        ),
        (CorpoTesteCron, {"expressao_cron": "0 2 * * *", "fuso_horario": "UTC"}),
    )
    for modelo, dados in casos:
        with pytest.raises(ValidationError, match="extra_forbidden"):
            modelo.model_validate({**dados, "campo_inventado": True})


def test_item_agenda_exige_tokens_e_publica_nomes_lowercase():
    dados = {
        "AgendaId": 1,
        "FonteId": 7,
        "NomeFonte": "fonte-a",
        "Dominio": "CATALOGO",
        "JanelaId": 11,
        "NomeJanela": "diaria",
        "ExpressaoCron": "0 2 * * *",
        "FusoHorario": "UTC",
        "JanelaAtiva": True,
        "EstaAtiva": True,
        "UltimaExecucaoEm": None,
        "Observacao": None,
        "FonteAtiva": True,
        "VersaoAgenda": "A1:00000000000000af",
        "VersaoJanela": "J1:00000000000000be",
    }
    item = derivar_item_agenda(
        dados,
        calculado_em=dt.datetime(2026, 9, 5, 12, 0),
        tolerancia_atraso_min=30,
    )
    publicado = item.model_dump()
    assert publicado["versao_agenda"] == "a1:00000000000000AF"
    assert publicado["versao_janela"] == "j1:00000000000000BE"
    assert "VersaoAgenda" not in publicado and "VersaoJanela" not in publicado

    dados.pop("VersaoAgenda")
    with pytest.raises(ValidationError, match="versao_agenda"):
        derivar_item_agenda(
            dados,
            calculado_em=dt.datetime(2026, 9, 5, 12, 0),
            tolerancia_atraso_min=30,
        )
