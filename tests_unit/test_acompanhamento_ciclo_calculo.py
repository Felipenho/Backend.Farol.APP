"""CM09: agregacao sem SQL, incluindo dados incoerentes que nao viram progresso."""
from datetime import UTC, datetime, timedelta

import pytest

from govweb.rotas_acompanhamento_ciclo import montar_acompanhamento

AGORA = datetime(2026, 9, 14, 12)
DOMINIOS = ["CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL"]


def ciclo(**campos):
    return {"CicloId": 8, "FonteId": 3, "Modo": "EVENTUAL", "Status": "COLETANDO",
            "PlanoVersao": 1, "CriadoEm": AGORA, "IniciadoEm": AGORA,
            "AtualizadoEm": AGORA, "EncerradoEm": None, "TotalPrevisto": 6,
            "ExecucoesForaPlano": 0, **campos}


def plano(estados=None):
    estados = estados or [None] * 6
    return [{"CicloId": 8, "FonteId": 3, "Dominio": dominio, "Ordem": indice,
             "Origem": "AUTOMATICO" if indice == 1 else "SOLICITADO",
             "ExecucoesCorrespondentes": int(estado is not None),
             "ExecucaoId": 40 + indice if estado else None, "StatusExecucao": estado,
             "Fase": "HARVEST" if estado else None,
             "EncerradoEmExecucao": AGORA if estado and estado != "EXECUTANDO" else None}
            for indice, (dominio, estado) in enumerate(zip(DOMINIOS, estados, strict=True), 1)]


def sem_progresso(resposta, estado):
    assert resposta.estado == estado
    assert resposta.trabalhos == []
    assert resposta.resumo is None and resposta.percentual_encerrado is None


def test_ausencia_e_ambiguidade_nao_fabricam_zero():
    for ciclos, estado in (([], "SEM_CICLO"), ([ciclo(), ciclo(CicloId=9)], "AMBIGUO")):
        resposta = montar_acompanhamento(3, AGORA, ciclos, [])
        sem_progresso(resposta, estado)
        assert resposta.ciclo is resposta.criterio is None
        assert resposta.lido_em.tzinfo == UTC


def test_legado_com_execucoes_fora_de_plano_nao_e_corrompido():
    resposta = montar_acompanhamento(3, AGORA, [ciclo(PlanoVersao=None, TotalPrevisto=0,
                                                    ExecucoesForaPlano=5)], [])
    sem_progresso(resposta, "SEM_PLANO")
    assert resposta.ciclo.ciclo_id == 8 and resposta.criterio == "EM_ANDAMENTO"


def test_zero_e_metade_por_trabalho_sem_confundir_falha_com_sucesso():
    zero = montar_acompanhamento(3, AGORA, [ciclo(Status="ABERTO")], plano())
    assert zero.estado == "DISPONIVEL"
    assert zero.resumo.previstos == zero.resumo.aguardando == 6
    assert zero.percentual_encerrado == 0
    meio = montar_acompanhamento(3, AGORA, [ciclo()], plano(
        ["CONCLUIDO", "FALHOU", "IGNORADO", "EXECUTANDO", None, None]))
    assert meio.percentual_encerrado == 50 and meio.resumo.encerrados == 3
    assert (meio.resumo.sucesso, meio.resumo.falha, meio.resumo.ignorado) == (1, 1, 1)
    assert meio.resumo.em_execucao == 1 and meio.resumo.aguardando == 2
    assert meio.trabalhos[0].origem == "AUTOMATICO"


def test_ciclo_falho_com_nao_iniciados_termina_plano_sem_virar_sucesso():
    resposta = montar_acompanhamento(3, AGORA, [ciclo(Status="FALHOU", EncerradoEm=AGORA)],
                                    plano(["FALHOU", None, None, None, None, None]))
    assert resposta.estado == "DISPONIVEL" and resposta.criterio == "ULTIMO_ENCERRADO"
    assert resposta.percentual_encerrado == 100 and resposta.resumo.encerrados == 6
    assert resposta.resumo.sucesso == 0 and resposta.resumo.nao_iniciado == 5
    assert resposta.trabalhos[1].estado == "NAO_INICIADO"


def test_bloqueado_do_ciclo_ativo_difere_do_trabalho_terminal():
    resposta = montar_acompanhamento(3, AGORA, [ciclo(Status="BLOQUEADO")],
                                    plano(["BLOQUEADO", "PARCIAL", None, None, None, None]))
    assert resposta.estado == "DISPONIVEL" and resposta.percentual_encerrado == 33.33
    assert resposta.resumo.bloqueado == resposta.resumo.parcial == 1
    assert resposta.resumo.aguardando == 4


@pytest.mark.parametrize("campos", [
    {"FonteId": 4}, {"PlanoVersao": 2}, {"TotalPrevisto": 0}, {"TotalPrevisto": 7},
    {"TotalPrevisto": 5}, {"ExecucoesForaPlano": 1}, {"Modo": "DESCONHECIDO"},
    {"Status": "CONCLUIDO"}, {"Status": "COLETANDO", "EncerradoEm": AGORA},
])
def test_ciclo_incoerente_recusa_percentual(campos):
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo(**campos)], plano()), "INCONSISTENTE")


@pytest.mark.parametrize("campos", [
    {"FonteId": 4}, {"CicloId": 9}, {"Dominio": "INVENTADO"}, {"Ordem": 2},
    {"Origem": "OUTRA"}, {"ExecucoesCorrespondentes": 2},
    {"ExecucoesCorrespondentes": 1},  # fonte incorreta: view nao expoe ExecucaoId
    {"ExecucaoId": 42}, {"StatusExecucao": "EXECUTANDO"},
])
def test_plano_ou_associacao_incoerente_recusa_percentual(campos):
    trabalhos = plano()
    trabalhos[0].update(campos)
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo()], trabalhos), "INCONSISTENTE")


@pytest.mark.parametrize("campos", [
    {"StatusExecucao": "DESCONHECIDO"}, {"EncerradoEmExecucao": AGORA}, {"ExecucaoId": -1},
])
def test_execucao_incoerente_recusa_percentual(campos):
    trabalhos = plano(["EXECUTANDO", None, None, None, None, None])
    trabalhos[0].update(campos)
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo()], trabalhos), "INCONSISTENTE")


def test_dominios_e_execucoes_repetidos_nao_dupla_contam():
    trabalhos = plano(["CONCLUIDO", "CONCLUIDO", None, None, None, None])
    trabalhos[1]["ExecucaoId"] = trabalhos[0]["ExecucaoId"]
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo()], trabalhos), "INCONSISTENTE")
    trabalhos = plano()
    trabalhos[1]["Dominio"] = "CATALOGO"
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo()], trabalhos), "INCONSISTENTE")


def test_nao_admite_automatico_fora_catalogo_nem_plano_so_automatico():
    trabalhos = plano()
    trabalhos[1]["Origem"] = "AUTOMATICO"
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo()], trabalhos), "INCONSISTENTE")
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo(TotalPrevisto=1)], trabalhos[:1]),
                 "INCONSISTENTE")


def test_ciclo_fechado_nao_admite_execucao_ativa():
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo(Status="FALHOU", EncerradoEm=AGORA)],
                                     plano(["EXECUTANDO", None, None, None, None, None])), "INCONSISTENTE")


def test_fase_desconhecida_nao_expoe_texto_livre_e_datas_sao_utc():
    trabalhos = plano(["CONCLUIDO", None, None, None, None, None])
    trabalhos[0]["Fase"] = "diagnostico privado"
    trabalhos[0]["MensagemErro"] = "outra informacao privada"
    instante = AGORA.replace(tzinfo=UTC) + timedelta(seconds=1)
    resposta = montar_acompanhamento(3, instante, [ciclo()], trabalhos)
    assert resposta.estado == "DISPONIVEL" and resposta.trabalhos[0].fase is None
    assert "privad" not in resposta.model_dump_json()
    assert resposta.lido_em == instante and resposta.trabalhos[0].encerrado_em.tzinfo == UTC


@pytest.mark.parametrize("status", [None, "FALHOU", "PARCIAL", "BLOQUEADO"])
def test_concluido_com_trabalho_nao_bem_sucedido_e_inconsistente(status):
    trabalhos = plano([status, "CONCLUIDO", "CONCLUIDO", "CONCLUIDO", "CONCLUIDO", "CONCLUIDO"])
    sem_progresso(montar_acompanhamento(3, AGORA, [ciclo(Status="CONCLUIDO", EncerradoEm=AGORA)],
                                     trabalhos), "INCONSISTENTE")


def test_concluido_pode_conter_trabalho_ignorado_sem_inventar_sucesso():
    resposta = montar_acompanhamento(3, AGORA, [ciclo(Status="CONCLUIDO", EncerradoEm=AGORA)],
                                    plano(["IGNORADO"] + ["CONCLUIDO"] * 5))
    assert resposta.estado == "DISPONIVEL" and resposta.percentual_encerrado == 100
    assert resposta.resumo.ignorado == 1 and resposta.resumo.sucesso == 5
