"""Invariantes de isolamento/delegacao; sem SQL, incluindo o contrato publicado."""
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from govweb.acesso_http import politica_de_snapshot, predicado_fonte
from govweb.acesso_repositorio import SnapshotPolitica
from govweb.autorizacao import (
    Acao,
    Atribuicao,
    Escopo,
    LimitesDelegacao,
    Perfil,
    Politica,
    Recurso,
    TipoEscopo,
)
from govweb.delegacao import avaliar_concessao, avaliar_revogacao
from govweb.identidade import Usuario
from govweb.rotas_permissoes import AtribuicaoNova, Simulacao

AGORA = datetime(2026, 9, 12, tzinfo=UTC)
PRAZO = AGORA + timedelta(days=5)
HMG = Recurso(TipoEscopo.AMBIENTE, ambiente="HMG")
FONTE = Recurso(TipoEscopo.FONTE, ambiente="HMG", fonte_id=10)
BANCO = Recurso(TipoEscopo.BANCO, ambiente="HMG", fonte_id=10, recurso_banco_id=100)
LIMITES = LimitesDelegacao({Perfil.LEITOR_CATALOGO, Perfil.CURADOR_PRIVACIDADE}, True)


def politica(*atribuicoes):
    return Politica(1, True, atribuicoes)


def admin_escopo(*, id=1, escopo=None, prazo=None, limites=LIMITES, contexto=None):
    return Atribuicao(id, Perfil.ADMIN_ESCOPO,
                      escopo or Escopo(TipoEscopo.AMBIENTE, ambiente="HMG"),
                      valida_ate=prazo, delegacao=limites, ambiente_limite=contexto)


def leitor_banco(id=1, banco=100, **kwargs):
    return Atribuicao(id, Perfil.LEITOR_CATALOGO,
                      Escopo(TipoEscopo.BANCO, recurso_banco_id=banco), **kwargs)


@pytest.mark.parametrize("recurso,esperado", [
    (BANCO, True),
    (replace(BANCO, recurso_banco_id=101), False),
    (replace(BANCO, fonte_id=20, recurso_banco_id=200), False),
    (FONTE, False),
    (HMG, False),
    (Recurso(TipoEscopo.GLOBAL), False),
])
def test_banco_nao_promove_leitura_a_pais_irmaos_ou_geracao_recriada(recurso, esperado):
    assert politica(leitor_banco()).avaliar(Acao.CATALOGO_LER, recurso, agora=AGORA).permitido is esperado


@pytest.mark.parametrize("escopo", [
    Escopo(TipoEscopo.GLOBAL), Escopo(TipoEscopo.AMBIENTE, ambiente="HMG"),
    Escopo(TipoEscopo.FONTE, fonte_id=10),
])
def test_ancestral_cobre_bancos_presentes_e_futuros(escopo):
    p = politica(Atribuicao(1, Perfil.LEITOR_CATALOGO, escopo))
    for banco in (BANCO, replace(BANCO, recurso_banco_id=999)):
        assert p.avaliar(Acao.CATALOGO_LER, banco, agora=AGORA).permitido


@pytest.mark.parametrize("acao", [
    Acao.OPERACAO_COLETAR, Acao.OPERACAO_AGENDAR, Acao.FONTE_GERIR,
    Acao.ADMIN_SSO, Acao.CREDENCIAL_GERIR, Acao.ADMIN_PERMISSOES,
])
def test_banco_nao_aceita_operacao_da_fonte_nem_administracao_global(acao):
    p = politica(Atribuicao(1, Perfil.ADMINISTRADOR, Escopo(TipoEscopo.GLOBAL)))
    assert p.avaliar(acao, BANCO, agora=AGORA).motivo == "ALVO_INCOMPATIVEL"


@pytest.mark.parametrize("perfil", [
    Perfil.OPERADOR_COLETAS, Perfil.GESTOR_FONTES, Perfil.USUARIO_CREDENCIAL,
    Perfil.ADMINISTRADOR,
])
def test_perfis_da_fonte_inteira_nao_podem_ser_concedidos_em_banco(perfil):
    with pytest.raises(ValueError):
        Atribuicao(1, perfil, Escopo(TipoEscopo.BANCO, recurso_banco_id=100))


def test_exportacao_exige_leitura_e_exportacao_sobre_a_mesma_geracao():
    exportar = Atribuicao(2, Perfil.EXPORTADOR, Escopo(TipoEscopo.BANCO, recurso_banco_id=101))
    p = politica(leitor_banco(), exportar)
    assert not p.pode_exportar(Acao.CATALOGO_LER, BANCO, agora=AGORA)
    assert not p.pode_exportar(Acao.CATALOGO_LER, replace(BANCO, recurso_banco_id=101), agora=AGORA)


def test_predicado_fonte_nao_amplia_usuario_com_acesso_somente_ao_banco():
    u = Usuario("teste@local", "VIEWER", "farol:teste", politica=politica(leitor_banco()))
    assert predicado_fonte(u, Acao.CATALOGO_LER, "f.FonteId", agora=AGORA) == ("1=0", [])


def test_delegado_nao_recebe_leitura_nem_poderes_globais():
    p = politica(admin_escopo())
    assert p.avaliar(Acao.PERMISSOES_GERIR, BANCO, agora=AGORA).permitido
    for acao in (Acao.CATALOGO_LER, Acao.ADMIN_PERMISSOES, Acao.ADMIN_USUARIOS, Acao.ADMIN_SSO):
        assert not p.avaliar(acao, BANCO, agora=AGORA).permitido
        assert not p.avaliar(acao, Recurso(TipoEscopo.GLOBAL), agora=AGORA).permitido


def test_concessao_preserva_limite_contextual_do_ambiente_na_fonte_e_banco():
    for recurso in (FONTE, BANCO):
        d = avaliar_concessao(politica(admin_escopo()), Perfil.LEITOR_CATALOGO, recurso, agora=AGORA)
        assert d.permitido and d.autoridade_id == 1 and d.ambiente_limite == "HMG"


def test_subdelegacao_propaga_limite_recebido_sem_juntar_outro_poder():
    a = admin_escopo(escopo=Escopo(TipoEscopo.FONTE, fonte_id=10), contexto="HMG")
    d = avaliar_concessao(politica(a), Perfil.ADMIN_ESCOPO, BANCO,
                         agora=AGORA, delegacao=LimitesDelegacao({Perfil.LEITOR_CATALOGO}))
    assert d.permitido and d.ambiente_limite == "HMG"
    leitor_prd = Atribuicao(2, Perfil.LEITOR_CATALOGO, Escopo(TipoEscopo.AMBIENTE, ambiente="PRD"))
    assert not avaliar_concessao(politica(a, leitor_prd), Perfil.ADMIN_ESCOPO,
                                replace(BANCO, ambiente="PRD"), agora=AGORA, delegacao=LIMITES).permitido


@pytest.mark.parametrize("limites", [
    LimitesDelegacao({Perfil.EXPORTADOR}),
    LimitesDelegacao({Perfil.LEITOR_CATALOGO}, True),
])
def test_subdelegacao_nao_amplia_perfis_ou_direito_de_subdelegar(limites):
    a = admin_escopo(limites=LimitesDelegacao({Perfil.LEITOR_CATALOGO}))
    assert not avaliar_concessao(politica(a), Perfil.ADMIN_ESCOPO, BANCO,
                                agora=AGORA, delegacao=limites).permitido


def test_dois_administradores_parciais_nao_somam_lista_de_perfis():
    a = admin_escopo(limites=LimitesDelegacao({Perfil.LEITOR_CATALOGO}, True))
    b = admin_escopo(id=2, limites=LimitesDelegacao({Perfil.CURADOR_PRIVACIDADE}, True))
    assert not avaliar_concessao(politica(a, b), Perfil.ADMIN_ESCOPO, BANCO,
                                agora=AGORA, delegacao=LIMITES).permitido


@pytest.mark.parametrize("prazo,esperado", [(None, False), (PRAZO, True), (PRAZO + timedelta(seconds=1), False)])
def test_validade_nao_supera_autoridade(prazo, esperado):
    d = avaliar_concessao(politica(admin_escopo(prazo=PRAZO)), Perfil.LEITOR_CATALOGO,
                         BANCO, agora=AGORA, valida_ate=prazo)
    assert d.permitido is esperado


def test_autoridade_expirada_ou_invalidada_nao_pode_conceder():
    for a in (admin_escopo(prazo=AGORA), replace(admin_escopo(), invalidada_em=AGORA)):
        assert not avaliar_concessao(politica(a), Perfil.LEITOR_CATALOGO, BANCO, agora=AGORA).permitido


def test_delegado_pode_conceder_leitura_a_si_mas_nao_nomear_se_administrador():
    p = politica(admin_escopo())
    assert avaliar_concessao(p, Perfil.LEITOR_CATALOGO, BANCO, agora=AGORA,
                            destinatario_e_ator=True).permitido
    assert not avaliar_concessao(p, Perfil.ADMIN_ESCOPO, BANCO, agora=AGORA,
                                delegacao=LIMITES, destinatario_e_ator=True).permitido


def test_revogacao_avalia_grant_inteiro_e_recusa_propria_autoridade():
    p = politica(admin_escopo())
    global_ = Atribuicao(2, Perfil.LEITOR_CATALOGO, Escopo(TipoEscopo.GLOBAL))
    assert not avaliar_revogacao(p, global_, Recurso(TipoEscopo.GLOBAL), agora=AGORA).permitido
    assert not avaliar_revogacao(p, p.atribuicoes[0], HMG, agora=AGORA).permitido
    with pytest.raises(ValueError):
        avaliar_revogacao(p, global_, BANCO, agora=AGORA)


def test_delegado_nao_revoga_administrador_com_prazo_ou_contexto_maior():
    p = politica(admin_escopo(prazo=PRAZO))
    maior = admin_escopo(id=2, escopo=Escopo(TipoEscopo.FONTE, fonte_id=10), contexto="HMG")
    assert not avaliar_revogacao(p, maior, FONTE, agora=AGORA).permitido
    fora_limite = leitor_banco(id=2)
    assert not avaliar_revogacao(p, fora_limite, BANCO, agora=AGORA).permitido
    limitado = replace(fora_limite, ambiente_limite="HMG")
    assert avaliar_revogacao(p, limitado, BANCO, agora=AGORA).permitido


def test_grant_independente_preserva_acesso_apos_revogacao_do_concedente():
    # Autoridade removida do snapshot do concedente nao remove grant independente.
    concedido = leitor_banco(ambiente_limite="HMG")
    assert politica(concedido).avaliar(Acao.CATALOGO_LER, BANCO, agora=AGORA).permitido
    invalidado = replace(concedido, invalidada_em=AGORA)
    for ambiente in ("PRD", "HMG"):
        assert not politica(invalidado).avaliar(
            Acao.CATALOGO_LER, replace(BANCO, ambiente=ambiente), agora=AGORA).permitido


def test_mudanca_de_ambiente_falha_fechada_mesmo_antes_da_invalidacao_persistida():
    p = politica(leitor_banco(ambiente_limite="HMG"))
    assert not p.avaliar(Acao.CATALOGO_LER, replace(BANCO, ambiente="PRD"), agora=AGORA).permitido


def test_global_pode_nomear_global_e_revisar_grants_sem_limite():
    a = Atribuicao(1, Perfil.ADMINISTRADOR, Escopo(TipoEscopo.GLOBAL))
    p = politica(a)
    assert avaliar_concessao(p, Perfil.ADMINISTRADOR, Recurso(TipoEscopo.GLOBAL), agora=AGORA).permitido
    assert avaliar_revogacao(p, a, Recurso(TipoEscopo.GLOBAL), agora=AGORA).permitido


@pytest.mark.parametrize("tipo,perfil", [
    ("BANCO", "LEITOR_CATALOGO"), ("FONTE", "ADMIN_ESCOPO"),
])
def test_api_nao_aceita_contrato_antes_do_gate_de_cobertura(monkeypatch, tipo, perfil):
    from govweb import contrato_acesso
    monkeypatch.setattr(contrato_acesso, "GRANULAR_PUBLICADO", False)
    with pytest.raises(ValidationError):
        AtribuicaoNova(revisao_esperada=0, grupo_id=1, perfil=perfil, tipo_escopo=tipo, fonte_id=10)
    with pytest.raises(ValueError, match="ainda nao habilitado"):
        politica_de_snapshot(SnapshotPolitica(1, True, [
            {"TipoEscopo": tipo, "Perfil": perfil, "RevogadaEm": None},
        ], []))


def test_simulacao_nao_publica_acao_delegada_antecipadamente(monkeypatch):
    from govweb import contrato_acesso
    monkeypatch.setattr(contrato_acesso, "GRANULAR_PUBLICADO", False)
    with pytest.raises(ValidationError):
        Simulacao(pessoa_id="00000000-0000-0000-0000-000000000001", acao="permissoes.gerir",
                  tipo_escopo="FONTE", fonte_id=10)


@pytest.mark.parametrize("campo,valor", [
    ("AmbienteLimite", "HMG"), ("InvalidadaEm", AGORA), ("RecursoBancoId", 100),
    ("Delegacao", {}), ("PerfisConcediveis", ["LEITOR_CATALOGO"]), ("PodeSubdelegar", False),
])
def test_snapshot_nao_descarta_limites_granulares_silenciosamente(monkeypatch, campo, valor):
    from govweb import contrato_acesso
    monkeypatch.setattr(contrato_acesso, "GRANULAR_PUBLICADO", False)
    with pytest.raises(ValueError, match="ainda nao habilitado"):
        politica_de_snapshot(SnapshotPolitica(1, True, [{
            "AtribuicaoId": 1, "Perfil": "LEITOR_CATALOGO", "TipoEscopo": "FONTE",
            "FonteId": 10, campo: valor,
        }], []))


def test_sessao_publica_anuncia_delegacao_sem_promover_a_administracao_global():
    from govweb.oidc_runtime import sessao_publica
    u = Usuario("teste@local", "ADMIN", "farol:teste", politica=politica(
        Atribuicao(1, Perfil.ADMINISTRADOR, Escopo(TipoEscopo.GLOBAL))))
    resultado = sessao_publica(u, PRAZO)
    assert "admin.permissoes" in resultado["capacidades"]
    assert "permissoes.gerir" in resultado["capacidades"]
    delegado = Usuario("teste@local", "VIEWER", "farol:delegado", politica=politica(admin_escopo()))
    sessao = sessao_publica(delegado, PRAZO)
    assert sessao["capacidades"] == ["permissoes.gerir"]
    assert "admin.permissoes" not in sessao["capacidades"]


def test_procedencia_nao_altera_poder_da_atribuicao():
    snapshot = SnapshotPolitica(1, True, [{
        "AtribuicaoId": 1, "Perfil": "LEITOR_CATALOGO", "TipoEscopo": "FONTE",
        "FonteId": 10, "AutoridadeId": 2,
    }], [])
    assert politica_de_snapshot(snapshot).atribuicoes[0].escopo.fonte_id == 10
