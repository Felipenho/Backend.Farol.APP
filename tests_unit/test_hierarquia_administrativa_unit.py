"""Testes unitarios: propriedade exige uma sessao local comprovada."""
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from govweb import hierarquia_administrativa as h
from govweb import local_repositorio
from govweb.identidade import Usuario

PESSOA = "8a070cc4-54bb-4e7d-acb5-d5476c9d9962"


def ator(**alteracoes):
    return SimpleNamespace(metodo_autenticacao="local", pessoa_id=PESSOA,
                           sujeito_id="farol:" + PESSOA, politica=object(),
                           referencia_sessao_local="referencia-privada") if not alteracoes else SimpleNamespace(
        **(vars(ator()) | alteracoes))


@pytest.mark.parametrize("alteracao", [
    {"metodo_autenticacao": "oidc"}, {"pessoa_id": None}, {"politica": None},
    {"referencia_sessao_local": None}, {"metodo_autenticacao": "dev"},
])
def test_rotulo_ou_claim_nao_prova_propriedade(monkeypatch, alteracao):
    sessao = Mock()
    monkeypatch.setattr(local_repositorio, "obter_sessao_no_cursor", sessao)
    cur = Mock()
    assert not h.proprietario_no_cursor(cur, ator(**alteracao))
    sessao.assert_not_called()
    cur.execute.assert_not_called()


@pytest.mark.parametrize("sessao", [
    None, {"autenticacao": "oidc", "pessoa_id": PESSOA},
    {"autenticacao": "local", "pessoa_id": "outra-pessoa"},
])
def test_sessao_revogada_ou_de_outra_pessoa_nega(monkeypatch, sessao):
    monkeypatch.setattr(local_repositorio, "obter_sessao_no_cursor", Mock(return_value=sessao))
    cur = Mock()
    assert not h.proprietario_no_cursor(cur, ator())
    cur.execute.assert_not_called()


def test_mutacao_revalida_sessao_bloqueada_e_singleton(monkeypatch):
    agora = datetime.now(UTC)
    consultar = Mock(return_value={"autenticacao": "local", "pessoa_id": PESSOA,
                                   "mfa_recente_ate": agora + timedelta(minutes=5)})
    monkeypatch.setattr(local_repositorio, "obter_sessao_no_cursor", consultar)
    monkeypatch.setattr(local_repositorio, "_agora", lambda cur: agora)
    cur = Mock()
    cur.execute.return_value.fetchval.return_value = 1
    h.exigir_proprietario_no_cursor(cur, ator())
    assert consultar.call_count == 2
    assert all(c.args == (cur, "referencia-privada") and c.kwargs == {"bloquear": True}
               for c in consultar.call_args_list)
    assert "c.Id=1" in cur.execute.call_args.args[0]
    assert "ProvisionadaEm IS NOT NULL" in cur.execute.call_args.args[0]
    assert cur.execute.call_args.args[1] == PESSOA


def test_leitura_nao_pede_lock_de_escrita(monkeypatch):
    consultar = Mock(return_value={"autenticacao": "local", "pessoa_id": PESSOA})
    monkeypatch.setattr(local_repositorio, "obter_sessao_no_cursor", consultar)
    h.proprietario_no_cursor(Mock(), ator())
    assert consultar.call_args.kwargs == {"bloquear": False}


@pytest.mark.parametrize("alteracao", [{"sujeito_id": "farol:outra"}, {}])
def test_sem_singleton_ou_sujeito_exato_nega(monkeypatch, alteracao):
    monkeypatch.setattr(local_repositorio, "obter_sessao_no_cursor", Mock(
        return_value={"autenticacao": "local", "pessoa_id": PESSOA}))
    cur = Mock()
    cur.execute.return_value.fetchval.return_value = None
    with pytest.raises(h.ProprietarioNecessarioError):
        h.exigir_proprietario_no_cursor(cur, ator(**alteracao))


@pytest.mark.parametrize(("perfil", "proprietario", "local", "ancoras", "motivo"), [
    ("ADMINISTRADOR", False, False, {}, h.PROPRIETARIO_NECESSARIO),
    ("ADMINISTRADOR", True, True, {}, h.ATRIBUICAO_LOCAL_PROTEGIDA),
    ("ADMINISTRADOR", True, False, {1: PESSOA}, h.ULTIMA_ANCORA),
    ("ADMINISTRADOR", True, False, {1: PESSOA, 2: "outra"}, None),
    ("LEITOR_CATALOGO", False, False, {}, None),
])
def test_motivo_projeta_protecao_sem_ocultar_grant(perfil, proprietario, local, ancoras, motivo):
    registro = {"Perfil": perfil, "RevogadaEm": None, "AtribuicaoId": 1}
    assert h.motivo_revogacao(registro, proprietario=proprietario, pessoa_local=local,
                              ancoras=ancoras) == motivo


def test_referencia_da_sessao_nao_aparece_no_repr():
    usuario = Usuario("Conta", "ADMIN", "farol:" + PESSOA, referencia_sessao_local="nao-expor")
    assert "nao-expor" not in repr(usuario)


def test_confirmacao_de_propriedade_exige_transacao():
    cur = Mock()
    cur.connection.autocommit = True
    with pytest.raises(ValueError, match="transação"):
        h.exigir_proprietario_no_cursor(cur, ator())
