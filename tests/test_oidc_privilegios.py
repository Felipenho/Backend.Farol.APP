"""Preflight e ativacao usam os grants minimos de GOVWEB, nunca os de setup."""
from types import SimpleNamespace

import conftest
import pyodbc
import pytest
from test_autorizacao_granular_sql import geracoes as geracoes
from test_catalogo_banco import catalogo_banco as catalogo_banco
from test_inventario_banco import inventario_banco as inventario_banco

from govweb import acesso_operacional as op
from govweb import oidc_repositorio as oidc
from govweb.db import cursor

pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")


def _confirmar_principal_runtime():
    with cursor() as cur:
        principal = cur.execute(
            "SELECT ORIGINAL_LOGIN(),IS_SRVROLEMEMBER('sysadmin'),IS_ROLEMEMBER('db_owner')",
        ).fetchone()
        assert principal[0] == conftest.GOVWEB_LOGIN
        assert principal[1] == principal[2] == 0


def test_preflight_funciona_sem_select_na_tabela_de_execucoes(capsys):
    _confirmar_principal_runtime()
    with pytest.raises(pyodbc.ProgrammingError, match="229"):
        with cursor() as cur:
            cur.execute("SELECT TOP(1) EncerradoEm FROM ctrl.ExecucaoColeta").fetchall()
    with cursor() as cur:
        cur.execute("SELECT TOP(1) EncerradoEm FROM pub.vExecucaoColeta").fetchall()
        antes = tuple(cur.execute(
            "SELECT Versao,RevisaoAtivaId,GeracaoAtiva,RevisaoCandidataId FROM sso.Configuracao",
        ).fetchone())
    assert op.main(["verificar-ativacao"]) == 0
    assert "Pre-verificacao concluida" in capsys.readouterr().out
    with cursor() as cur:
        depois = tuple(cur.execute(
            "SELECT Versao,RevisaoAtivaId,GeracaoAtiva,RevisaoCandidataId FROM sso.Configuracao",
        ).fetchone())
    assert antes == depois


@pytest.mark.parametrize("estado", ["ABERTO", "COLETANDO", "PUBLICANDO", "BLOQUEADO"])
def test_preflight_oidc_nao_troca_autorizacao_com_ciclo_em_andamento(estado, capsys):
    _confirmar_principal_runtime()
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        fonte = cur.execute("SELECT TOP(1) FonteId FROM ctrl.Fonte ORDER BY FonteId").fetchval()
        ciclo = cur.execute(
            "INSERT ctrl.CicloColeta(FonteId,Modo,Status) OUTPUT inserted.CicloId "
            "VALUES(?,'EVENTUAL',?)", fonte, estado,
        ).fetchval()
        try:
            assert op.main(["verificar-ativacao"]) == 0
            assert "Pre-verificacao concluida" in capsys.readouterr().out
        finally:
            cur.execute("DELETE ctrl.CicloColeta WHERE CicloId=?", ciclo)


def test_cli_nao_inicia_login_quando_preflight_recusa(monkeypatch):
    monkeypatch.setattr(op, "validar_configuracao_operacional", lambda: SimpleNamespace())
    def ocupado():
        raise oidc.TransicaoOidcOcupada("Coleta ativa")
    monkeypatch.setattr(oidc, "verificar_transicao_execucao", ocupado)
    monkeypatch.setattr(op, "configuracao_rede", lambda: pytest.fail("Nao deve consultar IdP"))
    with pytest.raises(oidc.TransicaoOidcOcupada):
        op.testar_e_ativar(SimpleNamespace(), receber_retorno=lambda: pytest.fail("Nao deve pedir login"))


@pytest.mark.parametrize("fixture", ["catalogo_banco", "inventario_banco"])
def test_catalogo_publicado_nao_simula_coleta_permanentemente_ativa(fixture, request, capsys):
    dados = request.getfixturevalue(fixture)
    _confirmar_principal_runtime()
    with cursor() as cur:
        assert cur.execute(
            "SELECT COUNT(*) FROM pub.vExecucaoColeta "
            "WHERE FonteId IN (?,?) AND EncerradoEm IS NULL", dados.g.a, dados.g.b,
        ).fetchval() == 0
    # A mesma consulta sob GOVWEB deve liberar bootstrap sem remover observacoes.
    assert op.main(["verificar-ativacao"]) == 0
    assert "Pre-verificacao concluida" in capsys.readouterr().out
