"""Capacidades de agendas seguem a mesma politica exigida na escrita, sem SQL."""
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from govweb import acesso_gestao, rotas
from govweb.autorizacao import Atribuicao, Escopo, Perfil, Politica, TipoEscopo
from govweb.identidade import Usuario


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Este modulo usa dados sinteticos e o avaliador real, sem metastore."""
    yield


def _usuario(perfil, *, fonte_id=None, ativa=True):
    escopo = Escopo(TipoEscopo.GLOBAL) if fonte_id is None else Escopo(
        TipoEscopo.FONTE, fonte_id=fonte_id,
    )
    return Usuario(
        email="agenda@teste.local",
        # Rotulo legado deliberadamente invertido: somente a politica autoriza.
        papel="VIEWER" if perfil == Perfil.ADMINISTRADOR else "ADMIN",
        sujeito_id="oidc:teste",
        politica=Politica(1, ativa, (Atribuicao(1, perfil, escopo),)),
    )


class CursorAgenda:
    """Simula apenas o transporte dos registros; nao substitui a autorizacao."""

    def __init__(self, fonte_id, dominio):
        self.connection = SimpleNamespace(autocommit=False)
        self.dados = {
            "AgendaId": 1, "FonteId": fonte_id, "NomeFonte": "Fonte teste",
            "Dominio": dominio, "JanelaId": 1, "NomeJanela": "Diaria",
            "ExpressaoCron": "0 2 * * *", "FusoHorario": "UTC",
            "JanelaAtiva": True, "EstaAtiva": True, "UltimaExecucaoEm": None,
            "Observacao": None, "FonteAtiva": True if fonte_id else None,
            "VersaoAgenda": "a1:0000000000000001",
            "VersaoJanela": "j1:0000000000000001",
        }
        self.description = [(coluna,) for coluna in self.dados]
        self.consulta = ""

    def execute(self, consulta, *params):
        self.consulta = consulta
        return self

    def fetchall(self):
        assert "FROM pub.vAgenda" in self.consulta
        return [tuple(self.dados.values())]

    def fetchone(self):
        if "web.PoliticaAcesso" in self.consulta:
            return SimpleNamespace(Revisao=1)
        assert "FROM ctrl.Fonte" in self.consulta
        return SimpleNamespace(FonteId=self.dados["FonteId"], Ambiente="HMG")

    def fetchval(self):
        assert "web.AutoridadeAgenda" in self.consulta
        return "AUTORIZADA"


def _item(cur, usuario):
    itens = rotas._itens_agenda(
        cur, usuario=usuario, calculado_em=datetime(2026, 9, 12, 12),
        tolerancia_min=30,
    )
    assert len(itens) == 1
    return itens[0]


@pytest.mark.parametrize("dominio", ["EXPURGO", "EXPORT_LEDGER", "DIGEST_LEDGER"])
@pytest.mark.parametrize("perfil", [Perfil.ADMINISTRADOR, Perfil.OPERADOR_COLETAS])
def test_rotina_publica_exatamente_a_capacidade_administrativa_exigida_na_escrita(
    dominio, perfil,
):
    usuario = _usuario(perfil)
    cur = CursorAgenda(None, dominio)
    capacidades = _item(cur, usuario).capacidades

    if perfil == Perfil.ADMINISTRADOR:
        assert capacidades == ["operacao.ler", "admin.parametros"]
        recurso = acesso_gestao.alvo(usuario, cur, "operacao.agendar", None)
        assert recurso.tipo == TipoEscopo.GLOBAL
    else:
        assert capacidades == []
        with pytest.raises(HTTPException) as erro:
            acesso_gestao.alvo(usuario, cur, "operacao.agendar", None)
        assert erro.value.status_code == 403
    assert "operacao.agendar" not in capacidades


@pytest.mark.parametrize("perfil", [Perfil.ADMINISTRADOR, Perfil.OPERADOR_COLETAS])
def test_agenda_de_fonte_preserva_permissao_de_agendar_sem_exigir_administracao(perfil):
    usuario = _usuario(
        perfil, fonte_id=7 if perfil == Perfil.OPERADOR_COLETAS else None,
    )
    cur = CursorAgenda(7, "CATALOGO")

    assert _item(cur, usuario).capacidades == ["operacao.ler", "operacao.agendar"]
    recurso = acesso_gestao.alvo(usuario, cur, "operacao.agendar", 7)
    assert recurso.tipo == TipoEscopo.FONTE
    assert recurso.fonte_id == 7


def test_operador_continua_sem_autoridade_fora_da_fonte_atribuida():
    usuario = _usuario(Perfil.OPERADOR_COLETAS, fonte_id=8)
    cur = CursorAgenda(7, "CATALOGO")

    with pytest.raises(HTTPException) as erro:
        acesso_gestao.alvo(usuario, cur, "operacao.agendar", 7)
    assert erro.value.status_code == 404


def test_administrador_inativo_nao_recebe_capacidade_nem_autorizacao_de_escrita():
    usuario = _usuario(Perfil.ADMINISTRADOR, ativa=False)
    cur = CursorAgenda(None, "EXPURGO")

    assert _item(cur, usuario).capacidades == []
    with pytest.raises(HTTPException) as erro:
        acesso_gestao.alvo(usuario, cur, "operacao.agendar", None)
    assert erro.value.status_code == 403
