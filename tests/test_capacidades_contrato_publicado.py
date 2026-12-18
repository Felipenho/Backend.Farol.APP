"""Contrato publicado de fontes com cursor sintético, sem rede nem SQL."""
from contextlib import contextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from govweb import rotas
from govweb.autorizacao import Atribuicao, Escopo, Perfil, Politica, TipoEscopo
from govweb.identidade import Usuario

_FONTE = {
    "FonteId": 10,
    "TipoFonte": "SQLSERVER",
    "NomeFonte": "Fonte sintética",
    "NomeServidor": "sql-hmg.invalid",
    "Ambiente": "HMG",
    "ColecaoId": None,
    "EmpresaId": None,
}
_CONFIGURACAO = {
    "Hospedagem": "VM",
    "Localizacao": "CLOUD",
    "ModeloServico": "IaaS",
    "Descricao": "Configuração sintética",
    "EstaAtiva": True,
    "CredencialId": 30,
    "versao_fonte": "0000000000000001",
}
_CAPACIDADES_ADMIN_FONTE = {
    "catalogo.ler", "privacidade.ler", "privacidade.curar", "acessos.ler",
    "operacao.ler", "operacao.coletar", "operacao.agendar", "fonte.gerir",
    "dados.exportar", "permissoes.gerir",
}


class CursorFontes:
    """Substitui somente a persistência; rota, política e DTO permanecem reais."""

    def __init__(self):
        self.description = []
        self.rows = []
        self.consultas_configuracao = 0

    def execute(self, sql, *params):
        consulta = " ".join(sql.split())
        if consulta.startswith("SELECT f.FonteId, f.TipoFonte"):
            linha = _FONTE
        elif consulta.startswith("SELECT Hospedagem, Localizacao"):
            assert params == (10,)
            self.consultas_configuracao += 1
            linha = _CONFIGURACAO
        else:
            raise AssertionError(f"Consulta inesperada no contrato de fontes: {consulta}")
        self.description = [(coluna,) for coluna in linha]
        self.rows = [tuple(linha.values())]
        return self

    def fetchall(self):
        return self.rows


@pytest.mark.parametrize(
    "perfil,escopo,capacidades,gestao",
    [
        (
            Perfil.ADMINISTRADOR, Escopo(TipoEscopo.GLOBAL),
            _CAPACIDADES_ADMIN_FONTE, True,
        ),
        (
            Perfil.LEITOR_CATALOGO, Escopo(TipoEscopo.FONTE, fonte_id=10),
            {"catalogo.ler"}, False,
        ),
    ],
    ids=["administrador-global", "leitor-restrito-a-fonte"],
)
def test_contexto_fontes_preserva_capacidades_publicadas_por_escopo(
    monkeypatch, perfil, escopo, capacidades, gestao,
):
    usuario = Usuario(
        email="contrato@example.invalid",
        papel="ADMIN" if gestao else "VIEWER",
        sujeito_id="farol:contrato-sintetico",
        politica=Politica(1, True, (Atribuicao(1, perfil, escopo),)),
    )
    cur = CursorFontes()

    @contextmanager
    def snapshot_sintetico():
        yield cur

    monkeypatch.setattr(rotas, "leitura_snapshot", snapshot_sintetico)
    app = FastAPI()
    app.include_router(rotas.router, prefix="/api")
    app.dependency_overrides[rotas.obter_usuario_atual] = lambda: usuario
    with TestClient(app) as client:
        resposta = client.get("/api/fontes")

    assert resposta.status_code == 200
    contrato = resposta.json()
    assert contrato["versao_contrato"] == 3
    assert contrato["total"] == 1
    assert len(contrato["itens"]) == 1
    fonte = contrato["itens"][0]
    assert all(fonte[campo] == valor for campo, valor in _FONTE.items())
    assert set(fonte["capacidades"]) == capacidades
    assert ("permissoes.gerir" in fonte["capacidades"]) == gestao
    assert fonte["areas_disponiveis"] == {
        "catalogo": True,
        "privacidade": gestao,
        "acessos": gestao,
        "operacao": gestao,
        "gestao": gestao,
    }
    # O leitor recebe contexto de navegação, sem consulta ou projeção de gestão.
    assert cur.consultas_configuracao == int(gestao)
    for campo, valor in _CONFIGURACAO.items():
        assert fonte[campo] == (valor if gestao else None)
