"""CM09: views reais, login web minimo, selecao consistente e ACL da fonte."""
from __future__ import annotations

import json
from contextlib import closing
from types import SimpleNamespace
from uuid import uuid4

import pytest
from conftest import TEST_DB, _connect
from fastapi.testclient import TestClient

from govweb import rotas_acompanhamento_ciclo as rota
from govweb.autorizacao import Atribuicao, Escopo, Perfil, Politica, TipoEscopo
from govweb.main import app
from govweb.seguranca import obter_usuario_atual

DOMINIOS = ["CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL"]


class Cenarios:
    def __init__(self, cur, conn, fontes):
        self.cur, self.conn, self.fontes = cur, conn, fontes
        self.ciclos = []

    def abrir(self, plano=True, fonte=None):
        itens = [{"dominio": d, "ordem": n, "origem": "AUTOMATICO" if n == 1 else "SOLICITADO"}
                 for n, d in enumerate(DOMINIOS, 1)]
        cid = int(self.cur.execute("""
            SET NOCOUNT ON; DECLARE @C bigint;
            EXEC ctrl.sp_AbrirCicloColeta @FonteId=?,@PlanoJson=?,@CicloId=@C OUTPUT;
            SELECT @C;
        """, fonte or self.fontes[0], json.dumps(itens) if plano else None).fetchval())
        while self.cur.nextset():
            pass
        self.ciclos.append(cid)
        self.conn.commit()
        return cid

    def executar(self, cid, dominio, status="CONCLUIDO", *, fonte=None, direto=False):
        if direto:
            eid = int(self.cur.execute("""
                INSERT ctrl.ExecucaoColeta(FonteId,CicloId,Dominio,Status,Fase,EncerradoEm,MensagemErro)
                OUTPUT INSERTED.ExecucaoId
                VALUES(?,?,?,?,'HARVEST',CASE WHEN ?='EXECUTANDO' THEN NULL ELSE SYSUTCDATETIME() END,
                       N'diagnostico privado cm09');
            """, fonte or self.fontes[0], cid, dominio, status, status).fetchval())
        else:
            eid = int(self.cur.execute("""
                SET NOCOUNT ON; DECLARE @E bigint;
                EXEC ctrl.sp_IniciarExecucao @FonteId=?,@CicloId=?,@Dominio=?,
                    @NomeColetor='sintetico-cm09',@ExecucaoId=@E OUTPUT;
                SELECT @E;
            """, fonte or self.fontes[0], cid, dominio).fetchval())
            while self.cur.nextset():
                pass
            if status != "EXECUTANDO":
                self.cur.execute("EXEC ctrl.sp_EncerrarExecucao @ExecucaoId=?,@Status=?,"
                                 "@MensagemErro=N'diagnostico privado cm09'", eid, status)
                while self.cur.nextset():
                    pass
        self.conn.commit()
        return eid

    def fechar(self, cid, status="FALHOU", instante="2026-09-14T10:00:00"):
        # Fixture administra apenas o ciclo sintetico. Os contratos de
        # fechamento/reaper sao exercitados na suite SQL do coletor.
        self.cur.execute("UPDATE ctrl.CicloColeta SET Status=?,EncerradoEm=?,"
                         "Mensagem=N'solicitante e diagnostico privados cm09' WHERE CicloId=?",
                         status, instante, cid)
        self.conn.commit()


@pytest.fixture
def cenarios():
    with closing(_connect(TEST_DB)) as conn:
        conn.autocommit = False
        cur = conn.cursor()
        fontes = []
        casos = Cenarios(cur, conn, fontes)
        try:
            for n in range(2):
                fontes.append(int(cur.execute(
                    "INSERT ctrl.Fonte(TipoFonte,NomeFonte,NomeServidor,Ambiente) "
                    "OUTPUT INSERTED.FonteId VALUES('SQLSERVER',?,?,'DEV')",
                    "cm09-" + uuid4().hex, f"fonte-{n}.cm09.invalid").fetchval()))
            conn.commit()
            yield casos
        finally:
            conn.rollback()
            for cid in casos.ciclos:
                cur.execute("DELETE ctrl.ExecucaoColeta WHERE CicloId=?", cid)
                cur.execute("DELETE ctrl.CicloColetaTrabalho WHERE CicloId=?", cid)
                cur.execute("DELETE ctrl.CicloColeta WHERE CicloId=?", cid)
            for fid in fontes:
                cur.execute("DELETE ctrl.Fonte WHERE FonteId=?", fid)
            conn.commit()


@pytest.fixture
def acesso(monkeypatch, cenarios):
    def entrar(perfil=Perfil.OPERADOR_COLETAS, *, fonte=None, ambiente=None, banco=None,
               ativa=True, atribuicoes=None):
        escopo = (Escopo(TipoEscopo.BANCO, recurso_banco_id=banco) if banco else
                  Escopo(TipoEscopo.AMBIENTE, ambiente=ambiente) if ambiente else
                  Escopo(TipoEscopo.FONTE, fonte_id=fonte or cenarios.fontes[0]))
        grants = (Atribuicao(1, perfil, escopo),) if atribuicoes is None else atribuicoes
        user = SimpleNamespace(email="cm09@teste.invalid", sujeito_id="teste:cm09", papel="VIEWER",
                               politica=Politica(1, ativa, grants))
        monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: user)
    entrar()
    with TestClient(app) as cliente:
        yield cliente, entrar


def consultar(acesso, cenarios, *, codigo=200, fonte=None):
    resposta = acesso[0].get(f"/api/fontes/{fonte or cenarios.fontes[0]}/acompanhamento-ciclo")
    assert resposta.status_code == codigo, resposta.text
    if codigo == 200:
        dados = resposta.json()
        assert dados["fonte_id"] == (fonte or cenarios.fontes[0])
        assert dados["versao_contrato"] == 1 and dados["lido_em"].endswith("Z")
        assert "privad" not in resposta.text and "sintetico-cm09" not in resposta.text
        return dados
    return resposta


def indisponivel(dados, estado):
    assert dados["estado"] == estado
    assert dados["resumo"] is dados["percentual_encerrado"] is None
    assert dados["trabalhos"] == []


def test_sem_ciclo_e_legado_com_execucao_nao_inventam_plano(cenarios, acesso):
    dados = consultar(acesso, cenarios)
    indisponivel(dados, "SEM_CICLO")
    assert dados["ciclo"] is dados["criterio"] is None
    cid = cenarios.abrir(plano=False)
    cenarios.executar(cid, "CATALOGO")
    dados = consultar(acesso, cenarios)
    indisponivel(dados, "SEM_PLANO")
    assert dados["ciclo"]["ciclo_id"] == cid and dados["ciclo"]["plano_versao"] is None


def test_plano_completo_zero_e_metade_diferencia_resultados_e_fases(cenarios, acesso):
    cid = cenarios.abrir()
    dados = consultar(acesso, cenarios)
    assert dados["estado"] == "DISPONIVEL" and dados["percentual_encerrado"] == 0
    assert dados["resumo"]["previstos"] == dados["resumo"]["aguardando"] == 6
    assert [r["dominio"] for r in dados["trabalhos"]] == DOMINIOS
    for dominio, status in zip(DOMINIOS, ["CONCLUIDO", "FALHOU", "IGNORADO", "EXECUTANDO"], strict=False):
        cenarios.executar(cid, dominio, status)
    dados = consultar(acesso, cenarios)
    assert dados["percentual_encerrado"] == 50 and dados["resumo"]["encerrados"] == 3
    assert dados["resumo"]["sucesso"] == dados["resumo"]["falha"] == dados["resumo"]["ignorado"] == 1
    assert dados["trabalhos"][0]["origem"] == "AUTOMATICO"
    assert dados["trabalhos"][3]["fase"] == "HARVEST"


def test_ciclo_falhou_antes_de_iniciar_contabiliza_nao_iniciados(cenarios, acesso):
    cid = cenarios.abrir()
    cenarios.fechar(cid)
    dados = consultar(acesso, cenarios)
    assert dados["criterio"] == "ULTIMO_ENCERRADO" and dados["ciclo"]["status"] == "FALHOU"
    assert dados["percentual_encerrado"] == 100
    assert dados["resumo"]["nao_iniciado"] == dados["resumo"]["encerrados"] == 6
    assert dados["resumo"]["sucesso"] == 0


def test_prefere_ativo_e_depois_ultimo_encerrado_com_desempate_explicito(cenarios, acesso):
    primeiro = cenarios.abrir()
    cenarios.fechar(primeiro, instante="2026-09-14T12:00:00")
    segundo = cenarios.abrir()
    dados = consultar(acesso, cenarios)
    assert dados["ciclo"]["ciclo_id"] == segundo and dados["criterio"] == "EM_ANDAMENTO"
    cenarios.fechar(segundo, instante="2026-09-14T11:00:00")
    assert consultar(acesso, cenarios)["ciclo"]["ciclo_id"] == primeiro
    cenarios.fechar(segundo, instante="2026-09-14T12:00:00")
    assert consultar(acesso, cenarios)["ciclo"]["ciclo_id"] == segundo


def test_multiplos_ativos_nao_sao_fundidos_mesmo_com_fechado_recente(cenarios, acesso):
    encerrado = cenarios.abrir()
    cenarios.fechar(encerrado)
    cenarios.abrir()
    cenarios.abrir()
    dados = consultar(acesso, cenarios)
    indisponivel(dados, "AMBIGUO")
    assert dados["ciclo"] is dados["criterio"] is None


@pytest.mark.parametrize("anomalia", ["duplicada", "fonte_errada", "fora_plano", "plano_vazio",
                                    "terminal_sem_fim", "concluido_sem_iniciar"])
def test_dados_incoerentes_nao_viram_percentual(cenarios, acesso, anomalia):
    cid = cenarios.abrir()
    if anomalia == "duplicada":
        cenarios.executar(cid, "CATALOGO")
        cenarios.executar(cid, "CATALOGO", direto=True)
    elif anomalia == "fonte_errada":
        cenarios.executar(cid, "CATALOGO", fonte=cenarios.fontes[1], direto=True)
    elif anomalia == "fora_plano":
        cenarios.cur.execute("DELETE ctrl.CicloColetaTrabalho WHERE CicloId=? AND Dominio='OPERACIONAL'", cid)
        cenarios.executar(cid, "OPERACIONAL", direto=True)
    elif anomalia == "plano_vazio":
        cenarios.cur.execute("DELETE ctrl.CicloColetaTrabalho WHERE CicloId=?", cid)
    elif anomalia == "terminal_sem_fim":
        eid = cenarios.executar(cid, "CATALOGO")
        cenarios.cur.execute("UPDATE ctrl.ExecucaoColeta SET EncerradoEm=NULL WHERE ExecucaoId=?", eid)
    elif anomalia == "concluido_sem_iniciar":
        cenarios.fechar(cid, "CONCLUIDO")
    cenarios.conn.commit()
    dados = consultar(acesso, cenarios)
    indisponivel(dados, "INCONSISTENTE")
    assert dados["ciclo"]["ciclo_id"] == cid


def test_acl_fonte_ambiente_banco_e_revogacao_nao_ampliam_operacao(cenarios, acesso):
    cenarios.abrir()
    cliente, entrar = acesso
    consultar(acesso, cenarios, codigo=404, fonte=cenarios.fontes[1])
    entrar(Perfil.LEITOR_CATALOGO)
    consultar(acesso, cenarios, codigo=403)
    entrar(Perfil.LEITOR_CATALOGO, banco=987654321)
    consultar(acesso, cenarios, codigo=404)
    entrar(ambiente="DEV")
    assert consultar(acesso, cenarios)["estado"] == "DISPONIVEL"
    entrar(ativa=False)
    consultar(acesso, cenarios, codigo=404)
    entrar(atribuicoes=())
    consultar(acesso, cenarios, codigo=404)
    for invalido in (0, 2147483648, 10**30):
        assert cliente.get(f"/api/fontes/{invalido}/acompanhamento-ciclo").status_code == 422


def test_snapshot_abrange_resolucao_acl_selecao_e_trabalhos(cenarios, acesso, monkeypatch):
    primeiro = cenarios.abrir()
    acesso[1](ambiente="DEV")
    original = rota.resolver_fonte
    mudou = False

    def resolver_e_mudar(*args, **kwargs):
        nonlocal mudou
        recurso = original(*args, **kwargs)
        if not mudou:
            mudou = True
            # Segunda conexao publica mudanca depois da leitura de ACL.
            cenarios.cur.execute("UPDATE ctrl.Fonte SET Ambiente='HMG' WHERE FonteId=?", cenarios.fontes[0])
            cenarios.abrir()
            cenarios.executar(primeiro, "CATALOGO")
        return recurso

    monkeypatch.setattr(rota, "resolver_fonte", resolver_e_mudar)
    dados = consultar(acesso, cenarios)
    assert dados["estado"] == "DISPONIVEL" and dados["ciclo"]["ciclo_id"] == primeiro
    assert dados["resumo"]["aguardando"] == 6 and dados["percentual_encerrado"] == 0
    consultar(acesso, cenarios, codigo=404)
    acesso[1](ambiente="HMG")
    indisponivel(consultar(acesso, cenarios), "AMBIGUO")
