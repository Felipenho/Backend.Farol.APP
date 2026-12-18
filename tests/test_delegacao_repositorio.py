"""Delegacao persistida sob principal GOVWEB, sem grants ou fontes reais."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import conftest
import pyodbc
import pytest
from test_autorizacao_granular_sql import geracoes as geracoes

from govweb import acesso_repositorio as repo
from govweb import auditoria
from govweb.acesso_http import politica_de_snapshot, travar_politica_escrita
from govweb.autorizacao import Acao, LimitesDelegacao, Perfil, Recurso, TipoEscopo
from govweb.db import leitura_snapshot, transacao
from govweb.identidade import Usuario
from govweb.identidade_repositorio import registrar_identidade_verificada

DEV = Usuario("Operacao sintetica", "ADMIN", "dev:delegacao")
LEITURA = LimitesDelegacao(frozenset({Perfil.LEITOR_CATALOGO}))
TODOS = LimitesDelegacao(frozenset({Perfil.LEITOR_CATALOGO, Perfil.CURADOR_PRIVACIDADE}), True)


def pessoa():
    return registrar_identidade_verificada("https://delegacao.invalid", uuid4().hex)


def revisao():
    with leitura_snapshot() as cur:
        return int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())


def usuario(id):
    return Usuario("Pessoa sintetica", "VIEWER", "farol:" + id, pessoa_id=id,
                   politica=politica_de_snapshot(repo.carregar_politica(id), permitir_granular=True))


def conceder(ator, destino, perfil, tipo, **kwargs):
    if ator.politica is not None:
        ator = usuario(ator.pessoa_id)
    return repo.criar_atribuicao(perfil, tipo, ator=ator, pessoa_id=destino,
                                 revisao_esperada=revisao(), **kwargs)


@pytest.fixture
def admin(banco_da_suite, ancora_administrativa):
    id = pessoa()
    # Semear a identidade de teste como DBA nao contorna o guard do produto.
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        cur.execute("INSERT web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo) "
                    "VALUES(?,'ADMINISTRADOR','GLOBAL')", id)
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    return usuario(id)


def delegado(admin, *, tipo="AMBIENTE", delegacao=TODOS, **kwargs):
    id = pessoa()
    if tipo == "AMBIENTE":
        kwargs.setdefault("ambiente_sigla", "HMG")
    concessao = conceder(admin, id, "ADMIN_ESCOPO", tipo, delegacao=delegacao, **kwargs)
    return usuario(id), concessao["AtribuicaoId"]


def registro(id):
    from govweb.db import linhas_como_dict
    with leitura_snapshot() as cur:
        cur.execute("SELECT * FROM web.AtribuicaoAcesso WHERE AtribuicaoId=?", id)
        return linhas_como_dict(cur)[0]


def test_persiste_limites_autoria_geracao_e_contexto(admin, geracoes):
    gestor, autoridade = delegado(admin)
    destino = pessoa()
    prazo = datetime.now(UTC) + timedelta(hours=1)
    id = conceder(gestor, destino, "LEITOR_CATALOGO", "BANCO",
                  recurso_banco_id=geracoes.atual, valida_ate=prazo)["AtribuicaoId"]
    dado = registro(id)
    assert dado["AutoridadeId"] == autoridade
    assert dado["ConcedidaPorPessoaId"].lower() == gestor.pessoa_id
    assert dado["ConcedidaPorSujeitoId"] == gestor.sujeito_id
    assert dado["AmbienteLimite"] == "HMG" and dado["RecursoBancoId"] == geracoes.atual
    assert dado["FonteId"] is None and dado["AmbienteSigla"] is None
    politica = usuario(destino).politica
    banco = Recurso(TipoEscopo.BANCO, ambiente="HMG", fonte_id=geracoes.a,
                    recurso_banco_id=geracoes.atual)
    assert politica.avaliar(Acao.CATALOGO_LER, banco, agora=datetime.now(UTC)).permitido
    assert not politica.avaliar(Acao.CATALOGO_LER,
                                replace(banco, recurso_banco_id=geracoes.irmao),
                                agora=datetime.now(UTC)).permitido
    assert not politica.avaliar(Acao.OPERACAO_COLETAR,
                                Recurso(TipoEscopo.FONTE, "HMG", geracoes.a),
                                agora=datetime.now(UTC)).permitido


@pytest.mark.parametrize("tentativa", ["perfil", "ambiente", "global", "prazo", "sem_prazo", "subdelegacao"])
def test_rejeita_poderes_fora_da_unica_autoridade(admin, geracoes, tentativa):
    prazo = datetime.now(UTC) + timedelta(hours=2)
    gestor, _ = delegado(admin, delegacao=LEITURA, valida_ate=prazo)
    kwargs = {"recurso_banco_id": geracoes.atual, "valida_ate": prazo}
    perfil, tipo = "LEITOR_CATALOGO", "BANCO"
    if tentativa == "perfil":
        perfil = "CURADOR_PRIVACIDADE"
    elif tentativa == "ambiente":
        kwargs["recurso_banco_id"] = geracoes.outra
    elif tentativa == "global":
        tipo = "GLOBAL"
        kwargs.pop("recurso_banco_id")
    elif tentativa == "prazo":
        kwargs["valida_ate"] = prazo + timedelta(hours=1)
    elif tentativa == "sem_prazo":
        kwargs.pop("valida_ate")
    else:
        perfil = "ADMIN_ESCOPO"
        kwargs["delegacao"] = LEITURA
    antes = revisao()
    with pytest.raises(PermissionError):
        conceder(gestor, pessoa(), perfil, tipo, **kwargs)
    assert revisao() == antes


def test_subdelegacao_menor_e_recusa_propria_administracao(admin, geracoes):
    gestor, pai = delegado(admin)
    filho, grant = delegado(gestor, tipo="BANCO", recurso_banco_id=geracoes.atual,
                            delegacao=LEITURA)
    assert registro(grant)["AutoridadeId"] == pai
    assert registro(grant)["AmbienteLimite"] == "HMG"
    conceder(filho, pessoa(), "LEITOR_CATALOGO", "BANCO", recurso_banco_id=geracoes.atual)
    with pytest.raises(PermissionError):
        conceder(filho, pessoa(), "LEITOR_CATALOGO", "FONTE", fonte_id=geracoes.a)
    with pytest.raises(PermissionError):
        conceder(gestor, gestor.pessoa_id, "ADMIN_ESCOPO", "BANCO",
                  recurso_banco_id=geracoes.atual, delegacao=LEITURA)
    with pytest.raises(PermissionError):
        repo.revogar_atribuicao(grant, ator=usuario(filho.pessoa_id), revisao_esperada=revisao())


def test_grupo_do_ator_nao_contorna_auto_delegacao(admin, geracoes):
    gestor, _ = delegado(admin)
    grupo = repo.criar_grupo("Delegacao " + uuid4().hex, ator=usuario(admin.pessoa_id),
                             revisao_esperada=revisao())["GrupoId"]
    repo.mudar_membro(grupo, gestor.pessoa_id, True, ator=usuario(admin.pessoa_id),
                      revisao_esperada=revisao())
    with pytest.raises(PermissionError):
        repo.criar_atribuicao("ADMIN_ESCOPO", "BANCO", grupo_id=grupo,
                              recurso_banco_id=geracoes.atual, delegacao=LEITURA,
                              ator=usuario(gestor.pessoa_id), revisao_esperada=revisao())


def test_revogacao_independente_sem_cascata(admin, geracoes):
    gestor, autoridade = delegado(admin)
    destino = pessoa()
    grant = conceder(gestor, destino, "LEITOR_CATALOGO", "BANCO",
                     recurso_banco_id=geracoes.atual)["AtribuicaoId"]
    repo.revogar_atribuicao(autoridade, ator=usuario(admin.pessoa_id), revisao_esperada=revisao())
    assert registro(grant)["RevogadaEm"] is None
    assert len(usuario(destino).politica.atribuicoes) == 1
    with pytest.raises(PermissionError):
        repo.revogar_atribuicao(grant, ator=usuario(gestor.pessoa_id), revisao_esperada=revisao())


@pytest.mark.parametrize("tipo", ["FONTE", "BANCO"])
def test_mover_fonte_invalida_e_retorno_nao_reativa(admin, geracoes, tipo):
    gestor, _ = delegado(admin)
    destino = pessoa()
    kwargs = {"fonte_id": geracoes.a} if tipo == "FONTE" else {"recurso_banco_id": geracoes.atual}
    grant = conceder(gestor, destino, "LEITOR_CATALOGO", tipo, **kwargs)["AtribuicaoId"]
    antes = revisao()
    # O mesmo principal restrito e a mesma ordem de locks do handler real.
    for ambiente in ("PRD", "HMG"):
        with transacao() as cur:
            travar_politica_escrita(usuario(admin.pessoa_id), cur, atualiza_politica=True)
            cur.execute("UPDATE ctrl.Fonte SET Ambiente=? WHERE FonteId=?", ambiente, geracoes.a)
        assert usuario(destino).politica.atribuicoes == ()
    dado = registro(grant)
    assert dado["InvalidadaEm"] is not None and dado["RevogadaEm"] is not None
    assert dado["MotivoInvalidacao"] == "FONTE_FORA_DO_CONTEXTO"
    assert revisao() == antes + 2
    with leitura_snapshot() as cur:
        row = cur.execute("SELECT AmbienteAnterior,AmbienteNovo FROM web.InvalidacaoAtribuicao "
                          "WHERE AtribuicaoId=?", grant).fetchone()
        assert tuple(row) == ("HMG", "PRD")


def test_falha_depois_da_mudanca_desfaz_fonte_invalidacao_e_revisao(admin, geracoes):
    gestor, _ = delegado(admin)
    id = conceder(gestor, pessoa(), "LEITOR_CATALOGO", "BANCO",
                  recurso_banco_id=geracoes.atual)["AtribuicaoId"]
    antes = revisao()
    with pytest.raises(RuntimeError):
        with transacao() as cur:
            travar_politica_escrita(usuario(admin.pessoa_id), cur, atualiza_politica=True)
            cur.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?", geracoes.a)
            raise RuntimeError("Falha posterior sintetica")
    assert revisao() == antes and registro(id)["InvalidadaEm"] is None
    with leitura_snapshot() as cur:
        assert cur.execute("SELECT Ambiente FROM ctrl.Fonte WHERE FonteId=?", geracoes.a).fetchval() == "HMG"
        assert cur.execute("SELECT COUNT(*) FROM web.InvalidacaoAtribuicao WHERE AtribuicaoId=?", id).fetchval() == 0


@pytest.mark.parametrize("campo", ["antigo", "suspenso"])
def test_nao_concede_por_nome_ou_geracao_sem_continuidade(admin, geracoes, campo):
    with pytest.raises(repo.RecursoAcessoInexistenteError):
        conceder(admin, pessoa(), "LEITOR_CATALOGO", "BANCO", recurso_banco_id=getattr(geracoes, campo))


def test_metamodados_de_delegacao_nao_sao_editaveis_no_runtime(admin):
    gestor, id = delegado(admin)
    assert gestor.politica.atribuicoes[0].delegacao == TODOS
    with pytest.raises(pyodbc.Error):
        with transacao() as cur:
            cur.execute("UPDATE web.AtribuicaoAcesso SET PodeSubdelegar=0 WHERE AtribuicaoId=?", id)
    assert registro(id)["PodeSubdelegar"]


def test_concorrencia_cas_concede_uma_vez(admin, geracoes):
    gestor, _ = delegado(admin)
    ator = usuario(gestor.pessoa_id)
    esperado = revisao()
    destinos = [pessoa(), pessoa()]

    def criar(id):
        try:
            return repo.criar_atribuicao("LEITOR_CATALOGO", "BANCO", pessoa_id=id,
                                         recurso_banco_id=geracoes.atual, ator=ator,
                                         revisao_esperada=esperado)
        except repo.ConflitoPoliticaError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        resultados = list(pool.map(criar, destinos))
    assert sum(r is not None for r in resultados) == 1
    assert revisao() == esperado + 1


def test_falha_auditoria_desfaz_concessao_delegada(admin, geracoes, monkeypatch):
    gestor, _ = delegado(admin)
    destino = pessoa()
    antes = revisao()

    def falhar(*args, **kwargs):
        raise RuntimeError("Auditoria sintetica indisponivel")

    monkeypatch.setattr(auditoria, "registrar", falhar)
    with pytest.raises(RuntimeError):
        conceder(gestor, destino, "LEITOR_CATALOGO", "BANCO", recurso_banco_id=geracoes.atual)
    assert revisao() == antes and repo.carregar_politica(destino).atribuicoes == []

def test_ddl34_reaplicavel_sem_concessao_ou_invalidacao_automatica(admin):
    import conftest

    with leitura_snapshot() as cur:
        antes = tuple(cur.execute(
            "SELECT COUNT_BIG(*),SUM(AtribuicaoId),COUNT(RevogadaEm),COUNT(InvalidadaEm) "
            "FROM web.AtribuicaoAcesso",
        ).fetchone())
    with conftest._connect("master") as conn:
        cur = conn.cursor()
        for _ in range(2):
            for lote in conftest._batches(conftest._script_teste("34-rbac-granular.sql")):
                cur.execute(lote)
                while cur.nextset():
                    pass
    with leitura_snapshot() as cur:
        depois = tuple(cur.execute(
            "SELECT COUNT_BIG(*),SUM(AtribuicaoId),COUNT(RevogadaEm),COUNT(InvalidadaEm) "
            "FROM web.AtribuicaoAcesso",
        ).fetchone())
    assert antes == depois
