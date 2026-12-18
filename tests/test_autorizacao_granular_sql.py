"""ACL06: predicados/resolucao SQL; politica em memoria, runtime GOVWEB restrito.

A fixture grava somente o contrato persistido de geracoes no banco descartavel.
A publicacao/coleta pertence aos testes do SQL29; nenhum grant BANCO e persistido.
"""
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import conftest
import pytest
from fastapi import HTTPException

from govweb import acesso_http as acesso
from govweb.autorizacao import (
    Acao,
    Atribuicao,
    Escopo,
    LimitesDelegacao,
    Perfil,
    Politica,
    TipoEscopo,
)
from govweb.db import leitura_snapshot, transacao
from govweb.identidade import Usuario

AGORA = datetime(2026, 9, 12, 12, tzinfo=UTC)


def usuario(*grants, ativa=True):
    return Usuario("Granular sintetico", "VIEWER", "teste:granular",
                   politica=Politica(1, ativa, grants))


def concessao(id, perfil=Perfil.LEITOR_CATALOGO, *, banco=None, fonte=None, ambiente=None, **kwargs):
    if banco is not None:
        escopo = Escopo(TipoEscopo.BANCO, recurso_banco_id=banco)
    elif fonte is not None:
        escopo = Escopo(TipoEscopo.FONTE, fonte_id=fonte)
    elif ambiente is not None:
        escopo = Escopo(TipoEscopo.AMBIENTE, ambiente=ambiente)
    else:
        escopo = Escopo(TipoEscopo.GLOBAL)
    return Atribuicao(id, perfil, escopo, **kwargs)


@pytest.fixture
def geracoes(banco_da_suite):
    # Escrita administrativa apenas para arranjo do banco descartavel do conftest.
    # Todas as consultas/assertions de autorizacao usam govweb.db (GOVWEB).
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        fontes = []
        for ambiente in ("HMG", "PRD"):
            nome = "acl-banco-" + uuid4().hex
            fontes.append(int(cur.execute(
                "INSERT ctrl.Fonte(TipoFonte,Hospedagem,NomeFonte,NomeServidor,Ambiente,EstaAtiva) "
                "OUTPUT INSERTED.FonteId VALUES('SQLSERVER','VM',?,?,?,0)",
                nome, nome + ".invalid", ambiente,
            ).fetchval()))
        a, b = fontes
        for fonte in fontes:
            cur.execute("INSERT cat.RecursoBancoFonte(FonteId,OrigemLogica,UltimaExecucaoId) "
                        "VALUES(?,?,2)", fonte, f"sql-sintetico-{fonte}")

        def recurso(fonte, nome, banco_origem, *, encerrado=False, grande=False):
            prefixo = ""
            id_grande = None
            if grande:
                id_grande = max(2147483648, 1 + int(cur.execute(
                    "SELECT COALESCE(MAX(RecursoBancoId),0) FROM cat.RecursoBanco",
                ).fetchval()))
                cur.execute("SET IDENTITY_INSERT cat.RecursoBanco ON")
                prefixo = "RecursoBancoId,"
            guids = (str(uuid4()), str(uuid4()))
            try:
                params = ([id_grande] if grande else []) + [
                    fonte, f"sql-sintetico-{fonte}", *guids, banco_origem, nome,
                ]
                id = int(cur.execute(
                    f"INSERT cat.RecursoBanco({prefixo}FonteId,OrigemLogica,GuidBancoFisico,"
                    "GuidRecoveryFork,BancoIdOrigem,NomeBanco,PrimeiraExecucaoId,UltimaExecucaoId) "
                    f"OUTPUT INSERTED.RecursoBancoId VALUES({','.join('?' for _ in params)},1,2)",
                    *params,
                ).fetchval())
            finally:
                if grande:
                    cur.execute("SET IDENTITY_INSERT cat.RecursoBanco OFF")
            if encerrado:
                cur.execute("UPDATE cat.RecursoBanco SET EncerradoEm=SYSUTCDATETIME(),"
                            "ExecucaoEncerramentoId=2,MotivoEncerramento='IDENTIDADE_ALTERADA' "
                            "WHERE RecursoBancoId=?", id)
            return SimpleNamespace(id=id, fonte=fonte, nome=nome, origem=banco_origem, guids=guids)

        def observacao(r, execucao, *, situacao="COMPROVADA"):
            cur.execute(
                "INSERT cat.RecursoBancoObservacao(ExecucaoId,FonteId,NomeBanco,RecursoBancoId,"
                "SituacaoIdentidade,OrigemLogica,GuidBancoFisico,GuidRecoveryFork,BancoIdOrigem) "
                "VALUES(?,?,?,?,?,?,?,?,?)", execucao, r.fonte, r.nome,
                r.id if situacao == "COMPROVADA" else None, situacao,
                f"sql-sintetico-{r.fonte}", *r.guids, r.origem,
            )

        antigo = recurso(a, "Alfa", 5, encerrado=True)
        atual = recurso(a, "Alfa", 5, grande=True)
        irmao = recurso(a, "Beta", 6)
        suspenso = recurso(a, "Gama", 7)
        outra = recurso(b, "Alfa", 5)
        for r in (antigo, suspenso):
            observacao(r, 1)
        for r in (atual, irmao, outra):
            observacao(r, 2)
        observacao(suspenso, 2, situacao="GUID_AMBIGUO")
    return SimpleNamespace(a=a, b=b, antigo=antigo.id, atual=atual.id, irmao=irmao.id,
                           suspenso=suspenso.id, outra=outra.id)


def fatos(g):
    # Inclui combinacoes deliberadamente falsas para verificar correlacao
    # simultanea de FonteId e RecursoBancoId, alem de observacoes sem prova.
    return [
        (0, g.a, g.antigo, "Alfa"),
        (1, g.a, g.atual, "Alfa"),
        (2, g.a, g.irmao, "Beta"),
        (3, g.a, None, "Sem evidencia"),
        (4, g.a, None, "Ambiguo"),
        (5, g.b, g.outra, "Alfa"),
        (6, g.b, g.atual, "Par falso A"),
        (7, g.a, g.outra, "Par falso B"),
        (8, g.a, g.suspenso, "Gama"),
    ]


def consultar(cur, u, linhas, *, historico=False, exportar=False, acao=Acao.CATALOGO_LER,
              offset=0, tamanho=50):
    construir = acesso.predicado_exportacao_banco if exportar else acesso.predicado_banco
    predicado, params_acl = construir(
        u, acao, "d.FonteId", "d.RecursoBancoId", historico=historico, agora=AGORA,
    )
    tupla = "(CAST(? AS INT),CAST(? AS INT),CAST(? AS BIGINT),CAST(? AS NVARCHAR(128)))"
    cte = ("WITH dados AS (SELECT * FROM (VALUES " + ",".join(tupla for _ in linhas)
           + ") AS v(Ordem,FonteId,RecursoBancoId,NomeBanco)) ")
    params = [x for linha in linhas for x in linha] + params_acl
    where = f" FROM dados AS d WHERE ({predicado})"
    total = int(cur.execute(cte + "SELECT COUNT_BIG(*)" + where, *params).fetchval())
    rows = cur.execute(
        cte + "SELECT d.Ordem,d.FonteId,d.RecursoBancoId,d.NomeBanco" + where
        + " ORDER BY d.Ordem OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
        *params, offset, tamanho,
    ).fetchall()
    return total, [tuple(row) for row in rows]


def consultar_fontes(cur, u, g, *, acao=Acao.CATALOGO_LER):
    predicado, params = acesso.predicado_fonte(u, acao, "f.FonteId", agora=AGORA)
    return [int(row[0]) for row in cur.execute(
        f"SELECT f.FonteId FROM ctrl.Fonte f WHERE ({predicado}) "
        "AND f.FonteId IN (?,?) ORDER BY f.FonteId", *params, g.a, g.b,
    ).fetchall()]


def test_views_e_predicado_historico_usam_principal_restrito(geracoes):
    g = geracoes
    with leitura_snapshot() as cur:
        login, sysadmin, owner, pode_inserir = cur.execute(
            "SELECT ORIGINAL_LOGIN(),IS_SRVROLEMEMBER('sysadmin'),IS_MEMBER('db_owner'),"
            "HAS_PERMS_BY_NAME('cat.RecursoBanco','OBJECT','INSERT')",
        ).fetchone()
        assert login == conftest.GOVWEB_LOGIN
        assert sysadmin == 0 and owner == 0 and pode_inserir == 0
        assert cur.execute("SELECT COUNT(*) FROM pub.vRecursoBancoAtual WHERE FonteId IN (?,?)",
                           g.a, g.b).fetchval() == 3
        assert cur.execute("SELECT COUNT(*) FROM pub.vRecursoBancoGeracao WHERE FonteId IN (?,?)",
                           g.a, g.b).fetchval() == 5
        assert consultar(cur, usuario(concessao(1, banco=g.antigo)), fatos(g),
                         historico=True)[0] == 1
        assert cur.execute("SELECT COUNT(*) FROM web.AtribuicaoAcesso WHERE TipoEscopo='BANCO'").fetchval() == 0


def test_predicado_filtra_antes_de_total_e_pagina_e_preserva_bigint(geracoes):
    g = geracoes
    assert g.atual > 2147483647
    u = usuario(concessao(1, banco=g.atual), concessao(2, banco=g.irmao))
    with leitura_snapshot() as cur:
        assert consultar(cur, u, fatos(g), tamanho=1) == (2, [fatos(g)[1]])
        assert consultar(cur, u, fatos(g), tamanho=1, offset=1) == (2, [fatos(g)[2]])
        assert consultar(cur, u, fatos(g), tamanho=1, offset=2) == (2, [])
        assert consultar_fontes(cur, u, g) == []


@pytest.mark.parametrize("historico", [False, True])
def test_banco_nao_abre_fonte_irmao_homonimo_ou_par_de_outro_servidor(geracoes, historico):
    g = geracoes
    with leitura_snapshot() as cur:
        assert consultar(cur, usuario(concessao(1, banco=g.atual)), fatos(g),
                         historico=historico) == (1, [fatos(g)[1]])
        assert consultar(cur, usuario(concessao(1, banco=g.outra)), fatos(g),
                         historico=historico) == (1, [fatos(g)[5]])


def test_recriacao_nao_transfere_grant_e_historico_conserva_geracao(geracoes):
    g = geracoes
    antiga = usuario(concessao(1, banco=g.antigo))
    nova = usuario(concessao(1, banco=g.atual))
    with leitura_snapshot() as cur:
        assert consultar(cur, antiga, fatos(g)) == (0, [])
        assert consultar(cur, antiga, fatos(g), historico=True) == (1, [fatos(g)[0]])
        assert consultar(cur, nova, fatos(g), historico=True) == (1, [fatos(g)[1]])


def test_ambiguidade_atual_nao_apaga_historico_comprovado(geracoes):
    g = geracoes
    u = usuario(concessao(1, banco=g.suspenso))
    with leitura_snapshot() as cur:
        assert consultar(cur, u, fatos(g)) == (0, [])
        assert consultar(cur, u, fatos(g), historico=True) == (1, [fatos(g)[8]])
        assert consultar(cur, u, [(9, g.a, None, "Gama")], historico=True) == (0, [])


@pytest.mark.parametrize("escopo", ["FONTE", "AMBIENTE", "GLOBAL"])
def test_grant_amplo_preserva_observacoes_sem_identidade_granular(geracoes, escopo):
    g = geracoes
    alvo = {"fonte": g.a} if escopo == "FONTE" else {"ambiente": "HMG"} if escopo == "AMBIENTE" else {}
    linhas = [(0, g.a, None, "Sem prova A"), (1, g.b, None, "Sem prova B")]
    esperado = linhas if escopo == "GLOBAL" else linhas[:1]
    with leitura_snapshot() as cur:
        assert consultar(cur, usuario(concessao(1, **alvo)), linhas) == (len(esperado), esperado)


@pytest.mark.parametrize("leitura,exportacao,esperados", [
    ("atual", "irmao", []),
    ("atual", "atual", [1]),
    ("atual", "fonte", [1]),
    ("fonte", "atual", [1]),
    ("ambiente", "atual", [1]),
    ("atual", "outra", []),
    ("antigo", "atual", []),
])
def test_exportacao_e_intersecao_da_mesma_geracao(geracoes, leitura, exportacao, esperados):
    g = geracoes
    def alvo(nome):
        return {"fonte": g.a} if nome == "fonte" else {"ambiente": "HMG"} if nome == "ambiente" else {"banco": getattr(g, nome)}
    u = usuario(concessao(1, **alvo(leitura)), concessao(2, Perfil.EXPORTADOR, **alvo(exportacao)))
    with leitura_snapshot() as cur:
        total, linhas = consultar(cur, u, fatos(g), exportar=True)
    assert total == len(esperados)
    assert [linha[0] for linha in linhas] == esperados


@pytest.mark.parametrize("mudanca", [
    {"valida_ate": AGORA},
    {"valida_ate": AGORA - timedelta(seconds=1)},
    {"invalidada_em": AGORA - timedelta(seconds=1)},
])
@pytest.mark.parametrize("amplo", [False, True])
def test_grant_expirado_ou_invalidado_nao_autoriza_sql(geracoes, mudanca, amplo):
    g = geracoes
    alvo = {"fonte": g.a} if amplo else {"banco": g.atual}
    u = usuario(concessao(1, **alvo, **mudanca))
    with leitura_snapshot() as cur:
        assert consultar(cur, u, fatos(g), historico=True) == (0, [])
        assert consultar_fontes(cur, u, g) == []


def test_pessoa_inativa_nega_tambem_grant_global(geracoes):
    g = geracoes
    u = usuario(concessao(1), ativa=False)
    with leitura_snapshot() as cur:
        assert consultar(cur, u, fatos(g), historico=True) == (0, [])
        assert consultar_fontes(cur, u, g) == []


def test_limite_contextual_de_fonte_e_banco_nao_acompanha_mudanca_para_prd(geracoes):
    g = geracoes
    fonte = usuario(concessao(1, fonte=g.a, ambiente_limite="hmg"))
    banco = usuario(concessao(1, banco=g.atual, ambiente_limite="hmg"))
    direta = usuario(concessao(1, fonte=g.a))
    with transacao() as cur:
        assert consultar_fontes(cur, fonte, g) == [g.a]
        assert consultar(cur, banco, fatos(g))[0] == 1
        cur.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?", g.a)
        assert consultar_fontes(cur, fonte, g) == []
        assert consultar(cur, fonte, fatos(g), historico=True) == (0, [])
        assert consultar(cur, banco, fatos(g), historico=True) == (0, [])
        assert consultar_fontes(cur, direta, g) == [g.a]


def test_grant_invalidado_nao_reaparece_ao_voltar_ao_ambiente(geracoes):
    g = geracoes
    invalida = concessao(1, fonte=g.a, ambiente_limite="HMG", invalidada_em=AGORA)
    with transacao() as cur:
        cur.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?", g.a)
        assert consultar_fontes(cur, usuario(invalida), g) == []
        cur.execute("UPDATE ctrl.Fonte SET Ambiente='HMG' WHERE FonteId=?", g.a)
        assert consultar_fontes(cur, usuario(invalida), g) == []
        # Uma atribuicao independente e valida continua aplicavel.
        assert consultar_fontes(cur, usuario(invalida, concessao(2, fonte=g.a)), g) == [g.a]


def test_admin_escopo_hmg_mais_leitor_prd_nao_amplia_administracao(geracoes):
    g = geracoes
    admin = concessao(
        1, Perfil.ADMIN_ESCOPO, fonte=g.a, ambiente_limite="HMG",
        delegacao=LimitesDelegacao({Perfil.LEITOR_CATALOGO}, True),
    )
    u = usuario(admin, concessao(2, ambiente="PRD"))
    with leitura_snapshot() as cur:
        assert consultar_fontes(cur, u, g, acao=Acao.PERMISSOES_GERIR) == [g.a]
        assert consultar_fontes(cur, u, g) == [g.b]
        assert consultar(cur, u, [(0, g.a, g.atual, "A"), (1, g.b, g.outra, "B")],
                         acao=Acao.PERMISSOES_GERIR) == (1, [(0, g.a, g.atual, "A")])


@pytest.mark.parametrize("acao", ["catalogo.inexistente", Acao.ADMIN_SSO, Acao.OPERACAO_COLETAR])
def test_acao_incompativel_com_banco_nega_mesmo_administrador_global(geracoes, acao):
    g = geracoes
    u = usuario(concessao(1, Perfil.ADMINISTRADOR))
    with leitura_snapshot() as cur:
        assert consultar(cur, u, fatos(g), acao=acao) == (0, [])
        assert consultar(cur, u, fatos(g), acao=acao, exportar=True) == (0, [])


@pytest.mark.parametrize("coluna", [
    "FonteId", "d.FonteId;SELECT", "d.FonteId OR 1=1",
    "__farol_acl_fonte.FonteId", "__FAROL_ACL_BANCO.RecursoBancoId",
    "__farol_acl_grant.banco",
])
def test_aliases_reservados_ou_expressao_nao_viram_correlacao_tautologica(coluna):
    u = usuario(concessao(1, banco=1))
    for construir in (acesso.predicado_banco, acesso.predicado_exportacao_banco):
        with pytest.raises(ValueError):
            construir(u, Acao.CATALOGO_LER, coluna, "d.RecursoBancoId", agora=AGORA)
        with pytest.raises(ValueError):
            construir(u, Acao.CATALOGO_LER, "d.FonteId", coluna, agora=AGORA)
    with pytest.raises(ValueError):
        acesso.predicado_fonte(u, Acao.CATALOGO_LER, coluna, agora=AGORA)


@pytest.mark.parametrize("historico", ["true", 1, None])
def test_modo_historico_exige_booleano_explicito(historico):
    u = usuario(concessao(1, banco=1))
    with pytest.raises(ValueError):
        acesso.predicado_banco(u, Acao.CATALOGO_LER, "d.FonteId", "d.RecursoBancoId",
                              historico=historico, agora=AGORA)
    with pytest.raises(ValueError):
        acesso.resolver_banco(u, Acao.CATALOGO_LER, 1, historico=historico, agora=AGORA)


def test_resolver_banco_confere_pais_reais_e_distingue_acao_negada(geracoes):
    g = geracoes
    u = usuario(concessao(1, banco=g.atual))
    with leitura_snapshot() as cur:
        recurso = acesso.resolver_banco(u, Acao.CATALOGO_LER, g.atual, cur=cur, agora=AGORA)
        assert recurso.tipo == TipoEscopo.BANCO
        assert (recurso.fonte_id, recurso.ambiente, recurso.recurso_banco_id) == (g.a, "HMG", g.atual)
        for oculto in (g.irmao, g.outra, g.antigo, g.suspenso, 9007199254740991):
            with pytest.raises(HTTPException) as erro:
                acesso.resolver_banco(u, Acao.CATALOGO_LER, oculto, cur=cur, agora=AGORA)
            assert erro.value.status_code == 404
        with pytest.raises(HTTPException) as erro:
            acesso.resolver_banco(u, Acao.PRIVACIDADE_CURAR, g.atual, cur=cur, agora=AGORA)
        assert erro.value.status_code == 403
    assert acesso.resolver_banco(u, Acao.CATALOGO_LER, g.atual, agora=AGORA) == recurso


def test_resolver_historico_nao_reativa_geracao_atual_nem_ignora_invalidacao(geracoes):
    g = geracoes
    grant = concessao(1, banco=g.antigo)
    with leitura_snapshot() as cur:
        antigo = acesso.resolver_banco(usuario(grant), Acao.CATALOGO_LER, g.antigo,
                                      cur=cur, historico=True, agora=AGORA)
        assert antigo.recurso_banco_id == g.antigo
        for historico in (False, True):
            with pytest.raises(HTTPException) as erro:
                acesso.resolver_banco(usuario(replace(grant, invalidada_em=AGORA)),
                                      Acao.CATALOGO_LER, g.antigo,
                                      cur=cur, historico=historico, agora=AGORA)
            assert erro.value.status_code == 404


def test_predicado_composto_respeita_filtro_externo_sem_parenteses_do_chamador(geracoes):
    g = geracoes
    u = usuario(concessao(1, fonte=g.b), concessao(2, banco=g.atual))
    predicado, params = acesso.predicado_banco(
        u, Acao.CATALOGO_LER, "d.FonteId", "d.RecursoBancoId", agora=AGORA,
    )
    origem = (" FROM (VALUES(CAST(? AS INT),CAST(? AS BIGINT))) "
              "AS d(FonteId,RecursoBancoId) WHERE ")
    with leitura_snapshot() as cur:
        assert cur.execute("SELECT COUNT(*)" + origem + "1=0 AND " + predicado,
                           g.a, g.atual, *params).fetchval() == 0
        assert cur.execute("SELECT COUNT(*)" + origem + "1=1 AND " + predicado,
                           g.a, g.atual, *params).fetchval() == 1
