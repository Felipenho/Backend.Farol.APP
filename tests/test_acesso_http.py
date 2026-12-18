"""ACL03: predicados SQL e detalhes por identidade; DB descartavel da suite."""
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from govweb import acesso_http as acesso
from govweb import acesso_repositorio as repo
from govweb.autorizacao import Acao, Atribuicao, Escopo, Perfil, Politica, Recurso, TipoEscopo
from govweb.db import leitura_snapshot, transacao
from govweb.identidade import Usuario
from govweb.identidade_repositorio import registrar_identidade_verificada

AGORA = datetime(2026, 9, 9, 15, 0, tzinfo=UTC)


def _usuario(politica):
    return SimpleNamespace(politica=politica, papel="VIEWER", sujeito_id="teste:acl")


def _grant(identificador, perfil=Perfil.LEITOR_CATALOGO, *,
           ambiente=None, fonte_id=None, valida_ate=None):
    if ambiente is not None:
        escopo = Escopo(TipoEscopo.AMBIENTE, ambiente=ambiente)
    elif fonte_id is not None:
        escopo = Escopo(TipoEscopo.FONTE, fonte_id=fonte_id)
    else:
        escopo = Escopo(TipoEscopo.GLOBAL)
    return Atribuicao(identificador, perfil, escopo, valida_ate=valida_ate)


def _ator():
    with leitura_snapshot() as cur:
        revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
    return {
        "ator": Usuario("Teste ACL SQL", "ADMIN", "dev:acl-sql"),
        "revisao_esperada": revisao,
    }


def _pessoa():
    return registrar_identidade_verificada("https://acl-http.invalid/" + uuid4().hex, "pessoa")


def _usuario_da_pessoa(pessoa):
    return _usuario(acesso.politica_de_snapshot(repo.carregar_politica(pessoa)))


@pytest.fixture
def fontes_acl():
    prefixo = "acl-" + uuid4().hex + "-"
    fontes = []
    with transacao() as cur:
        for nome, ambiente in (("a", "PRD"), ("b", "HMG"), ("c", "PRD"), ("d", "HMG")):
            fonte_id = int(cur.execute(
                "INSERT INTO ctrl.Fonte(TipoFonte,Hospedagem,NomeFonte,NomeServidor,Ambiente,EstaAtiva) "
                "OUTPUT INSERTED.FonteId VALUES('SQLSERVER','VM',?,?,?,0)",
                prefixo + nome, prefixo + nome + ".invalid,1433", ambiente,
            ).fetchval())
            fontes.append((fonte_id, prefixo + nome, ambiente))
    return prefixo, fontes


def _consulta(cur, usuario, prefixo, *, acao=Acao.CATALOGO_LER, offset=0, exportar=False):
    construtor = acesso.predicado_exportacao if exportar else acesso.predicado_fonte
    predicado, valores = construtor(usuario, acao, "f.FonteId")
    base = f"FROM ctrl.Fonte AS f WHERE ({predicado}) AND f.NomeFonte LIKE ?"
    total = int(cur.execute("SELECT COUNT_BIG(*) " + base, *valores, prefixo + "%").fetchval())
    linhas = cur.execute(
        "SELECT f.FonteId, f.NomeFonte " + base +
        " ORDER BY f.NomeFonte OFFSET ? ROWS FETCH NEXT 1 ROWS ONLY",
        *valores, prefixo + "%", offset,
    ).fetchall()
    return total, [(int(linha.FonteId), linha.NomeFonte) for linha in linhas]


def test_sql_contagem_ordenacao_paginacao_ocorrem_no_recorte(fontes_acl):
    prefixo, fontes = fontes_acl
    usuario = _usuario(Politica(1, True, (_grant(1, ambiente="HMG"),)))
    with leitura_snapshot() as cur:
        assert _consulta(cur, usuario, prefixo) == (2, [(fontes[1][0], fontes[1][1])])
        assert _consulta(cur, usuario, prefixo, offset=1) == (2, [(fontes[3][0], fontes[3][1])])
        assert _consulta(cur, usuario, prefixo, offset=2) == (2, [])
        # Acrescentar filtro escolhido so reduz o conjunto autorizado.
        predicado, valores = acesso.predicado_fonte(usuario, Acao.CATALOGO_LER, "f.FonteId")
        assert cur.execute(
            f"SELECT COUNT(*) FROM ctrl.Fonte f WHERE ({predicado}) AND f.FonteId=?",
            *valores, fontes[0][0],
        ).fetchval() == 0


def test_sql_acoes_e_escopos_nao_formam_produto_cartesiano(fontes_acl):
    prefixo, fontes = fontes_acl
    usuario = _usuario(Politica(1, True, (
        _grant(1, Perfil.OPERADOR_COLETAS, ambiente="HMG"),
        _grant(2, Perfil.LEITOR_CATALOGO, ambiente="PRD"),
    )))
    with leitura_snapshot() as cur:
        assert _consulta(cur, usuario, prefixo, acao=Acao.OPERACAO_COLETAR) == (
            2, [(fontes[1][0], fontes[1][1])],
        )
        assert _consulta(cur, usuario, prefixo) == (2, [(fontes[0][0], fontes[0][1])])
        assert _consulta(cur, usuario, prefixo, acao=Acao.ACESSOS_LER) == (0, [])


def test_sql_predicado_e_avaliador_concordam_depois_de_mover_fonte(fontes_acl):
    prefixo, fontes = fontes_acl
    hmg = _usuario(Politica(1, True, (_grant(1, ambiente="HMG"),)))
    direta = _usuario(Politica(1, True, (_grant(2, fonte_id=fontes[1][0]),)))
    with transacao() as cur:
        antes = acesso.resolver_fonte(hmg, Acao.CATALOGO_LER, fontes[1][0], cur=cur)
        assert antes.ambiente == "HMG"
        cur.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?", fontes[1][0])
        assert _consulta(cur, hmg, prefixo) == (1, [(fontes[3][0], fontes[3][1])])
        with pytest.raises(HTTPException) as erro:
            acesso.resolver_fonte(hmg, Acao.CATALOGO_LER, fontes[1][0], cur=cur)
        assert erro.value.status_code == 404
        depois = acesso.resolver_fonte(direta, Acao.CATALOGO_LER, fontes[1][0], cur=cur)
        assert depois.ambiente == "PRD"
        assert _consulta(cur, direta, prefixo) == (1, [(fontes[1][0], fontes[1][1])])


@pytest.mark.usefixtures("ancora_administrativa")
def test_sql_revogacao_do_repositorio_altera_predicado_sem_novo_login(fontes_acl):
    prefixo, fontes = fontes_acl
    pessoa = _pessoa()
    atribuicao = repo.criar_atribuicao(
        "LEITOR_CATALOGO", "FONTE", pessoa_id=pessoa, fonte_id=fontes[1][0], **_ator(),
    )
    antes = _usuario_da_pessoa(pessoa)
    with leitura_snapshot() as cur:
        assert _consulta(cur, antes, prefixo) == (1, [(fontes[1][0], fontes[1][1])])
    repo.revogar_atribuicao(atribuicao["AtribuicaoId"], **_ator())
    depois = _usuario_da_pessoa(pessoa)
    assert depois.politica.revisao > antes.politica.revisao
    with leitura_snapshot() as cur:
        assert _consulta(cur, depois, prefixo) == (0, [])


def test_sql_exportacao_exige_intersecao_no_mesmo_recurso(fontes_acl):
    prefixo, fontes = fontes_acl
    incompleta = _usuario(Politica(1, True, (
        _grant(1, ambiente="HMG"),
        _grant(2, Perfil.EXPORTADOR, ambiente="PRD"),
    )))
    completa = _usuario(Politica(2, True, (
        *incompleta.politica.atribuicoes,
        _grant(3, Perfil.EXPORTADOR, fonte_id=fontes[3][0]),
    )))
    with leitura_snapshot() as cur:
        assert _consulta(cur, incompleta, prefixo, exportar=True) == (0, [])
        assert _consulta(cur, completa, prefixo, exportar=True) == (1, [(fontes[3][0], fontes[3][1])])
        assert _consulta(cur, completa, prefixo, acao=Acao.PRIVACIDADE_LER, exportar=True) == (0, [])


def test_sql_openjson_com_mais_de_2100_atribuicoes(fontes_acl):
    prefixo, fontes = fontes_acl
    atribuicoes = tuple(_grant(i, fonte_id=100_000 + i) for i in range(1, 3001))
    usuario = _usuario(Politica(1, True, (
        *atribuicoes, _grant(4001, fonte_id=fontes[0][0]), _grant(4002, ambiente="HMG"),
    )))
    sql, valores = acesso.predicado_fonte(usuario, Acao.CATALOGO_LER, "f.FonteId")
    assert len(valores) == 2
    assert sql.count("?") == 2
    with leitura_snapshot() as cur:
        assert _consulta(cur, usuario, prefixo)[0] == 3


def test_sql_resolver_usa_id_e_mesmo_cursor_sem_enumerar_invisivel(fontes_acl):
    _, fontes = fontes_acl
    usuario = _usuario(Politica(1, True, (_grant(1, fonte_id=fontes[1][0]),)))
    with leitura_snapshot() as cur:
        recurso = acesso.resolver_fonte(usuario, Acao.CATALOGO_LER, fontes[1][0], cur=cur)
        assert recurso.fonte_id == fontes[1][0]
        assert recurso.ambiente == "HMG"
        for identificador in (fontes[0][0], 2_147_483_647):
            with pytest.raises(HTTPException) as erro:
                acesso.resolver_fonte(usuario, Acao.CATALOGO_LER, identificador, cur=cur)
            assert erro.value.status_code == 404
            assert erro.value.detail == "Recurso nao encontrado"
        with pytest.raises(HTTPException) as erro:
            acesso.resolver_fonte(usuario, Acao.OPERACAO_COLETAR, fontes[1][0], cur=cur)
        assert erro.value.status_code == 403


def test_adaptadora_congela_snapshot_e_converte_datetime2_utc():
    registro = {
        "AtribuicaoId": 1, "Perfil": "LEITOR_CATALOGO", "TipoEscopo": "AMBIENTE",
        "AmbienteSigla": "hmg", "GrupoId": 9, "ValidaAte": AGORA.replace(tzinfo=None),
    }
    snapshot = repo.SnapshotPolitica(5, True, [registro], [9])
    politica = acesso.politica_de_snapshot(snapshot)
    registro["AmbienteSigla"] = "PRD"
    snapshot.atribuicoes.clear()
    snapshot.grupos.clear()
    recurso = Recurso(TipoEscopo.FONTE, fonte_id=11, ambiente="HMG")
    assert politica.atribuicoes[0].origem == "grupo:9"
    assert politica.atribuicoes[0].valida_ate == AGORA
    assert politica.avaliar(Acao.CATALOGO_LER, recurso, agora=AGORA - timedelta(microseconds=1)).permitido
    assert not politica.avaliar(Acao.CATALOGO_LER, recurso, agora=AGORA).permitido
    with pytest.raises(ValueError):
        acesso.politica_de_snapshot({"revisao": 5})
    with pytest.raises(ValueError):
        acesso.politica_de_snapshot(repo.SnapshotPolitica(5, True, [{}], []))


@pytest.mark.parametrize("modo", ["oidc", "entra", "desconhecido", "", None])
def test_politica_ausente_nao_faz_fallback_fora_do_laboratorio(monkeypatch, modo):
    monkeypatch.setattr(acesso, "get_settings", lambda: SimpleNamespace(auth_mode=modo))
    usuario = _usuario(None)
    with pytest.raises(HTTPException) as erro:
        acesso.predicado_fonte(usuario, Acao.CATALOGO_LER, "f.FonteId")
    assert erro.value.status_code == 503
    with pytest.raises(HTTPException) as erro:
        acesso.exigir_recurso(usuario, Acao.CATALOGO_LER,
                              Recurso(TipoEscopo.FONTE, fonte_id=1, ambiente="HMG"))
    assert erro.value.status_code == 503


def test_dev_explicito_mantem_leitura_mas_nao_promove_viewer(monkeypatch):
    monkeypatch.setattr(acesso, "get_settings", lambda: SimpleNamespace(auth_mode="dev"))
    usuario = _usuario(None)
    recurso = Recurso(TipoEscopo.FONTE, fonte_id=1, ambiente="HMG")
    assert acesso.predicado_fonte(usuario, Acao.CATALOGO_LER, "f.FonteId") == ("1=1", [])
    assert acesso.exigir_recurso(usuario, Acao.CATALOGO_LER, recurso) == recurso
    with pytest.raises(HTTPException) as erro:
        acesso.exigir_recurso(usuario, Acao.OPERACAO_COLETAR, recurso)
    assert erro.value.status_code == 403
    usuario.papel = "OPERADOR"
    assert acesso.exigir_recurso(usuario, Acao.OPERACAO_COLETAR, recurso) == recurso
    with pytest.raises(HTTPException) as erro:
        acesso.exigir_recurso(usuario, Acao.ADMIN_PERMISSOES, Recurso(TipoEscopo.GLOBAL))
    assert erro.value.status_code == 403


def test_usuario_ausente_ou_politica_malformada_nunca_libera(monkeypatch):
    monkeypatch.setattr(acesso, "get_settings", lambda: SimpleNamespace(auth_mode="dev"))
    for usuario, status in ((None, 401), (_usuario({}), 503), (_usuario("ADMIN"), 503)):
        with pytest.raises(HTTPException) as erro:
            acesso.predicado_fonte(usuario, Acao.CATALOGO_LER, "f.FonteId")
        assert erro.value.status_code == status


@pytest.mark.parametrize("coluna", [
    "FonteId", "f.FonteId OR 1=1", "f.FonteId;SELECT 1", "[f].[FonteId]",
    "schema.f.FonteId", "f.FonteId --", "f.FonteId\n", " f.FonteId",
    "__farol_acl_fonte.FonteId", "__FAROL_ACL_FONTE.FonteId", None,
])
def test_identificador_sql_nao_pode_injetar_ou_ocultar_correlacao(coluna):
    usuario = _usuario(Politica(1, True, (_grant(1, Perfil.ADMINISTRADOR),)))
    with pytest.raises(ValueError):
        acesso.predicado_fonte(usuario, Acao.CATALOGO_LER, coluna)


def test_predicado_contexto_nao_deriva_de_exportacao_e_acao_invalida_nega():
    exportador = _usuario(Politica(1, True, (_grant(1, Perfil.EXPORTADOR),)))
    assert acesso.predicado_fonte(exportador, "fonte.ler", "f.FonteId") == ("1=0", [])
    administrador = _usuario(Politica(1, True, (_grant(1, Perfil.ADMINISTRADOR),)))
    assert acesso.predicado_fonte(administrador, "fonte.ler", "f.FonteId") == ("1=1", [])
    for acao in ("admin.novo", Acao.ADMIN_SSO, Acao.CREDENCIAL_USAR):
        assert acesso.predicado_fonte(administrador, acao, "f.FonteId") == ("1=0", [])
    assert acesso.predicado_exportacao(administrador, "fonte.ler", "f.FonteId") == ("1=0", [])


def test_inativo_e_expiracao_exata_zeram_predicado_inclusive_global():
    grant = _grant(1, Perfil.ADMINISTRADOR, valida_ate=AGORA)
    ativa = _usuario(Politica(1, True, (grant,)))
    inativa = _usuario(Politica(1, False, (_grant(2, Perfil.ADMINISTRADOR),)))
    assert acesso.predicado_fonte(
        ativa, Acao.CATALOGO_LER, "f.FonteId", agora=AGORA - timedelta(microseconds=1),
    ) == ("1=1", [])
    assert acesso.predicado_fonte(ativa, Acao.CATALOGO_LER, "f.FonteId", agora=AGORA) == ("1=0", [])
    assert acesso.predicado_fonte(inativa, Acao.CATALOGO_LER, "f.FonteId") == ("1=0", [])


def test_filtro_de_ambiente_nao_revela_cadastro_oculto():
    sem_acesso = _usuario(Politica(1, True, ()))
    with leitura_snapshot() as cur:
        assert acesso.resolver_ambiente_filtrado(cur, sem_acesso, "hmg") == "HMG"
        assert acesso.resolver_ambiente_filtrado(cur, sem_acesso, "NAO_EXISTE_ACL") == "NAO_EXISTE_ACL"
        with pytest.raises(HTTPException) as err:
            acesso.resolver_ambiente_filtrado(cur, sem_acesso, "a/b")
        assert err.value.status_code == 422


def test_referencia_exige_concessao_da_propria_area_em_algum_escopo():
    curador = _usuario(Politica(1, True, (_grant(1, Perfil.CURADOR_PRIVACIDADE, ambiente="HMG"),)))
    acesso.exigir_em_algum_escopo(curador, Acao.PRIVACIDADE_LER, agora=AGORA)
    with pytest.raises(HTTPException) as err:
        acesso.exigir_em_algum_escopo(curador, Acao.ADMIN_USUARIOS, agora=AGORA)
    assert err.value.status_code == 403
    expirada = _usuario(Politica(1, True, (
        _grant(1, Perfil.CURADOR_PRIVACIDADE, ambiente="HMG", valida_ate=AGORA),
    )))
    with pytest.raises(HTTPException):
        acesso.exigir_em_algum_escopo(expirada, Acao.PRIVACIDADE_LER, agora=AGORA)


def test_escrita_rejeita_snapshot_obsoleto_antes_de_travar_fonte():
    with transacao() as cur:
        revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
        obsoleta = _usuario(Politica(revisao + 1, True, (_grant(1, Perfil.ADMINISTRADOR),)))
        with pytest.raises(HTTPException) as err:
            acesso.travar_politica_escrita(obsoleta, cur)
        assert err.value.status_code == 409


@pytest.mark.parametrize("alvo", ["politica", "fonte"])
def test_autorizacao_transacional_impede_revogacao_ou_mudanca_antes_commit(fontes_acl, alvo):
    import time
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import closing

    from conftest import TEST_DB, _connect

    _, fontes = fontes_acl
    with closing(_connect(TEST_DB)) as observador:
        revisao = int(observador.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
        usuario = _usuario(Politica(revisao, True, (_grant(1, Perfil.CURADOR_PRIVACIDADE, ambiente="HMG"),)))

        def alterar():
            with closing(_connect(TEST_DB)) as conn:
                if alvo == "politica":
                    conn.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
                else:
                    conn.execute("UPDATE ctrl.Fonte SET Ambiente='PRD' WHERE FonteId=?", fontes[1][0])

        with ThreadPoolExecutor(max_workers=1) as pool:
            with transacao() as cur:
                acesso.travar_politica_escrita(usuario, cur)
                acesso.resolver_fonte(usuario, Acao.PRIVACIDADE_CURAR, fontes[1][0], cur=cur, bloquear=True)
                bloqueador = int(cur.execute("SELECT @@SPID").fetchval())
                future = pool.submit(alterar)
                limite = time.monotonic() + 8
                bloqueado = False
                while time.monotonic() < limite:
                    bloqueado = observador.execute(
                        "SELECT TOP(1) 1 FROM sys.dm_exec_requests "
                        "WHERE blocking_session_id=? AND database_id=DB_ID() AND wait_type LIKE 'LCK_M_%'",
                        bloqueador,
                    ).fetchval() == 1
                    if bloqueado or future.done():
                        break
                    time.sleep(0.02)
                assert bloqueado, "A alteracao concorrente deveria aguardar o commit da escrita autorizada"
            future.result(timeout=10)
