"""ACL aditiva: banco real descartavel, CAS, auditoria e escopos tipados."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from uuid import uuid4

import conftest
import pyodbc
import pytest

from govweb import acesso_repositorio as repo
from govweb import auditoria
from govweb.db import cursor, transacao
from govweb.identidade import Usuario
from govweb.identidade_repositorio import registrar_identidade_verificada

pytestmark = pytest.mark.usefixtures("ancora_administrativa")


def _pessoa():
    return registrar_identidade_verificada("https://acl.exemplo.invalid/" + uuid4().hex, "pessoa")


def _revisao():
    with cursor() as cur:
        return int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())


def _args(revisao=None):
    return {
        "ator": Usuario("Administrador de teste", "ADMIN", "dev:acl-teste"),
        "revisao_esperada": _revisao() if revisao is None else revisao,
        "correlacao_id": "acl-" + uuid4().hex,
    }


def test_ddl_reaplicavel_e_sem_conversao_de_papel_jit():
    from conftest import SQL_DIR, _batches, _connect, _script_teste

    with _connect("master") as conn:
        cur = conn.cursor()
        for _ in range(2):
            for lote in _batches(_script_teste("25-identidade-acesso.sql")):
                cur.execute(lote)
                while cur.nextset():
                    pass
    assert (SQL_DIR / "25-identidade-acesso.sql").is_file()
    pessoa = _pessoa()
    snapshot = repo.carregar_politica(pessoa)
    assert snapshot.pessoa_ativa and snapshot.atribuicoes == []
    assert not repo.carregar_politica(str(uuid4())).pessoa_ativa


def test_perfil_e_escopo_continuam_pareados_e_revogacao_e_imediata():
    pessoa = _pessoa()
    operacao = repo.criar_atribuicao(
        "OPERADOR_COLETAS", "AMBIENTE", pessoa_id=pessoa, ambiente_sigla="HMG", **_args(),
    )
    leitura = repo.criar_atribuicao(
        "LEITOR_CATALOGO", "AMBIENTE", pessoa_id=pessoa, ambiente_sigla="PRD", **_args(),
    )
    snapshot = repo.carregar_politica(pessoa)
    assert {(a["Perfil"], a["AmbienteSigla"]) for a in snapshot.atribuicoes} == {
        ("OPERADOR_COLETAS", "HMG"), ("LEITOR_CATALOGO", "PRD"),
    }
    repo.revogar_atribuicao(operacao["AtribuicaoId"], **_args())
    atualizado = repo.carregar_politica(pessoa)
    assert atualizado.revisao > snapshot.revisao
    assert [a["AtribuicaoId"] for a in atualizado.atribuicoes] == [leitura["AtribuicaoId"]]


@pytest.mark.parametrize(("perfil", "escopo", "alvos"), [
    ("ADMINISTRADOR", "AMBIENTE", {"ambiente_sigla": "HMG"}),
    ("USUARIO_CREDENCIAL", "GLOBAL", {}),
    ("LEITOR_CATALOGO", "FONTE", {}),
    ("LEITOR_CATALOGO", "GLOBAL", {"ambiente_sigla": "HMG"}),
    ("LEITOR_CATALOGO ", "GLOBAL", {}),
    ("leitor_catalogo", "GLOBAL", {}),
    ("LEITOR_CATALOGO", "BANCO", {}),
    ("LEITOR_CATALOGO", "AMBIENTE", {"ambiente_sigla": "INEXISTENTE"}),
])
def test_sql_recusa_perfil_escopo_invalido_sem_mudar_revisao(perfil, escopo, alvos):
    pessoa = _pessoa()
    revisao = _revisao()
    erro = repo.RecursoAcessoInexistenteError if alvos.get("ambiente_sigla") == "INEXISTENTE" else ValueError
    with pytest.raises(erro):
        repo.criar_atribuicao(perfil, escopo, pessoa_id=pessoa, **alvos, **_args(revisao))
    # A validacao antecipada do repositorio nao substitui as invariantes SQL.
    with pytest.raises(pyodbc.Error):
        with transacao() as cur:
            cur.execute("INSERT web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo,AmbienteSigla,FonteId) "
                        "VALUES(?,?,?,?,?)", pessoa, perfil, escopo,
                        alvos.get("ambiente_sigla"), alvos.get("fonte_id"))
    assert _revisao() == revisao
    assert repo.carregar_politica(pessoa).atribuicoes == []


def test_concorrencia_mesma_revisao_apenas_uma_escrita():
    revisao = _revisao()

    def criar(i):
        try:
            return repo.criar_grupo(f"concorrente-{i}-{uuid4().hex}", **_args(revisao))
        except repo.ConflitoPoliticaError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        resultados = list(pool.map(criar, range(2)))
    assert sum(r is not None for r in resultados) == 1
    assert _revisao() == revisao + 1


def test_falha_auditoria_desfaz_concessao_e_revisao(monkeypatch):
    pessoa = _pessoa()
    revisao = _revisao()

    def falhar(*args, **kwargs):
        raise RuntimeError("Falha de auditoria exercitada")

    monkeypatch.setattr(auditoria, "registrar", falhar)
    with pytest.raises(RuntimeError, match="Falha de auditoria"):
        repo.criar_atribuicao("LEITOR_CATALOGO", "GLOBAL", pessoa_id=pessoa, **_args(revisao))
    assert _revisao() == revisao
    assert repo.carregar_politica(pessoa).atribuicoes == []


def test_grupo_local_ativo_e_pessoa_desativada():
    pessoa = _pessoa()
    grupo = repo.criar_grupo("Equipe de teste", **_args())["GrupoId"]
    repo.criar_atribuicao("ANALISTA_ACESSOS", "GLOBAL", grupo_id=grupo, **_args())
    assert repo.carregar_politica(pessoa).atribuicoes == []
    repo.mudar_membro(grupo, pessoa, True, **_args())
    assert len(repo.carregar_politica(pessoa).atribuicoes) == 1
    repo.mudar_estado_grupo(grupo, False, **_args())
    assert repo.carregar_politica(pessoa).atribuicoes == []
    repo.mudar_estado_grupo(grupo, True, **_args())
    with pytest.raises(PermissionError):
        repo.mudar_estado_pessoa(pessoa, False, **_args())
    # Arranjo de pessoa inativa sem usar concessao administrativa de runtime.
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE web.Pessoa SET Ativa=0 WHERE PessoaId=?", pessoa)
    assert not repo.carregar_politica(pessoa).pessoa_ativa
    assert repo.carregar_politica(pessoa).atribuicoes == []


def test_vinculo_oidc_exato_sem_membro_persistente_e_revisao_obsoleta():
    pessoa = _pessoa()
    issuer = "https://grupos.exemplo.invalid/" + uuid4().hex
    grupo = repo.criar_grupo("Grupo do diretorio", **_args())["GrupoId"]
    repo.criar_atribuicao("LEITOR_CATALOGO", "GLOBAL", grupo_id=grupo, **_args())
    repo.vincular_grupo_oidc(grupo, issuer, "groups", "ID-exato", **_args())
    revisao, grupos = repo.grupos_por_claims_verificados(issuer, {"groups": ["ID-exato"]})
    assert grupos == (grupo,)
    assert len(repo.carregar_politica(pessoa, grupos, revisao_grupos_oidc=revisao).atribuicoes) == 1
    assert repo.carregar_politica(pessoa).atribuicoes == []
    for claims in ({"groups": ["id-exato"]}, {"groups": ["ID-exato "]},
                   {"groups": "ID-exato"}, {"groups": ["ID-exato", 1]},
                   {"groups": ["ID-exato"], "hasgroups": True},
                   {"groups": ["ID-exato"], "_claim_names": {"groups": "src1"}},
                   {"roles": ["admin"]}):
        assert repo.grupos_por_claims_verificados(issuer, claims)[1] == ()
    assert repo.grupos_por_claims_verificados(issuer + "/", {"groups": ["ID-exato"]})[1] == ()
    repo.vincular_grupo_oidc(grupo, issuer, "roles", "leitor", **_args())
    assert repo.grupos_por_claims_verificados(issuer, {"roles": ["leitor"]})[1] == (grupo,)
    assert repo.grupos_por_claims_verificados(issuer, {
        "roles": ["leitor"], "_claim_names": {"roles": "src1"},
    })[1] == ()
    assert repo.grupos_por_claims_verificados(issuer, {
        "roles": ["leitor"], "_claim_names": "malformado",
    })[1] == ()
    repo.vincular_grupo_oidc(grupo, issuer, "groups", "ID-exato", ativo=False, **_args())
    with pytest.raises(repo.ConflitoPoliticaError):
        repo.carregar_politica(pessoa, grupos, revisao_grupos_oidc=revisao)
    assert repo.grupos_por_claims_verificados(issuer, {"groups": ["ID-exato"]})[1] == ()


def test_atribuicao_expirada_nao_e_carregada_e_valida_ate_exige_fuso():
    pessoa = _pessoa()
    with transacao() as cur:
        cur.execute(
            "INSERT INTO web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo,CriadaEm,ValidaAte) "
            "VALUES(?,'LEITOR_CATALOGO','GLOBAL',DATEADD(DAY,-2,SYSUTCDATETIME()),"
            "DATEADD(DAY,-1,SYSUTCDATETIME()))", pessoa,
        )
    assert repo.carregar_politica(pessoa).atribuicoes == []
    with pytest.raises(ValueError, match="fuso"):
        repo.criar_atribuicao(
            "LEITOR_CATALOGO", "GLOBAL", pessoa_id=pessoa, valida_ate=datetime(2030, 1, 1), **_args(),
        )


def test_runtime_nao_reassocia_identidade_nem_modifica_concessao():
    pessoa = _pessoa()
    atribuicao = repo.criar_atribuicao("LEITOR_CATALOGO", "GLOBAL", pessoa_id=pessoa, **_args())
    with pytest.raises(pyodbc.Error), transacao() as cur:
        cur.execute("UPDATE web.IdentidadeExterna SET Subject='outro' WHERE PessoaId=?", pessoa)
    with pytest.raises(pyodbc.Error), transacao() as cur:
        cur.execute("UPDATE web.AtribuicaoAcesso SET Perfil='ADMINISTRADOR' WHERE AtribuicaoId=?",
                    atribuicao["AtribuicaoId"])


def test_fonte_e_credencial_recebem_alvos_proprios_e_segredo_permanece_negado():
    pessoa = _pessoa()
    with transacao() as cur:
        fonte_id = int(cur.execute("SELECT TOP(1) FonteId FROM ctrl.Fonte").fetchval())
        credencial_id = int(cur.execute(
            "INSERT INTO ctrl.Credencial(NomeCredencial,TipoAutenticacao,OrigemSegredo) "
            "OUTPUT INSERTED.CredencialId VALUES(?,'IDENTIDADE_FEDERADA','NENHUM')",
            "credencial-acl-" + uuid4().hex,
        ).fetchval())
    repo.criar_atribuicao("GESTOR_FONTES", "FONTE", pessoa_id=pessoa, fonte_id=fonte_id, **_args())
    repo.criar_atribuicao("USUARIO_CREDENCIAL", "CREDENCIAL", pessoa_id=pessoa,
                         credencial_id=credencial_id, **_args())
    snapshot = repo.carregar_politica(pessoa)
    assert {(a["Perfil"], a["TipoEscopo"], a["FonteId"], a["CredencialId"])
            for a in snapshot.atribuicoes} == {
        ("GESTOR_FONTES", "FONTE", fonte_id, None),
        ("USUARIO_CREDENCIAL", "CREDENCIAL", None, credencial_id),
    }
    assert all(a["PessoaId"] == pessoa for a in snapshot.atribuicoes)
    with pytest.raises(ValueError):
        repo.criar_atribuicao("GESTOR_FONTES", "CREDENCIAL", pessoa_id=pessoa,
                             credencial_id=credencial_id, **_args())
    with pytest.raises(ValueError):
        repo.criar_atribuicao("USUARIO_CREDENCIAL", "FONTE", pessoa_id=pessoa,
                             fonte_id=fonte_id, **_args())
    with pytest.raises(pyodbc.Error), cursor() as cur:
        cur.execute("SELECT SegredoCifrado FROM ctrl.Credencial WHERE CredencialId=?", credencial_id)
