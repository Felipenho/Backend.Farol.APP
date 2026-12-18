"""ACL09: garantia permanente sob grants SQL restritos e concorrencia real."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import conftest
import pytest
from cryptography.fernet import Fernet
from test_hierarquia_administrativa import proprietario
from test_local_repositorio import criar
from test_local_repositorio import local as local

from govweb import acesso_repositorio as acl
from govweb import hierarquia_administrativa as hierarquia
from govweb import oidc_repositorio as oidc
from govweb.acesso_http import politica_de_snapshot
from govweb.db import cursor, transacao
from govweb.identidade import Usuario
from govweb.identidade_repositorio import registrar_identidade_verificada

OPERACAO = Usuario("Operacao sintetica", "ADMIN", "operacional:acl09")


@dataclass(frozen=True)
class Instalacao:
    issuer: str
    chave: bytes = field(repr=False)
    pessoa: str
    grant: int
    conta: object = field(repr=False)


def revisao():
    with cursor() as cur:
        return int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())


def pessoa(issuer):
    return registrar_identidade_verificada(issuer, uuid4().hex, "Pessoa sintetica")


def grant(pessoa_id=None, *, grupo_id=None, expira=None):
    # Arranjo dos cenarios, incluindo estados que a aplicacao precisa recusar.
    # Usa DBA somente no arranjo descartavel, nunca como atalho do produto.
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        ident = cur.execute(
            "INSERT INTO web.AtribuicaoAcesso(PessoaId,GrupoId,Perfil,TipoEscopo,ValidaAte) "
            "OUTPUT INSERTED.AtribuicaoId VALUES(?,?,'ADMINISTRADOR','GLOBAL',?)",
            pessoa_id, grupo_id, expira,
        ).fetchval()
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
        return int(ident)


def usuario(pessoa_id):
    return Usuario("Pessoa sintetica", "ADMIN", "farol:" + pessoa_id, pessoa_id=pessoa_id,
                   politica=politica_de_snapshot(acl.carregar_politica(pessoa_id)))


def criar_revisao(issuer, chave):
    config = oidc.ConfiguracaoOidc("Provedor sintetico", issuer, "farol")
    return oidc.criar_revisao(config, "segredo-sintetico", chave=chave,
                             versao_esperada=oidc.ler_configuracao()["versao"], autor=OPERACAO)


@pytest.fixture(autouse=True)
def preservar_instalacao(banco_da_suite):
    with cursor() as cur:
        original = tuple(cur.execute(
            "SELECT Versao,RevisaoAtivaId,RevisaoCandidataId,GeracaoAtiva "
            "FROM sso.Configuracao WHERE ConfiguracaoId=1",
        ).fetchone())
    try:
        yield
    finally:
        with transacao() as cur:
            cur.execute("UPDATE sso.Configuracao SET Versao=?,RevisaoAtivaId=?,"
                        "RevisaoCandidataId=?,GeracaoAtiva=? WHERE ConfiguracaoId=1", *original)


@pytest.fixture
def instalado(local):
    conta = criar(local)
    issuer = "https://acl09.invalid/" + uuid4().hex
    chave = Fernet.generate_key()
    r = criar_revisao(issuer, chave)
    admin = pessoa(issuer)
    atribuicao = grant(admin)
    with transacao() as cur:
        cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=? WHERE ConfiguracaoId=1",
                    r["revisao_id"])
        acl.exigir_administrador_permanente_no_cursor(cur)
    return Instalacao(issuer=issuer, chave=chave, pessoa=admin, grant=atribuicao, conta=conta)


def argumento_ativacao(issuer, chave):
    r = criar_revisao(issuer, chave)
    binding, iniciador = oidc.gerar_token(), oidc.gerar_token()
    tx = oidc.criar_transacao(
        r["revisao_id"], binding, chave=chave, finalidade="TESTE",
        iniciador_sujeito_id=OPERACAO.sujeito_id, vinculo_iniciador=iniciador,
    )
    contexto = oidc.consumir_transacao(tx.state, binding, finalidade="TESTE", chave=chave)
    prova = oidc.registrar_prova_teste(
        contexto, issuer=issuer, subject="candidato-sem-cadastro", claims={},
        expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1),
        revisao_acl=revisao(), chave=chave,
    )
    return r["revisao_id"], {
        "versao_esperada": r["versao"], "revisao_acl": revisao(),
        "prova_id": prova["prova_id"], "autor": OPERACAO,
        "vinculo_iniciador": iniciador, "chave": chave,
        # Fronteira independente: mesmo autorizador permissivo nao dispensa ancora.
        "validar_administradores": lambda *_: None,
    }


def test_principal_restrito_e_ancora_direta_permanente(instalado):
    with transacao() as cur:
        login, sysadmin, owner = cur.execute(
            "SELECT ORIGINAL_LOGIN(),IS_SRVROLEMEMBER('sysadmin'),IS_MEMBER('db_owner')",
        ).fetchone()
        assert login == conftest.GOVWEB_LOGIN
        assert sysadmin == 0 and owner == 0
        acl.exigir_administrador_permanente_no_cursor(cur)
    with cursor() as cur:
        with pytest.raises(ValueError, match="transacao"):
            acl.exigir_administrador_permanente_no_cursor(cur)


@pytest.mark.parametrize("alternativa", ["temporaria", "outro_issuer", "issuer_caixa",
                                         "inativa", "revogada", "grupo_local", "grupo_oidc"])
def test_alternativas_nao_permanentes_nao_substituem_ancora(instalado, alternativa):
    issuer = instalado.issuer
    if alternativa == "outro_issuer":
        issuer += "/outro"
    if alternativa == "issuer_caixa":
        issuer = issuer.replace("acl09", "ACL09")
    outra = pessoa(issuer)
    if alternativa.startswith("grupo"):
        with transacao() as cur:
            grupo = cur.execute(
                "INSERT INTO web.GrupoAcesso(Nome) OUTPUT INSERTED.GrupoId VALUES(?)",
                "grupo-" + uuid4().hex,
            ).fetchval()
            if alternativa == "grupo_local":
                cur.execute("INSERT INTO web.MembroGrupo(GrupoId,PessoaId,Ativo) VALUES(?,?,1)",
                            grupo, outra)
            else:
                cur.execute("INSERT INTO web.VinculoGrupoOidc(GrupoId,Issuer,Claim,Valor) "
                            "VALUES(?,?,'groups','administradores')", grupo, issuer)
        grant(grupo_id=grupo)
    else:
        ident = grant(outra, expira=(datetime.now(UTC) + timedelta(days=1)).replace(tzinfo=None)
                      if alternativa == "temporaria" else None)
        with transacao() as cur:
            if alternativa == "inativa":
                cur.execute("UPDATE web.Pessoa SET Ativa=0 WHERE PessoaId=?", outra)
            if alternativa == "revogada":
                cur.execute("UPDATE web.AtribuicaoAcesso SET RevogadaEm=SYSUTCDATETIME() "
                            "WHERE AtribuicaoId=?", ident)
    antes = revisao()
    with pytest.raises(acl.UltimoAdministradorError):
        acl.revogar_atribuicao(instalado.grant, ator=proprietario(instalado.conta),
                              revisao_esperada=antes, correlacao_id="acl09-recusada")
    assert revisao() == antes
    with cursor() as cur:
        assert cur.execute("SELECT RevogadaEm FROM web.AtribuicaoAcesso WHERE AtribuicaoId=?",
                           instalado.grant).fetchval() is None
        assert cur.execute("SELECT COUNT(*) FROM web.AuditoriaAcao WHERE CorrelacaoId='acl09-recusada'").fetchval() == 0


def test_admin_por_grupo_nao_retira_a_ultima_ancora_de_outra_pessoa(instalado):
    outra = pessoa(instalado.issuer)
    with transacao() as cur:
        grupo = cur.execute(
            "INSERT INTO web.GrupoAcesso(Nome) OUTPUT INSERTED.GrupoId VALUES(?)",
            "grupo-" + uuid4().hex,
        ).fetchval()
        cur.execute("INSERT INTO web.MembroGrupo(GrupoId,PessoaId,Ativo) VALUES(?,?,1)", grupo, outra)
    grant(grupo_id=grupo)
    with pytest.raises(hierarquia.ProprietarioNecessarioError):
        acl.mudar_estado_pessoa(instalado.pessoa, False, ator=usuario(outra),
                                revisao_esperada=revisao())
    assert acl.carregar_politica(instalado.pessoa).pessoa_ativa


@pytest.mark.parametrize("operacao", ["grupo", "pessoa", "membro", "vinculo", "atribuicao"])
def test_mutacoes_revalidam_ancora_mesmo_com_ator_operacional(instalado, operacao):
    # Estado inconsistente sintetico: um ator interno sem Politica nao pode
    # contornar a invariancia de uma instalacao LOCAL ja ativada.
    with transacao() as cur:
        grupo = cur.execute("INSERT INTO web.GrupoAcesso(Nome) OUTPUT INSERTED.GrupoId VALUES(?)",
                            "grupo-" + uuid4().hex).fetchval()
        cur.execute("UPDATE web.AtribuicaoAcesso SET RevogadaEm=SYSUTCDATETIME() "
                    "WHERE AtribuicaoId=?", instalado.grant)
    args = dict(ator=proprietario(instalado.conta), revisao_esperada=revisao())
    chamadas = {
        "grupo": lambda: acl.mudar_estado_grupo(grupo, False, **args),
        "pessoa": lambda: acl.mudar_estado_pessoa(instalado.pessoa, False, **args),
        "membro": lambda: acl.mudar_membro(grupo, instalado.pessoa, True, **args),
        "vinculo": lambda: acl.vincular_grupo_oidc(grupo, instalado.issuer, "roles", "admin", **args),
        "atribuicao": lambda: acl.criar_atribuicao("LEITOR_CATALOGO", "GLOBAL",
                                                  pessoa_id=instalado.pessoa, **args),
    }
    with pytest.raises(acl.UltimoAdministradorError):
        chamadas[operacao]()
    assert revisao() == args["revisao_esperada"]


def test_outra_ancora_permanente_permite_retirada(instalado):
    outra = pessoa(instalado.issuer)
    grant(outra)
    resultado = acl.mudar_estado_pessoa(instalado.pessoa, False,
                                        ator=proprietario(instalado.conta), revisao_esperada=revisao())
    assert resultado["Revisao"] == revisao()
    assert not acl.carregar_politica(instalado.pessoa).pessoa_ativa
    with transacao() as cur:
        acl.exigir_administrador_permanente_no_cursor(cur)


def test_duas_revogacoes_concorrentes_preservam_uma_ancora(instalado):
    outra = pessoa(instalado.issuer)
    segundo = grant(outra)
    barreira = Barrier(2)
    anterior = revisao()
    def remover(entrada):
        alvo, pessoa_id = entrada
        ator = proprietario(instalado.conta)
        barreira.wait(timeout=10)
        try:
            acl.revogar_atribuicao(alvo, ator=ator, revisao_esperada=anterior)
            return "confirmada"
        except acl.ConflitoPoliticaError:
            return "conflito"
    with ThreadPoolExecutor(max_workers=2) as pool:
        resultados = list(pool.map(remover, [(instalado.grant, instalado.pessoa), (segundo, outra)]))
    assert sorted(resultados) == ["confirmada", "conflito"]
    with cursor() as cur:
        restante = cur.execute(
            "SELECT AtribuicaoId,PessoaId FROM web.AtribuicaoAcesso "
            "WHERE AtribuicaoId IN (?,?) AND RevogadaEm IS NULL", instalado.grant, segundo,
        ).fetchall()
    assert len(restante) == 1
    with pytest.raises(acl.UltimoAdministradorError):
        acl.revogar_atribuicao(restante[0].AtribuicaoId, ator=proprietario(instalado.conta),
                              revisao_esperada=revisao())


def test_primeira_preparacao_permanece_possivel_sem_ancora(instalado):
    with transacao() as cur:
        cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=NULL WHERE ConfiguracaoId=1")
        acl.exigir_administrador_permanente_no_cursor(cur)
    resultado = acl.criar_grupo("preparacao-" + uuid4().hex, ator=OPERACAO, revisao_esperada=revisao())
    assert resultado["GrupoId"] > 0
    novo_issuer = "https://bootstrap-acl09.invalid/" + uuid4().hex
    r, args = argumento_ativacao(novo_issuer, instalado.chave)
    with pytest.raises(acl.UltimoAdministradorError):
        oidc.ativar_revisao(r, **args)
    assert oidc.ler_configuracao()["ativa"] is None
    with cursor() as cur:
        assert cur.execute("SELECT OBJECT_ID('web.ModoAutorizacaoExecucao')").fetchval() is None


def test_troca_issuer_sem_ancora_desfaz_jit_e_preserva_prova(instalado):
    novo_issuer = "https://candidato-acl09.invalid/" + uuid4().hex
    # Grant de outro issuer nao pode sustentar a troca.
    r, args = argumento_ativacao(novo_issuer, instalado.chave)
    anterior = oidc.ler_configuracao()
    with cursor() as cur:
        pessoas = cur.execute("SELECT COUNT(*) FROM web.Pessoa").fetchval()
    with pytest.raises(acl.UltimoAdministradorError):
        oidc.ativar_revisao(r, **args)
    assert oidc.ler_configuracao() == anterior
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.Pessoa").fetchval() == pessoas
        assert cur.execute("SELECT UtilizadaEm FROM sso.ProvaTeste WHERE ProvaId=?",
                           args["prova_id"]).fetchval() is None
    # Criar a ancora altera a revisao: a prova antiga nao passa a valer por isso.
    grant(pessoa(novo_issuer))
    with pytest.raises(oidc.VersaoOidcDivergente):
        oidc.ativar_revisao(r, **args)


def test_troca_issuer_com_ancora_candidata_permanente(instalado):
    novo_issuer = "https://candidato-acl09.invalid/" + uuid4().hex
    grant(pessoa(novo_issuer))
    r, args = argumento_ativacao(novo_issuer, instalado.chave)
    resultado = oidc.ativar_revisao(r, **args)
    assert resultado["revisao_id"] == r
    with transacao() as cur:
        acl.exigir_administrador_permanente_no_cursor(cur)


def test_primeira_ativacao_com_ancora_permanente_explicitamente_preparada(instalado):
    with transacao() as cur:
        cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=NULL WHERE ConfiguracaoId=1")
    novo_issuer = "https://bootstrap-acl09.invalid/" + uuid4().hex
    nova = pessoa(novo_issuer)
    acl.criar_atribuicao("ADMINISTRADOR", "GLOBAL", pessoa_id=nova,
                         ator=proprietario(instalado.conta), revisao_esperada=revisao())
    r, args = argumento_ativacao(novo_issuer, instalado.chave)
    oidc.ativar_revisao(r, **args)
    with transacao() as cur:
        assert cur.execute("SELECT OBJECT_ID('web.ModoAutorizacaoExecucao')").fetchval() is None
        acl.exigir_administrador_permanente_no_cursor(cur)


def test_local_sem_provedor_ativo_nao_assume_preparacao(instalado):
    with transacao() as cur:
        cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=NULL WHERE ConfiguracaoId=1")
    # O caso original pressupoe ausencia de uma conta local provisionada.
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE authlocal.Instalacao SET ProvisionadaEm=NULL WHERE Id=1")
    with pytest.raises(RuntimeError, match="Provedor ativo obrigatorio"):
        with transacao() as cur:
            acl.exigir_administrador_permanente_no_cursor(cur)
