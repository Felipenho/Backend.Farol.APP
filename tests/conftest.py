"""Isolamento da suite da API (A18): banco proprio, criado e destruido pela sessao.

Ate 2026-08-20 esta suite apontava para o banco REAL do compose (DataGovernance)
e ESCREVIA nele (fonte, ambiente SUITE, janelas, padroes PII). Ja causou dano
registrado - "foi assim que um servidor nasceu populado" - e, no sentido oposto,
16 falhas de "catalogo vazio" logo apos recriar o lab, indistinguiveis de
regressao. Suite que suja o banco real nao e suite; suite que depende de coleta
previa nao sabe dizer "faltam dados" em vez de "quebrou".

O desenho e o MESMO do conftest do coletor (que provou que da para isolar):
cria DataGovernance_TesteWeb no SQL Server do compose, aplica TODO o DDL
(sql/00..21 + seeds + 30/31/32) e SEMEIA o minimo que os endpoints de leitura
pressupoem (1 fonte, 1 cadeia de catalogo, 1 execucao, 1 candidato de PII).
As escritas dos testes caem no banco descartavel; o real nao e tocado.
Logins de cada sessao sao aleatorios; SQL30 cria user somente no banco de teste
(e o user proprio de msdb). O teardown remove tambem essas identidades.

A duplicacao deliberada com collector/tests/conftest.py: os dois containers nao
compartilham codigo, e um import cruzado acoplaria as suites. Se mudar la,
espelhe aqui (as listas de scripts sao as mesmas).
"""
from __future__ import annotations

import os
import pathlib
import re
import secrets
import uuid
from contextlib import ExitStack

import pyodbc
import pytest

SERVER = os.environ.get("GOVWEB_DB_SERVER", "sqlserver")
TEST_DB = os.environ.get("GOVWEB_DB_DATABASE", "DataGovernance_TesteWeb")
USER = os.environ.get("GOV_SQL_USER", "sa")
PWD = os.environ.get("GOV_SQL_PASSWORD", "")
SQL_DIR = pathlib.Path(os.environ.get("GOV_SQL_DIR", "/sql"))
SEED_SUITE = pathlib.Path(__file__).with_name("seed_suite.sql")
# Identidades NOVAS a cada sessao: nunca herdar GOVSVC_*/GOVWEB_* do runtime.
# Senhas distintas das credenciais administrativas e sem dependencia de .env.
_IDENTIDADE_SESSAO = uuid.uuid4().hex
GOVSVC_LOGIN = f"pytest_api_svc_{_IDENTIDADE_SESSAO}"
GOVSVC_PASSWORD = "Pt!7" + secrets.token_hex(20)
GOVWEB_LOGIN = f"pytest_api_web_{_IDENTIDADE_SESSAO}"
GOVWEB_PASSWORD = "Pt!7" + secrets.token_hex(20)
# Reserva explicita ANTES de qualquer conexao: nunca aceitar um nome arbitrario.
if not (len(TEST_DB) <= 128 and re.fullmatch(
    r"DataGovernance_Teste[A-Za-z0-9_]*", TEST_DB, re.IGNORECASE,
)):
    raise AssertionError(
        "a suite exige nome reservado DataGovernance_Teste + sufixo alfanumerico/underscore"
    )
# ANTES dos imports do app/get_settings: os requests usam os mesmos grants
# minimos do produto, autenticados pela identidade efemera desta sessao.
os.environ["GOVWEB_AUTH_MODE_DB"] = "sql"
os.environ["GOVWEB_SQL_USER"] = GOVWEB_LOGIN
os.environ["GOVWEB_SQL_PASSWORD"] = GOVWEB_PASSWORD

# protecao ANTES de qualquer import do app: a suite exige banco proprio. E o env
# e forcado aqui para o govweb (Settings le GOVWEB_DB_DATABASE na 1a instancia)
# apontar para o descartavel mesmo que o compose diga outra coisa.
os.environ["GOVWEB_DB_DATABASE"] = TEST_DB

# mesma ordem do deploy e do conftest do coletor
SCRIPTS = [
    "00-repositorio.sql",
    "01-modelo-catalogo.sql",
    "02-modelo-seguranca.sql",
    "03-modelo-classificacao.sql",
    "04-modelo-linhagem.sql",
    "05-modelo-qualidade-operacional.sql",
    "06-staging.sql",
    "07-promocao-catalogo.sql",
    "08-promocao-dominios.sql",
    "09-reconciliacao.sql",
    "11-retencao-expurgo.sql",
    "12-modelo-webui.sql",
    "13-curadoria-pii.sql",
    "14-solicitacao-execucao.sql",
    "15-dr-ledger.sql",
    "16-colecoes.sql",
    "17-credenciais.sql",
    "18-observabilidade.sql",
    "19-seed-arranque.sql",
    "20-views-consumo.sql",
    "21-fila-replicas.sql",
    "35-escopo-coleta.sql",
    "36-descoberta-bancos.sql",
    "22-ciclos-publicacao.sql",
    "23-inventario-sqlserver.sql", "24-inventario-consumo.sql",
    "25-identidade-acesso.sql", "26-login-oidc.sql", "27-acesso-execucao.sql",
    "29-identidade-banco.sql",
    "33-identidade-dominios.sql",
    "39-identidade-permissao.sql",
    "40-plano-ciclo-coleta.sql",
    "34-rbac-granular.sql",
    "37-acesso-local.sql",
    "38-admissao-oidc.sql",
    "99-seed-exemplo.sql",            # ambientes DEV/HMG/PRD (FK das fontes) + janelas
    "42-autorizacao-obrigatoria.sql",
    "31-seguranca-repositorio.sql",
    "32-seguranca-webui.sql",
]
SCRIPTS_SERVIDOR = ["30-seguranca-alvo.sql"]


def _connect(database: str) -> pyodbc.Connection:
    conn = pyodbc.connect(
        "DRIVER={ODBC Driver 18 for SQL Server};"
        f"SERVER={SERVER};DATABASE={database};UID={USER};PWD={PWD};"
        "Encrypt=yes;TrustServerCertificate=yes;MARS_Connection=yes;",
    )
    # Configurar depois de conectar tambem restaura a sessao reutilizada pelo pool.
    conn.autocommit = True
    return conn


def _batches(sql: str):
    lote: list[str] = []
    for linha in sql.splitlines():
        if linha.strip().upper() == "GO":
            if any(item.strip() for item in lote):
                yield "\n".join(lote)
            lote = []
        else:
            lote.append(linha)
    if any(item.strip() for item in lote):
        yield "\n".join(lote)


def _drop_test_db(master_cur) -> None:
    master_cur.execute(
        f"IF DB_ID('{TEST_DB}') IS NOT NULL BEGIN "
        f"ALTER DATABASE [{TEST_DB}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; "
        f"DROP DATABASE [{TEST_DB}]; END"
    )


def _script_teste(nome: str, *, servidor: bool = False) -> str:
    """Aplica os grants reais, mas nunca cria users em bancos externos a suite."""
    script = (SQL_DIR / nome).read_text(encoding="utf-8")
    if servidor:
        filtro = "WHERE state_desc = 'ONLINE' AND database_id > 4"
        # Fail closed se SQL30 mudar: nao executar uma enumeracao irrestrita.
        if nome != "30-seguranca-alvo.sql" or script.count(filtro) != 1:
            raise AssertionError("SQL30 mudou: revisar explicitamente o filtro do banco de teste")
        script = script.replace(filtro, filtro + f" AND name = N'{TEST_DB}'")
    else:
        script = script.replace("DataGovernance", TEST_DB)
    for chave, valor in (
        ("GOVSVC_LOGIN", GOVSVC_LOGIN), ("GOVSVC_PASSWORD", GOVSVC_PASSWORD),
        ("GOVWEB_LOGIN", GOVWEB_LOGIN), ("GOVWEB_PASSWORD", GOVWEB_PASSWORD),
    ):
        script = script.replace("$(" + chave + ")", valor)
    return script


def _logins_externos(cur) -> dict:
    # Metadados publicos suficientes para detectar ALTER LOGIN/senha (modify_date).
    # Nao consulta password_hash nem imprime credenciais do runtime.
    return {
        row.name: (bytes(row.sid), row.modify_date, bool(row.is_disabled))
        for row in cur.execute(
            "SELECT name, sid, modify_date, is_disabled FROM sys.sql_logins "
            "WHERE name NOT IN (?, ?)", GOVSVC_LOGIN, GOVWEB_LOGIN,
        ).fetchall()
    }


def _conferir_logins_externos(cur, antes: dict) -> None:
    depois = _logins_externos(cur)
    if not all(depois.get(nome) == estado for nome, estado in antes.items()):
        raise AssertionError(
            "a suite alterou ou removeu um login preexistente externo; investigar o isolamento"
        )


def _limpar_identidade(cur, login: str) -> None:
    # Inclui sessoes devolvidas ao pool da API: apenas nosso login aleatorio.
    # SQL30 ficou restrito a TEST_DB; fora dele so existe o user proprio em msdb.
    sessoes = cur.execute(
        "SELECT session_id FROM sys.dm_exec_sessions WHERE original_login_name=?", login,
    ).fetchall()
    for sessao in sessoes:
        # Uma conexao pode fechar entre a leitura da DMV e o KILL. Ignorar apenas
        # 'session ID is not active'; qualquer outro erro continua visivel.
        cur.execute(
            f"IF EXISTS (SELECT 1 FROM sys.dm_exec_sessions WHERE session_id={int(sessao.session_id)} "
            "AND original_login_name=?) "
            f"BEGIN TRY KILL {int(sessao.session_id)}; END TRY "
            "BEGIN CATCH IF ERROR_NUMBER() <> 6106 THROW; END CATCH", login,
        )
    cur.execute(
        f"USE [msdb]; IF USER_ID(N'{login}') IS NOT NULL DROP USER [{login}];"
    )
    cur.execute(
        f"USE [master]; IF SUSER_ID(N'{login}') IS NOT NULL DROP LOGIN [{login}];"
    )


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Banco/identidades descartaveis e seed; cleanup mesmo se o setup falhar."""
    # ExitStack executa TODOS os cleanups, inclusive se DDL/seed/yield falhar.
    with ExitStack() as stack:
        master = _connect("master")
        stack.callback(master.close)
        mcur = master.cursor()
        stack.callback(mcur.close)
        antes = _logins_externos(mcur)
        stack.callback(_conferir_logins_externos, mcur, antes)
        for login in (GOVSVC_LOGIN, GOVWEB_LOGIN):
            stack.callback(_limpar_identidade, mcur, login)
        stack.callback(_drop_test_db, mcur)
        _drop_test_db(mcur)
        mcur.execute(f"CREATE DATABASE [{TEST_DB}] COLLATE Latin1_General_CI_AI")

        for nome in SCRIPTS_SERVIDOR:
            for lote in _batches(_script_teste(nome, servidor=True)):
                mcur.execute(lote)

        conn = _connect(TEST_DB)
        stack.callback(conn.close)
        cur = conn.cursor()
        stack.callback(cur.close)
        for nome in SCRIPTS:
            for lote in _batches(_script_teste(nome)):
                cur.execute(lote)

        # Semente minima exigida pelos endpoints de leitura.
        for lote in _batches(SEED_SUITE.read_text(encoding="utf-8")):
            cur.execute(lote)

        yield


@pytest.fixture
def admissao_oidc_isolada(banco_da_suite):
    """Cada cenario de identidade comeca com o orcamento padrao da instalacao."""
    def limpar():
        with _connect(TEST_DB) as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM sso.AdmissaoInicio")
            cur.execute("UPDATE sso.PoliticaAdmissao SET JanelaSegundos=60,LimiteGlobal=60,"
                        "LimiteCliente=10,ConcorrenciaGlobal=4,ConcorrenciaCliente=1 WHERE Id=1")
    limpar()
    try:
        yield
    finally:
        limpar()

@pytest.fixture
def instalacao_operacional(banco_da_suite):
    """Instalacao sintetica concluida; nao concede perfil nem autoridade de trabalho."""
    with _connect(TEST_DB) as conn:
        cur = conn.cursor()
        anterior = cur.execute("SELECT RevisaoAtivaId FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval()
        rev = cur.execute(
            "INSERT sso.Revisao(ConfiguracaoJson,SegredoCifrado,CriadaPor) OUTPUT INSERTED.RevisaoId "
            "VALUES(N'{\"issuer\":\"https://execucao.invalid\"}',0x01,N'teste-autorizacao')"
        ).fetchval()
        cur.execute("UPDATE sso.Configuracao SET RevisaoAtivaId=? WHERE ConfiguracaoId=1", rev)
    try:
        yield
    finally:
        with _connect(TEST_DB) as conn:
            conn.cursor().execute("UPDATE sso.Configuracao SET RevisaoAtivaId=? WHERE ConfiguracaoId=1", anterior)


@pytest.fixture
def ancora_administrativa(banco_da_suite):
    """OIDC ativo e administrador permanente explicitos para mutacoes positivas."""
    from cryptography.fernet import Fernet
    from test_administrador_permanente import criar_revisao, grant, pessoa

    with _connect(TEST_DB) as conn:
        anterior = tuple(conn.cursor().execute(
            "SELECT Versao,RevisaoAtivaId,RevisaoCandidataId,GeracaoAtiva "
            "FROM sso.Configuracao WHERE ConfiguracaoId=1"
        ).fetchone())
    issuer = "https://ancora-fixture.invalid/" + uuid.uuid4().hex
    rev = criar_revisao(issuer, Fernet.generate_key())
    grant(pessoa(issuer))
    with _connect(TEST_DB) as conn:
        conn.cursor().execute(
            "UPDATE sso.Configuracao SET RevisaoAtivaId=? WHERE ConfiguracaoId=1", rev["revisao_id"],
        )
    try:
        yield
    finally:
        with _connect(TEST_DB) as conn:
            conn.cursor().execute(
                "UPDATE sso.Configuracao SET Versao=?,RevisaoAtivaId=?,RevisaoCandidataId=?,"
                "GeracaoAtiva=? WHERE ConfiguracaoId=1", *anterior,
            )
