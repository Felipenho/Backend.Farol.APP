"""Conexao pyodbc ao metastore, como a identidade web (usr_farol_web / MI).

Diferente do coletor, aqui o POOLING fica LIGADO (default do pyodbc): a API nao usa
applocks de sessao, e reaproveitar conexoes e essencial sob requisicoes concorrentes.

Decisao registrada em docs/DECISOES.md (ADR-0003).
"""
from __future__ import annotations

from contextlib import closing, contextmanager

import pyodbc

from .config import get_settings


def _odbc_val(valor: str) -> str:
    """Escapa um valor para ODBC; `}` dentro de bloco delimitado vira `}}`."""
    return "{" + valor.replace("}", "}}") + "}"


def _conn_str() -> str:
    s = get_settings()
    base = (
        f"DRIVER={_odbc_val(s.odbc_driver)};"
        f"SERVER={_odbc_val(s.db_server)};DATABASE={_odbc_val(s.db_database)};"
        f"Encrypt=yes;TrustServerCertificate={'yes' if s.trust_server_cert else 'no'};"
        "MARS_Connection=yes;"
    )
    if s.auth_mode_db == "sql":
        base += f"UID={_odbc_val(s.sql_user)};PWD={_odbc_val(s.sql_password)};"
    return base


def _connect() -> pyodbc.Connection:
    s = get_settings()
    if s.auth_mode_db == "entra":
        import struct

        from azure.identity import DefaultAzureCredential

        # O cliente pertence a esta aquisicao. Liberar seus transportes mesmo
        # quando Entra falha; nenhuma senha SQL e usada como fallback.
        with closing(DefaultAzureCredential()) as credencial:
            token = credencial.get_token("https://database.windows.net/.default").token
        raw = token.encode("utf-16-le")
        attrs = {1256: struct.pack("<i", len(raw)) + raw}
        conn = pyodbc.connect(_conn_str(), attrs_before=attrs)
    elif s.auth_mode_db == "sql":
        conn = pyodbc.connect(_conn_str())
    else:
        raise ValueError("Modo de autenticacao do metastore invalido")
    conn.autocommit = True
    if s.query_timeout:
        conn.timeout = s.query_timeout
    return conn


def _drenar(cur) -> None:
    """Consome resultsets pendentes antes de reutilizar a conexao do pool."""
    try:
        while cur.nextset():
            pass
    except pyodbc.Error:
        pass  # cursor sem resultset ativo (ou ja consumido)


@contextmanager
def cursor():
    """Cursor por requisicao: abre, entrega, DRENA e fecha.

    Com pooling ON, close() devolve a conexao ao pool - se um EXEC de proc
    deixar resultset pendente, a PROXIMA conexao herda a sessao "ocupada" e
    o SQLSetConnectAttr(AUTOCOMMIT) falha com 3988 ("other threads running
    in the session"). Mesma familia da licao do BACKUP no coletor: sempre
    drenar antes de soltar a conexao.
    """
    conn = _connect()
    cur = conn.cursor()
    try:
        yield cur
    finally:
        _drenar(cur)
        conn.close()


@contextmanager
def leitura_snapshot():
    """Cursor de leitura consistente para respostas montadas em varios SELECTs.

    RCSI estabiliza cada statement, mas nao a resposta inteira. Este contexto
    usa uma transacao SNAPSHOT curta para que resolucao, contagem e detalhes
    observem a mesma publicacao. Como o pooling fica ligado, a transacao e
    desfeita e o isolamento volta explicitamente a READ COMMITTED antes de a
    conexao ser devolvida ao pool.
    """
    conn = _connect()
    cur = None
    finalizada = False
    falhou = False
    erro_finalizacao: BaseException | None = None
    try:
        cur = conn.cursor()
        # O nivel precisa ser escolhido ANTES de desligar o autocommit. O ODBC
        # pode abrir a transacao ao executar o primeiro statement; troca-lo
        # depois produziria o erro 3951 no primeiro SELECT.
        cur.execute("SET TRANSACTION ISOLATION LEVEL SNAPSHOT;")
        _drenar(cur)
        conn.autocommit = False
        cur.execute("BEGIN TRANSACTION;")
        yield cur
        _drenar(cur)
        conn.rollback()  # leitura pura: encerra o snapshot sem fabricar commit
        finalizada = True
    except BaseException:
        falhou = True
        if cur is not None:
            # A falha ao drenar nao deve impedir a tentativa de rollback. Neste
            # fluxo ja existe uma excecao primaria, portanto falhas de limpeza
            # nunca podem mascara-la.
            try:
                _drenar(cur)
            except BaseException:
                pass
            try:
                conn.rollback()
                finalizada = True
            except BaseException:
                # close() descarta a transacao se a conexao ficou inutilizavel.
                pass
        raise
    finally:
        if finalizada and cur is not None:
            try:
                conn.autocommit = True
                cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED;")
                _drenar(cur)
            except BaseException as exc:
                # Nao devolva sucesso se nao foi possivel higienizar uma sessao
                # saudavel. Em fluxo ja falho, preserve a excecao original.
                if not falhou:
                    erro_finalizacao = exc
        try:
            conn.close()
        except BaseException as exc:
            # close() tambem nao pode esconder a falha primaria nem uma falha
            # anterior de higienizacao; em fluxo saudavel, nao finja sucesso.
            if not falhou and erro_finalizacao is None:
                erro_finalizacao = exc
        if erro_finalizacao is not None:
            raise erro_finalizacao


@contextmanager
def transacao():
    """Cursor transacional: commit somente se toda a unidade de trabalho concluir.

    Mutacao e respectiva auditoria devem usar este mesmo cursor. Qualquer falha
    em uma delas desfaz ambas, preservando a invariavel "escrita auditada".
    """
    conn = _connect()
    conn.autocommit = False
    cur = conn.cursor()
    finalizada = False
    try:
        yield cur
        _drenar(cur)
        conn.commit()
        finalizada = True
    except Exception:
        try:
            _drenar(cur)
            conn.rollback()
            finalizada = True
        except pyodbc.Error:
            # close() descarta a transacao se a conexao ficou inutilizavel.
            pass
        raise
    finally:
        if finalizada:
            try:
                conn.autocommit = True
            except pyodbc.Error:
                pass
        conn.close()


def linhas_como_dict(cur) -> list[dict]:
    cols = [c[0] for c in cur.description]
    # strict=True: cols e row vindos do MESMO cursor tem que ter o mesmo tamanho.
    # Sem isso, uma divergencia truncaria o dict EM SILENCIO - campo somindo da API.
    return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]


def primeira_linha_disponivel(cur):
    """Retorna a primeira linha do proximo resultset tabular nao vazio.

    Um lote com DML seguido de ``SELECT`` pode expor primeiro um resultset sem
    colunas no pyodbc. Tentar ``fetchone`` nesse estado levanta ProgrammingError;
    avancar explicitamente preserva o contrato sem depender de ``SET NOCOUNT``
    persistente na conexao reutilizada pelo pool. A drenagem dos conjuntos que
    sobrarem continua sendo responsabilidade do contexto de conexao/transacao.
    """
    while True:
        if cur.description is not None:
            linha = cur.fetchone()
            if linha is not None:
                return linha
        if not cur.nextset():
            return None
