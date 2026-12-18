"""Conexao ao metastore Entra continua independente do login corporativo."""
import struct
from types import SimpleNamespace

import azure.identity
import pyodbc
import pytest

from govweb import db
from govweb.config import Settings


@pytest.fixture(scope="session", autouse=True)
def banco_da_suite():
    """Token e driver substituidos; nenhuma conexao real nesta regressao."""
    yield


def _preparar(monkeypatch, *, falha_token=None):
    eventos = []
    token = "token-sintetico-com-acentuação"
    settings = Settings(auth_mode="dev", auth_mode_db="entra",
                        db_server="sql.exemplo.invalid,1433", db_database="DataGovernance",
                        trust_server_cert=False, sql_user="nao-usar", sql_password="nao-usar",
                        query_timeout=17)
    monkeypatch.setattr(db, "get_settings", lambda: settings)

    class CredencialFake:
        def get_token(self, scope):
            eventos.append(("scope", scope))
            if falha_token is not None:
                raise falha_token
            return SimpleNamespace(token=token)

        def close(self):
            eventos.append(("close",))

    monkeypatch.setattr(azure.identity, "DefaultAzureCredential", CredencialFake)
    return eventos, token, settings


def test_entra_envia_token_odbc_sem_usuario_senha_ou_authentication(monkeypatch):
    eventos, token, _ = _preparar(monkeypatch)
    conn = SimpleNamespace(autocommit=False, timeout=0)
    chamadas = []

    def conectar(connection_string, **kwargs):
        chamadas.append((connection_string, kwargs))
        return conn

    monkeypatch.setattr(pyodbc, "connect", conectar)
    assert db._connect() is conn
    texto, kwargs = chamadas[0]
    assert "UID=" not in texto and "PWD=" not in texto and "Authentication=" not in texto
    assert "Encrypt=yes;" in texto and "TrustServerCertificate=no;" in texto
    assert "SERVER={sql.exemplo.invalid,1433}" in texto
    bruto = token.encode("utf-16-le")
    assert kwargs == {"attrs_before": {1256: struct.pack("<i", len(bruto)) + bruto}}
    assert eventos == [("scope", "https://database.windows.net/.default"), ("close",)]
    assert conn.autocommit is True and conn.timeout == 17


def test_erro_entra_fecha_transporte_e_nao_tenta_senha_sql(monkeypatch):
    erro = RuntimeError("Falha sintetica ao obter token")
    eventos, _, _ = _preparar(monkeypatch, falha_token=erro)
    monkeypatch.setattr(pyodbc, "connect", lambda *a, **k: pytest.fail("Sem fallback SQL"))
    with pytest.raises(RuntimeError) as capturada:
        db._connect()
    assert capturada.value is erro
    assert eventos == [("scope", "https://database.windows.net/.default"), ("close",)]


def test_erro_odbc_tambem_deixa_transporte_entra_fechado(monkeypatch):
    eventos, _, _ = _preparar(monkeypatch)

    def falhar(*_args, **_kwargs):
        raise pyodbc.OperationalError("Driver indisponivel no teste")

    monkeypatch.setattr(pyodbc, "connect", falhar)
    with pytest.raises(pyodbc.OperationalError):
        db._connect()
    assert eventos[-1] == ("close",)


def test_modo_sql_nao_consulta_identidade_azure(monkeypatch):
    monkeypatch.setattr(db, "get_settings", lambda: Settings(
        auth_mode="dev", auth_mode_db="sql", sql_user="usuario}", sql_password="senha};valor",
    ))
    monkeypatch.setattr(azure.identity, "DefaultAzureCredential",
                        lambda: pytest.fail("Autenticacao SQL nao chama Entra"))
    conn = SimpleNamespace()
    chamadas = []
    monkeypatch.setattr(pyodbc, "connect", lambda texto: chamadas.append(texto) or conn)
    assert db._connect() is conn
    assert "UID={usuario}}};PWD={senha}};valor};" in chamadas[0]


def test_modo_metastore_desconhecido_nao_tenta_conectar(monkeypatch):
    monkeypatch.setattr(db, "get_settings", lambda: SimpleNamespace(auth_mode_db="desconhecido"))
    monkeypatch.setattr(pyodbc, "connect", lambda *a, **k: pytest.fail("Modo desconhecido"))
    with pytest.raises(ValueError, match="metastore invalido"):
        db._connect()
