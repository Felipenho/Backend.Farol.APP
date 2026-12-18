"""Contrato de ciclo de vida das conexoes de leitura do backend."""

from __future__ import annotations

from dataclasses import dataclass, field

import pyodbc
import pytest

from govweb import db

SNAPSHOT = "SET TRANSACTION ISOLATION LEVEL SNAPSHOT;"
READ_COMMITTED = "SET TRANSACTION ISOLATION LEVEL READ COMMITTED;"


@dataclass
class CursorFake:
    eventos: list[tuple]
    falhar_reset: bool = False

    def execute(self, comando: str):
        self.eventos.append(("execute", comando))
        if self.falhar_reset and comando == READ_COMMITTED:
            raise pyodbc.Error("falha sintetica ao restaurar o isolamento")
        return self

    def nextset(self) -> bool:
        self.eventos.append(("nextset",))
        return False


@dataclass
class ConexaoFake:
    falhar_reset: bool = False
    erro_cursor: BaseException | None = None
    eventos: list[tuple] = field(default_factory=list)
    _autocommit: bool = True

    def __post_init__(self) -> None:
        self.cursor_fake = CursorFake(self.eventos, self.falhar_reset)

    @property
    def autocommit(self) -> bool:
        return self._autocommit

    @autocommit.setter
    def autocommit(self, valor: bool) -> None:
        self._autocommit = valor
        self.eventos.append(("autocommit", valor))

    def cursor(self) -> CursorFake:
        self.eventos.append(("cursor",))
        if self.erro_cursor is not None:
            raise self.erro_cursor
        return self.cursor_fake

    def rollback(self) -> None:
        self.eventos.append(("rollback",))

    def close(self) -> None:
        self.eventos.append(("close",))


class ErroDoBloco(RuntimeError):
    """Sentinela para distinguir a falha do chamador da falha de limpeza."""


class InterrupcaoDoBloco(BaseException):
    """Sentinela fora de Exception para validar a limpeza em interrupcoes."""


@dataclass
class CursorResultadosFake:
    descricoes: list[list[tuple[str]] | None]
    linhas: list[tuple[object, ...] | None] = field(default_factory=list)
    avancos: int = 0

    def __post_init__(self) -> None:
        self._indice = 0
        self.description = self.descricoes[0]

    def nextset(self) -> bool:
        self.avancos += 1
        self._indice += 1
        if self._indice >= len(self.descricoes):
            return False
        self.description = self.descricoes[self._indice]
        return True

    def fetchone(self):
        return self.linhas[self._indice]


def _instalar_conexao(
    monkeypatch: pytest.MonkeyPatch,
    *,
    falhar_reset: bool = False,
    erro_cursor: BaseException | None = None,
) -> ConexaoFake:
    conexao = ConexaoFake(falhar_reset=falhar_reset, erro_cursor=erro_cursor)
    monkeypatch.setattr(db, "_connect", lambda: conexao)
    return conexao


def _eventos_esperados(*, reset_concluido: bool) -> list[tuple]:
    eventos = [
        ("cursor",),
        ("execute", SNAPSHOT),
        ("nextset",),
        ("autocommit", False),
        ("execute", "BEGIN TRANSACTION;"),
        ("bloco",),
        ("nextset",),
        ("rollback",),
        ("autocommit", True),
        ("execute", READ_COMMITTED),
    ]
    if reset_concluido:
        eventos.append(("nextset",))
    eventos.append(("close",))
    return eventos


def test_leitura_snapshot_restaura_sessao_antes_de_devolver_ao_pool(monkeypatch):
    conexao = _instalar_conexao(monkeypatch)

    with db.leitura_snapshot() as cursor:
        assert cursor is conexao.cursor_fake
        conexao.eventos.append(("bloco",))

    assert conexao.eventos == _eventos_esperados(reset_concluido=True)


def test_leitura_snapshot_restaura_sessao_quando_bloco_falha(monkeypatch):
    conexao = _instalar_conexao(monkeypatch)
    erro_original = ErroDoBloco("falha original")

    with pytest.raises(ErroDoBloco, match="falha original") as capturada:
        with db.leitura_snapshot():
            conexao.eventos.append(("bloco",))
            raise erro_original

    assert capturada.value is erro_original
    assert conexao.eventos == _eventos_esperados(reset_concluido=True)


def test_leitura_snapshot_propaga_falha_no_reset_apos_bloco_saudavel(monkeypatch):
    conexao = _instalar_conexao(monkeypatch, falhar_reset=True)

    with pytest.raises(pyodbc.Error, match="falha sintetica ao restaurar"):
        with db.leitura_snapshot():
            conexao.eventos.append(("bloco",))

    assert conexao.eventos == _eventos_esperados(reset_concluido=False)


def test_leitura_snapshot_preserva_erro_original_se_reset_tambem_falhar(monkeypatch):
    conexao = _instalar_conexao(monkeypatch, falhar_reset=True)
    erro_original = ErroDoBloco("falha original")

    with pytest.raises(ErroDoBloco, match="falha original") as capturada:
        with db.leitura_snapshot():
            conexao.eventos.append(("bloco",))
            raise erro_original

    assert capturada.value is erro_original
    assert conexao.eventos == _eventos_esperados(reset_concluido=False)


def test_leitura_snapshot_fecha_conexao_se_criacao_do_cursor_falhar(monkeypatch):
    erro_original = pyodbc.Error("falha sintetica ao criar cursor")
    conexao = _instalar_conexao(monkeypatch, erro_cursor=erro_original)

    with pytest.raises(pyodbc.Error, match="falha sintetica ao criar cursor") as capturada:
        with db.leitura_snapshot():
            pytest.fail("o bloco nao deve ser iniciado sem cursor")

    assert capturada.value is erro_original
    assert conexao.eventos == [("cursor",), ("close",)]


def test_leitura_snapshot_higieniza_sessao_e_preserva_base_exception(monkeypatch):
    conexao = _instalar_conexao(monkeypatch, falhar_reset=True)
    erro_original = InterrupcaoDoBloco("interrupcao sintetica")

    with pytest.raises(InterrupcaoDoBloco, match="interrupcao sintetica") as capturada:
        with db.leitura_snapshot():
            conexao.eventos.append(("bloco",))
            raise erro_original

    assert capturada.value is erro_original
    assert conexao.eventos == _eventos_esperados(reset_concluido=False)


def test_primeira_linha_disponivel_avanca_resultados_sem_colunas():
    cursor = CursorResultadosFake(
        descricoes=[None, None, [("AgendaId",)]],
        linhas=[None, None, (42,)],
    )

    assert db.primeira_linha_disponivel(cursor) == (42,)
    assert cursor.avancos == 2


def test_primeira_linha_disponivel_retorna_none_sem_resultado_tabular():
    cursor = CursorResultadosFake(descricoes=[None])

    assert db.primeira_linha_disponivel(cursor) is None
    assert cursor.avancos == 1


def test_primeira_linha_disponivel_aceita_resultado_atual_sem_avancar():
    cursor = CursorResultadosFake(
        descricoes=[[("AgendaId",)]],
        linhas=[(7,)],
    )

    assert db.primeira_linha_disponivel(cursor) == (7,)
    assert cursor.avancos == 0


def test_primeira_linha_disponivel_ignora_resultado_tabular_vazio():
    cursor = CursorResultadosFake(
        descricoes=[[('Aviso',)], [("AgendaId",)]],
        linhas=[None, (9,)],
    )

    assert db.primeira_linha_disponivel(cursor) == (9,)
    assert cursor.avancos == 1
