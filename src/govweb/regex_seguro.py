"""Regex PII limitada em processo descartavel (ADR-0035).

Fonte canonica: collector/src/govcollector/regex_seguro.py. Copia identica em
webui/backend/src/govweb/regex_seguro.py; o CI exige paridade byte a byte.
Somente stdlib: o filho executa este arquivo com -I -S, sem importar a aplicacao.
"""
from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path

SEGUNDOS_LOTE = 1.0
SEGUNDOS_PREVIEW = 5.0
SEGUNDOS_DETECCAO = 30.0
SEGUNDOS_FILA = 0.05
MAX_PADROES = 1024
PADROES_POR_LOTE = 64
NOMES_POR_LOTE = 1000
MAX_REGEX = 400
MAX_NOME = 128
MAX_ENTRADA_BYTES = 2 * 1024 * 1024
MAX_SAIDA_BYTES = 1024 * 1024
MEMORIA_FILHO_BYTES = 128 * 1024 * 1024
_VAGAS = threading.BoundedSemaphore(2)

_MENSAGENS = {
    "tempo": "A avaliacao de regex excedeu o limite de tempo; nenhum resultado parcial e valido.",
    "saturacao": "A avaliacao de regex esta ocupada; tente novamente mais tarde.",
    "entrada": "A avaliacao de regex excedeu o limite de entrada; reduza os padroes ou o lote.",
    "memoria": "A avaliacao de regex excedeu o limite de recursos do processo.",
    "saida": "A avaliacao de regex excedeu o limite de saida.",
    "processo": "O processo isolado de regex falhou; nenhum resultado parcial e valido.",
}


class ErroRegex(RuntimeError):
    def __init__(self, codigo: str):
        self.codigo = codigo
        super().__init__(f"REGEX_{codigo.upper()}: {_MENSAGENS[codigo]}")


class OrcamentoRegex:
    """Prazo monotonic compartilhado por compilacao, lotes e espera por vaga."""

    def __init__(self, segundos: float):
        if segundos <= 0:
            raise ValueError("O orcamento deve ser positivo")
        self._fim = time.monotonic() + segundos

    def restante(self) -> float:
        restante = self._fim - time.monotonic()
        if restante <= 0:
            raise ErroRegex("tempo")
        return restante


def _validar_entrada(padroes: Sequence[str], nomes: Sequence[str]) -> None:
    if (
        len(padroes) > PADROES_POR_LOTE
        or len(nomes) > NOMES_POR_LOTE
        or any(not isinstance(p, str) or len(p) > MAX_REGEX for p in padroes)
        or any(not isinstance(n, str) or len(n) > MAX_NOME for n in nomes)
    ):
        raise ErroRegex("entrada")


def _validar_saida(saida: bytes, padroes: int, nomes: int) -> dict:
    if len(saida) > MAX_SAIDA_BYTES:
        raise ErroRegex("saida")
    try:
        resultado = json.loads(saida)
        if not isinstance(resultado, dict):
            raise ValueError
        if resultado.get("erro") in {"memoria", "entrada", "saida", "processo"}:
            raise ErroRegex(resultado["erro"])
        invalidos, achados = resultado["invalidos"], resultado["achados"]
        if not isinstance(invalidos, dict) or not isinstance(achados, list) or len(achados) != nomes:
            raise ValueError
        for indice, mensagem in invalidos.items():
            if not isinstance(indice, str) or not indice.isdigit() or not 0 <= int(indice) < padroes:
                raise ValueError
            if not isinstance(mensagem, str) or len(mensagem) > 200:
                raise ValueError
        for linha in achados:
            if (
                not isinstance(linha, list) or len(linha) > padroes
                or any(type(i) is not int or not 0 <= i < padroes or str(i) in invalidos for i in linha)
                or linha != sorted(set(linha))
            ):
                raise ValueError
        return resultado
    except (ValueError, KeyError, TypeError, UnicodeError) as exc:
        raise ErroRegex("processo") from exc


def _executar_lote(padroes: Sequence[str], nomes: Sequence[str], orcamento: OrcamentoRegex) -> dict:
    _validar_entrada(padroes, nomes)
    entrada = json.dumps({"padroes": list(padroes), "nomes": list(nomes)}, ensure_ascii=True).encode()
    if len(entrada) > MAX_ENTRADA_BYTES:
        raise ErroRegex("entrada")
    if not _VAGAS.acquire(timeout=min(SEGUNDOS_FILA, orcamento.restante())):
        # Esgotamento do prazo tem precedencia sobre saturacao.
        orcamento.restante()
        raise ErroRegex("saturacao")
    try:
        fim_lote = time.monotonic() + min(SEGUNDOS_LOTE, orcamento.restante())
        try:
            # Nao herda segredos do ambiente nem conexoes/descritores do servico.
            # Sem preexec_fn: a API usa threads; os limites sao postos PELO filho.
            with subprocess.Popen(
                [sys.executable, "-I", "-S", str(Path(__file__).resolve()), "--worker"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                close_fds=True, env={},
            ) as filho:
                try:
                    restante = min(fim_lote - time.monotonic(), orcamento.restante())
                    if restante <= 0:
                        raise ErroRegex("tempo")
                    saida, _ = filho.communicate(entrada, timeout=restante)
                except BaseException as exc:
                    # Timeout, cancelamento e erro de I/O SEMPRE matam e recolhem.
                    filho.kill()
                    filho.communicate()
                    if isinstance(exc, subprocess.TimeoutExpired):
                        raise ErroRegex("tempo") from exc
                    raise
                if filho.returncode:
                    raise ErroRegex("memoria" if filho.returncode < 0 else "processo")
        except OSError as exc:
            raise ErroRegex("processo") from exc
        orcamento.restante()
        if time.monotonic() > fim_lote:
            raise ErroRegex("tempo")
        return _validar_saida(saida, len(padroes), len(nomes))
    finally:
        _VAGAS.release()


class AvaliadorRegex:
    """Uma operacao: compila isoladamente e devolve indices dos padroes que casam.

    Invalidos de sintaxe ficam em invalidos (contrato legado ADR-0018).
    Qualquer limite/falha levanta ErroRegex, nunca False, zero ou resultado parcial.
    """

    def __init__(self, padroes: Sequence[str], *, segundos: float):
        self.orcamento = OrcamentoRegex(segundos)
        if len(padroes) > MAX_PADROES:
            raise ErroRegex("entrada")
        self._padroes = tuple(padroes)
        self.invalidos: dict[int, str] = {}
        for inicio in range(0, len(self._padroes), PADROES_POR_LOTE):
            resultado = _executar_lote(self._padroes[inicio:inicio + PADROES_POR_LOTE], [], self.orcamento)
            self.invalidos.update({inicio + int(i): erro for i, erro in resultado["invalidos"].items()})
        self._validos = tuple(i for i in range(len(self._padroes)) if i not in self.invalidos)

    def verificar_prazo(self) -> None:
        self.orcamento.restante()

    def avaliar(self, nomes: Sequence[str]) -> list[tuple[int, ...]]:
        self.verificar_prazo()
        _validar_entrada([], nomes)
        achados: list[list[int]] = [[] for _ in nomes]
        for inicio in range(0, len(self._validos), PADROES_POR_LOTE):
            indices = self._validos[inicio:inicio + PADROES_POR_LOTE]
            resultado = _executar_lote([self._padroes[i] for i in indices], nomes, self.orcamento)
            if resultado["invalidos"]:
                raise ErroRegex("processo")  # a mesma expressao ja passou pela compilacao
            for destino, linha in zip(achados, resultado["achados"], strict=True):
                destino.extend(indices[i] for i in linha)
        self.verificar_prazo()
        return [tuple(linha) for linha in achados]


def _worker() -> None:
    # Imports e compilacao da regex NAO acontecem no processo do servico.
    import re
    import resource

    resource.setrlimit(resource.RLIMIT_AS, (MEMORIA_FILHO_BYTES, MEMORIA_FILHO_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        entrada = sys.stdin.buffer.read(MAX_ENTRADA_BYTES + 1)
        if len(entrada) > MAX_ENTRADA_BYTES:
            raise ErroRegex("entrada")
        dados = json.loads(entrada)
        padroes, nomes = dados["padroes"], dados["nomes"]
        _validar_entrada(padroes, nomes)
        invalidos, compilados = {}, []
        for indice, padrao in enumerate(padroes):
            try:
                compilados.append((indice, re.compile(padrao, re.IGNORECASE)))
            except re.error as exc:
                invalidos[str(indice)] = str(exc)[:200]
        resultado = {
            "invalidos": invalidos,
            "achados": [[i for i, rx in compilados if rx.search(nome)] for nome in nomes],
        }
        saida = json.dumps(resultado, ensure_ascii=True).encode()
        if len(saida) > MAX_SAIDA_BYTES:
            raise ErroRegex("saida")
    except MemoryError:
        saida = b'{"erro":"memoria"}'
    except ErroRegex as exc:
        saida = json.dumps({"erro": exc.codigo}).encode()
    except Exception:
        saida = b'{"erro":"processo"}'
    sys.stdout.buffer.write(saida)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit(2)
    _worker()
