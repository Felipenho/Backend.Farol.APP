"""Compara os contratos dos runtimes sem iniciar imagens ou acessar o SQL Server."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys

SERVICOS = {"frontend": "webui-frontend", "backend": "webui-backend", "worker": "scheduler"}
CAMPOS = {
    "versao": ("org.opencontainers.image.version", r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}"),
    "revisao": ("org.opencontainers.image.revision", r"[0-9a-f]{40}(?:[0-9a-f]{24})?"),
    "api": ("io.farol.api", r"[1-9]\d*"),
    "apis": ("io.farol.apis", r"[1-9]\d*(?:,[1-9]\d*)*"),
    "fila": ("io.farol.fila", r"[1-9]\d*"),
    "autorizacao": ("io.farol.autorizacao", r"[1-9]\d*"),
    "banco": ("io.farol.banco", r"[1-9]\d*/[a-z0-9][a-z0-9-]{0,63}/[a-f0-9]{64}"),
}
CONTRATOS = {
    "frontend": ("api",),
    "backend": ("apis", "fila", "autorizacao", "banco"),
    "worker": ("fila", "autorizacao", "banco"),
}


def metadados(componente: str, labels: dict) -> dict[str, str]:
    """Só devolve campos públicos validados, nunca a configuração inteira do Docker."""
    if not isinstance(labels, dict) or labels.get("io.farol.componente") != componente:
        raise ValueError(f"{componente}: imagem de outro componente ou sem identificação de runtime.")
    dados = {}
    for campo in ("versao", "revisao", *CONTRATOS[componente]):
        chave, formato = CAMPOS[campo]
        valor = labels.get(chave)
        if not isinstance(valor, str) or not re.fullmatch(formato, valor, re.ASCII):
            raise ValueError(f"{componente}: rótulo {chave} ausente ou inválido.")
        dados[campo] = valor
    return dados


def validar_combinacao(componentes: dict) -> None:
    if componentes.keys() != SERVICOS.keys():
        raise ValueError("A compatibilidade exige frontend, backend e worker.")
    front, api, worker = componentes["frontend"], componentes["backend"], componentes["worker"]
    if front["api"] not in api["apis"].split(","):
        raise ValueError(f"Frontend exige API {front['api']}. O backend oferece {api['apis']}.")
    for campo, nome in (("fila", "fila"), ("autorizacao", "autorização da fila"), ("banco", "banco")):
        if api[campo] != worker[campo]:
            raise ValueError(f"Contrato de {nome} incompatível entre backend e worker.")


def _docker(*args: str) -> str:
    try:
        resultado = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("Docker indisponível para inspeção local.") from exc
    if resultado.returncode:
        raise ValueError("Falha ao inspecionar o Docker. Confira o daemon e o pull das imagens.")
    return resultado.stdout.strip()


def inspecionar(componente: str, imagem: str) -> tuple[str, dict]:
    saida = _docker("image", "inspect", "--format", "{{.Id}} {{json .Config.Labels}}", "--", imagem)
    identificador, _, labels = saida.partition(" ")
    return identificador, metadados(componente, json.loads(labels))


def main() -> int:
    """No CI as imagens ainda têm tags locais. Cada build tem sua própria revisão esperada."""
    parser = argparse.ArgumentParser(description=__doc__)
    for nome in SERVICOS:
        parser.add_argument("--" + nome, required=True, nargs=2, metavar=("IMAGEM", "SHA"))
    args = parser.parse_args()
    componentes = {}
    try:
        for nome in SERVICOS:
            imagem, revisao = getattr(args, nome)
            _, dados = inspecionar(nome, imagem)
            if dados["revisao"] != revisao:
                raise ValueError(f"{nome}: revisão da imagem diferente da esperada.")
            componentes[nome] = dados
        validar_combinacao(componentes)
    except ValueError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(componentes, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
