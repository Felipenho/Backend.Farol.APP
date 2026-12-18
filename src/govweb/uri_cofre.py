"""Validacao estrita do endpoint do cofre externo atualmente suportado."""
# Ver ADR-0054.
from __future__ import annotations

import re
from urllib.parse import urlsplit

_SUFIXOS_KEY_VAULT = (
    ".vault.azure.net",
    ".vault.azure.cn",
    ".vault.usgovcloudapi.net",
    ".vault.microsoftazure.de",
)


def validar_uri_cofre_azure(valor: str) -> str:
    """Devolve a URI canonica somente para um Azure Key Vault conhecido.

    O SecretClient valida o challenge como defesa adicional, mas o endereco
    configuravel precisa ser validado antes de qualquer chamada de rede.
    """
    if not isinstance(valor, str) or not valor or valor != valor.strip():
        raise ValueError("deve ser uma URL HTTPS absoluta, sem espacos externos")
    try:
        partes = urlsplit(valor)
        porta = partes.port
    except ValueError as exc:
        raise ValueError("URL malformada") from exc
    if partes.scheme.lower() != "https" or not partes.netloc or not partes.hostname:
        raise ValueError("deve ser uma URL HTTPS absoluta")
    if partes.username is not None or partes.password is not None:
        raise ValueError("nao pode conter usuario ou senha")
    if porta is not None:
        raise ValueError("nao pode declarar porta")
    if partes.path not in {"", "/"} or partes.query or partes.fragment:
        raise ValueError("deve apontar para a raiz do cofre, sem caminho, query ou fragmento")

    try:
        host = partes.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("host invalido") from exc
    for sufixo in _SUFIXOS_KEY_VAULT:
        nome = host.removesuffix(sufixo) if host.endswith(sufixo) else ""
        if nome and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", nome):
            return f"https://{host}"
    raise ValueError("host nao pertence a um dominio Azure Key Vault suportado")
