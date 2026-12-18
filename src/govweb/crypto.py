"""Cifra de segredos de credencial (sql/17) - lado que SO CIFRA.

O backend web recebe a senha/client secret no cadastro, cifra com Fernet
(GOVWEB_CRED_KEY = a mesma GOV_CRED_KEY do coletor) e grava o blob. Ler de
volta e impossivel por design: DENY SELECT na coluna (sql/32) + nenhuma rota
devolve segredo. Quem decifra e SO o coletor, na hora de conectar no alvo.

Decisao registrada em docs/DECISOES.md (ADR-0001).
"""
from __future__ import annotations

from fastapi import HTTPException

from .config import get_settings


def cifrar_segredo(segredo: str) -> bytes:
    from cryptography.fernet import Fernet

    chave = get_settings().cred_key
    if not chave:
        raise HTTPException(
            503, "GOVWEB_CRED_KEY ausente - cadastro de credenciais indisponivel"
        )
    # durante rotacao a env pode trazer 'nova,antiga' (MultiFernet no coletor);
    # quem CIFRA usa sempre a PRIMEIRA (a nova)
    primeira = chave.split(",")[0].strip()
    return Fernet(primeira.encode()).encrypt(segredo.encode())
