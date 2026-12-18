"""Entrada de runtime: recusa iniciar a API com release de banco incompatível."""
from __future__ import annotations

import sys

from .db import cursor

SEQUENCIA_SCHEMA = 1
RELEASE_SCHEMA = "farol-v1-20261001"
MANIFESTO_SCHEMA = "74e5d15c2d9251efaff94623a5428ce12dd8559353171e85e4279c695ab27ebe"


def validar_schema() -> None:
    with cursor() as cur:
        cur.execute(
            "EXEC ctrl.sp_ValidarVersaoSchema "
            "@SequenciaEsperada=?, @ReleaseEsperada=?, @ManifestoEsperado=?",
            SEQUENCIA_SCHEMA,
            RELEASE_SCHEMA,
            MANIFESTO_SCHEMA,
        )


def main() -> None:
    try:
        validar_schema()
    except Exception:
        print(
            "Metastore indisponível ou incompatível: aplique e valide a release de banco "
            "farol-v1-20261001 antes de iniciar esta API. Consulte ctrl.SchemaRelease.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
    import uvicorn

    uvicorn.run("govweb.main:app", host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
