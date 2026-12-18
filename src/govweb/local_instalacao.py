"""Emite o codigo de instalacao local; nunca redefine uma conta provisionada.

Execute em terminal privado, com identidade SQL operacional autorizada. O codigo
expira em quinze minutos e so seu SHA-256 e persistido. Nenhuma credencial SQL,
senha local ou material MFA e aceito como argumento da linha de comando.
"""
from __future__ import annotations

import argparse
import logging
import secrets
import sys
from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256

from . import auditoria
from .db import transacao
from .identidade import Usuario
from .identidade_repositorio import texto_exato


class InstalacaoJaConcluida(RuntimeError):
    """A conta ja foi provisionada e nao admite nova instalacao."""


class PermissaoInstalacaoNecessaria(PermissionError):
    """O runtime pode consumir o codigo, mas nao pode emiti-lo."""


@dataclass(frozen=True)
class CodigoInstalacao:
    codigo: str = field(repr=False)
    valida_ate: datetime


def emitir_codigo(operador: str, motivo: str, *, dry_run: bool = False) -> CodigoInstalacao | None:
    operador = texto_exato(operador.strip(), 80, "operador")
    motivo = texto_exato(motivo.strip(), 500, "motivo")
    if not operador or not motivo:
        raise ValueError("Operador e motivo sao obrigatorios")
    autor = Usuario(
        email=operador, papel="ADMIN",
        sujeito_id="operacao-local:" + sha256(operador.encode("utf-8")).hexdigest(),
    )
    with transacao() as cur:
        permissoes = cur.execute(
            "SELECT HAS_PERMS_BY_NAME('authlocal.Instalacao','OBJECT','UPDATE','CodigoHash','COLUMN'),"
            "HAS_PERMS_BY_NAME('authlocal.Instalacao','OBJECT','UPDATE','CodigoValidoAte','COLUMN')"
        ).fetchone()
        if permissoes is None or tuple(permissoes) != (1, 1):
            raise PermissaoInstalacaoNecessaria("Use uma identidade SQL operacional autorizada")
        instalacao = cur.execute(
            "SELECT ProvisionadaEm,CodigoConsumidoEm,CodigoHash "
            "FROM authlocal.Instalacao WITH(UPDLOCK,HOLDLOCK) WHERE Id=1"
        ).fetchone()
        if instalacao is None:
            raise RuntimeError("Aplique a migracao de acesso local antes de emitir o codigo")
        conta = cur.execute(
            "SELECT Id FROM authlocal.Conta WITH(UPDLOCK,HOLDLOCK) WHERE Id=1"
        ).fetchone()
        if instalacao.ProvisionadaEm is not None or instalacao.CodigoConsumidoEm is not None or conta is not None:
            raise InstalacaoJaConcluida("A instalacao local ja foi concluida; nao existe rotina de reset")
        if dry_run:
            return None
        codigo = secrets.token_urlsafe(32)
        validade = cur.execute(
            "UPDATE authlocal.Instalacao SET CodigoHash=?,CodigoValidoAte=DATEADD(MINUTE,15,SYSUTCDATETIME()) "
            "OUTPUT INSERTED.CodigoValidoAte WHERE Id=1 AND ProvisionadaEm IS NULL "
            "AND CodigoConsumidoEm IS NULL",
            sha256(codigo.encode("ascii")).digest(),
        ).fetchval()
        if validade is None:
            raise InstalacaoJaConcluida("Estado da instalacao alterado")
        auditoria.registrar(
            autor, "LOCAL_EMITIR_CODIGO", "authlocal.Instalacao", "1", None,
            {"Motivo": motivo, "ValidoAteUTC": validade,
             "SubstituiCodigoPendente": instalacao.CodigoHash is not None},
            None, cur=cur,
        )
    return CodigoInstalacao(codigo=codigo, valida_ate=validade)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Emitir codigo temporario para a primeira instalacao do administrador local. Sem recuperacao ou reset."
    )
    sub = p.add_subparsers(dest="comando", required=True)
    emissao = sub.add_parser("emitir-codigo", help="Codigo de uso unico, valido por 15 minutos.")
    emissao.add_argument("--operador", required=True, help="Identificacao do operador registrada na auditoria.")
    emissao.add_argument("--motivo", required=True, help="Justificativa registrada na auditoria.")
    emissao.add_argument("--dry-run", action="store_true", help="Conferir estado e permissoes sem emitir nem substituir codigo.")
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    try:
        if not args.dry_run and (not sys.stdin.isatty() or not sys.stdout.isatty()):
            print("Emissao exige terminal interativo privado; nao redirecione o codigo para arquivos ou logs.",
                  file=sys.stderr)
            return 2
        from .config import get_settings
        from .local_repositorio import chave_local

        settings = get_settings()
        if settings.auth_mode != "oidc":
            raise ValueError("Use o modo gerenciado oidc; nao use dev para instalar acesso local")
        chave_local()
        resultado = emitir_codigo(args.operador, args.motivo, dry_run=args.dry_run)
        if resultado is None:
            print("Instalacao ainda disponivel e identidade SQL autorizada. Nenhum codigo foi emitido.")
            return 0
        print("Abra " + settings.public_origin + "/instalacao")
        print("Codigo de uso unico, valido por 15 minutos (UTC: " + resultado.valida_ate.isoformat() + "):")
        print(resultado.codigo)
        print("Informe somente no portal do Farol. Nao envie o codigo em mensagens nem o grave em logs.")
        return 0
    except InstalacaoJaConcluida:
        print("A conta local ja foi provisionada. Nova emissao e recuperacao por este comando sao recusadas.",
              file=sys.stderr)
        return 3
    except PermissaoInstalacaoNecessaria:
        print("Permissao SQL operacional necessaria. A identidade do backend nao pode emitir codigos.",
              file=sys.stderr)
        return 4
    except (KeyboardInterrupt, EOFError):
        print("Operacao interrompida. Consulte a auditoria antes de emitir outro codigo.", file=sys.stderr)
        return 2
    except Exception:
        # Erros de conexao/SQL/configuracao podem conter segredos; sem traceback.
        print("Emissao nao concluida. Confira a chave local, o modo oidc, a migracao e as permissoes SQL.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
