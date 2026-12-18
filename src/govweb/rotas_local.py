"""Rotas locais somente pelo BFF; nao existe endpoint de recuperar credenciais."""
from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool, model_validator

from . import local_repositorio as repo
from .oidc_repositorio import FluxoOidcInvalido
from .oidc_runtime import (
    autenticar_oidc,
    header_unico,
    referencia_sessao,
    validar_canal_bff,
    validar_origem,
)

log = logging.getLogger("govweb.acesso_local")
interno = APIRouter(prefix="/internal/local", include_in_schema=False,
                    dependencies=[Depends(validar_canal_bff), Depends(validar_origem)])


class Corpo(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class Vinculo(Corpo):
    vinculo: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class Instalacao(Vinculo):
    codigo_instalacao: SecretStr = Field(min_length=43, max_length=43)
    senha: SecretStr = Field(min_length=20, max_length=128)
    metodo: Literal["totp", "webauthn"] = "totp"
    algoritmo: Literal["SHA1", "SHA512"] = "SHA1"


class Login(Vinculo):
    senha: SecretStr = Field(min_length=1, max_length=128)
    motivo: str = Field(default="", max_length=512)
    metodo: Literal["totp", "webauthn"] | None = None


class Reautenticacao(Vinculo):
    metodo: Literal["totp", "webauthn"] | None = None


class NovoFator(Vinculo):
    senha: SecretStr = Field(min_length=1, max_length=128)
    metodo_atual: Literal["totp", "webauthn"] | None = None
    novo_metodo: Literal["totp", "webauthn"]
    algoritmo: Literal["SHA1", "SHA512"] = "SHA1"


class RemoverFator(Vinculo):
    senha: SecretStr = Field(min_length=1, max_length=128)
    metodo_atual: Literal["totp", "webauthn"] | None = None
    fator_remover: str = Field(pattern=r"^[a-fA-F0-9-]{36}$")


class TrocaSenha(Login):
    nova_senha: SecretStr = Field(min_length=20, max_length=128)


class TrocaMfa(Vinculo):
    senha: SecretStr = Field(min_length=1, max_length=128)
    algoritmo: Literal["SHA1", "SHA512"]


class ProvaMfa(Vinculo):
    transacao: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    codigo_totp: SecretStr = Field(min_length=6, max_length=6)


class ConfirmacaoMfa(ProvaMfa):
    confirmacao_perda: StrictBool


class Conclusao(Vinculo):
    transacao: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    codigo_totp: SecretStr | None = Field(default=None, min_length=6, max_length=6)
    credencial: dict | None = None
    confirmacao_perda: StrictBool = False

    @model_validator(mode="after")
    def fator_unico(self):
        import json
        if (self.codigo_totp is None) == (self.credencial is None):
            raise ValueError("Informe somente o fator solicitado")
        if self.credencial is not None and len(json.dumps(self.credencial)) > 32768:
            raise ValueError("Resposta do autenticador excede o limite")
        return self


def _executar(chamada):
    try:
        return chamada()
    except repo.LimiteLocalExcedido:
        raise HTTPException(429, "Aguarde cinco minutos antes de tentar novamente",
                            headers={"Retry-After": "300"}) from None
    except (ValueError, FluxoOidcInvalido):
        try:
            repo.registrar_falha("credenciais_ou_desafio")
        except Exception:
            log.warning("Auditoria de acesso local indisponivel")
        log.warning("Acesso local nao concluido")
        raise HTTPException(401, "Acesso local nao concluido; confira os dados e inicie novamente") from None
    except HTTPException:
        raise
    except Exception:
        # Nao incluir excecao SQL/crypto, corpo nem traceback com material de autenticacao.
        log.warning("Servico de acesso local indisponivel")
        raise HTTPException(503, "Acesso local temporariamente indisponivel") from None


def _fatores(corpo: Conclusao) -> dict:
    return {"codigo_totp": corpo.codigo_totp.get_secret_value() if corpo.codigo_totp else None,
            "credencial": corpo.credencial}


def _sessao_local(request: Request):
    usuario = autenticar_oidc(request)
    if usuario.metodo_autenticacao != "local":
        raise HTTPException(403, "Esta acao exige a propria conta local e nova verificacao dos fatores")
    return usuario


@interno.get("/estado")
def estado():
    return _executar(repo.estado)


@interno.post("/instalacao/iniciar")
def iniciar_instalacao(corpo: Instalacao):
    return _executar(lambda: repo.iniciar_instalacao(
        corpo.codigo_instalacao.get_secret_value(), corpo.senha.get_secret_value(), corpo.metodo, corpo.vinculo,
        algoritmo=corpo.algoritmo,
    ))


@interno.post("/instalacao/concluir")
def concluir_instalacao(corpo: Conclusao):
    return _executar(lambda: repo.concluir_instalacao(
        corpo.transacao, corpo.vinculo, confirmacao_perda=corpo.confirmacao_perda, **_fatores(corpo),
    ))


@interno.post("/login/iniciar")
def iniciar_login(corpo: Login):
    return _executar(lambda: repo.iniciar_login(corpo.senha.get_secret_value(), corpo.vinculo, corpo.motivo, metodo=corpo.metodo))


@interno.post("/login/concluir")
def concluir_login(corpo: Conclusao):
    return _executar(lambda: repo.concluir_login(corpo.transacao, corpo.vinculo, **_fatores(corpo)))


@interno.post("/senha/iniciar")
def iniciar_troca_senha(corpo: TrocaSenha, request: Request):
    _sessao_local(request)
    return _executar(lambda: repo.iniciar_login(
        corpo.senha.get_secret_value(), corpo.vinculo, "Troca autenticada de senha",
        nova_senha=corpo.nova_senha.get_secret_value(), sessao=referencia_sessao(request),
        csrf=header_unico(request, "X-Farol-CSRF"), metodo=corpo.metodo,
    ))


@interno.post("/senha/concluir")
def concluir_troca_senha(corpo: Conclusao, request: Request):
    _sessao_local(request)
    return _executar(lambda: repo.concluir_login(
        corpo.transacao, corpo.vinculo, alterar_senha=True, **_fatores(corpo),
        sessao=referencia_sessao(request), csrf=header_unico(request, "X-Farol-CSRF"),
    ))


@interno.get("/credencial")
def ler_credencial(request: Request):
    _sessao_local(request)
    return _executar(lambda: repo.ler_credencial(
        sessao=referencia_sessao(request), csrf=header_unico(request, "X-Farol-CSRF"),
    ))


@interno.post("/mfa/iniciar")
def iniciar_troca_mfa(corpo: TrocaMfa, request: Request):
    _sessao_local(request)
    return _executar(lambda: repo.iniciar_troca_mfa(
        corpo.senha.get_secret_value(), corpo.vinculo, corpo.algoritmo,
        sessao=referencia_sessao(request), csrf=header_unico(request, "X-Farol-CSRF"),
    ))


@interno.post("/mfa/autorizar")
def autorizar_troca_mfa(corpo: ProvaMfa, request: Request):
    _sessao_local(request)
    return _executar(lambda: repo.autorizar_troca_mfa(
        corpo.transacao, corpo.vinculo, codigo_totp=corpo.codigo_totp.get_secret_value(),
        sessao=referencia_sessao(request), csrf=header_unico(request, "X-Farol-CSRF"),
    ))


@interno.post("/mfa/concluir")
def concluir_troca_mfa(corpo: ConfirmacaoMfa, request: Request):
    _sessao_local(request)
    return _executar(lambda: repo.concluir_troca_mfa(
        corpo.transacao, corpo.vinculo, codigo_totp=corpo.codigo_totp.get_secret_value(),
        confirmacao_perda=corpo.confirmacao_perda,
        sessao=referencia_sessao(request), csrf=header_unico(request, "X-Farol-CSRF"),
    ))


def _vinculos(request: Request) -> dict:
    _sessao_local(request)
    return {"sessao": referencia_sessao(request), "csrf": header_unico(request, "X-Farol-CSRF")}


@interno.post("/atividade")
def atividade(corpo: Corpo, request: Request):
    vinculos = _vinculos(request)
    def executar():
        atual = repo.registrar_atividade(**vinculos)
        return {k: atual[k] for k in ("valida_ate", "absoluta_ate", "perfil_local", "mfa_recente_ate")}
    return _executar(executar)


@interno.post("/reautenticacao/iniciar")
def iniciar_reautenticacao(corpo: Reautenticacao, request: Request):
    vinculos = _vinculos(request)
    return _executar(lambda: repo.iniciar_reautenticacao(corpo.vinculo, metodo=corpo.metodo, **vinculos))


@interno.post("/reautenticacao/concluir")
def concluir_reautenticacao(corpo: Conclusao, request: Request):
    vinculos = _vinculos(request)
    return _executar(lambda: repo.concluir_reautenticacao(corpo.transacao, corpo.vinculo, **_fatores(corpo), **vinculos))


@interno.post("/reserva/iniciar")
def iniciar_reserva(corpo: NovoFator, request: Request):
    vinculos = _vinculos(request)
    return _executar(lambda: repo.iniciar_gestao_fator(corpo.senha.get_secret_value(), corpo.vinculo,
        metodo_atual=corpo.metodo_atual, novo_metodo=corpo.novo_metodo, algoritmo=corpo.algoritmo, **vinculos))


@interno.post("/reserva/autorizar")
def autorizar_reserva(corpo: Conclusao, request: Request):
    vinculos = _vinculos(request)
    return _executar(lambda: repo.autorizar_novo_fator(corpo.transacao, corpo.vinculo, **_fatores(corpo), **vinculos))


@interno.post("/reserva/concluir")
def concluir_reserva(corpo: Conclusao, request: Request):
    vinculos = _vinculos(request)
    return _executar(lambda: repo.concluir_novo_fator(corpo.transacao, corpo.vinculo,
        confirmacao_perda=corpo.confirmacao_perda, **_fatores(corpo), **vinculos))


@interno.post("/remover/iniciar")
def iniciar_remocao(corpo: RemoverFator, request: Request):
    vinculos = _vinculos(request)
    return _executar(lambda: repo.iniciar_gestao_fator(corpo.senha.get_secret_value(), corpo.vinculo,
        metodo_atual=corpo.metodo_atual, fator_remover=corpo.fator_remover, **vinculos))


@interno.post("/remover/concluir")
def concluir_remocao(corpo: Conclusao, request: Request):
    vinculos = _vinculos(request)
    return _executar(lambda: repo.concluir_remocao_fator(corpo.transacao, corpo.vinculo, **_fatores(corpo), **vinculos))
