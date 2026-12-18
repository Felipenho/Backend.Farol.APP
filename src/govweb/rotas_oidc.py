"""Login OIDC interno e administracao de revisoes; segredos nunca saem pelo /api."""
from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool, model_validator

from . import hierarquia_administrativa as hierarquia
from . import oidc_admissao
from . import oidc_fluxo as fluxo
from . import oidc_repositorio as repositorio
from .acesso_repositorio import UltimoAdministradorError
from .config import get_settings
from .db import cursor, leitura_snapshot
from .identidade import Usuario
from .identidade_repositorio import registrar_identidade_verificada
from .oidc_runtime import (
    autenticar_oidc,
    autorizador_ativacao,
    callback_uri,
    configuracao_rede,
    exigir_admin_sso,
    exigir_instalacao_operacional,
    exigir_modo_oidc,
    obter_sessao_autenticada_no_cursor,
    referencia_sessao,
    sessao_publica,
    usuario_de_sessao,
    validar_canal_bff,
    validar_origem,
)
from .seguranca import _jit_usuario, obter_usuario_atual

interno = APIRouter(prefix="/internal/oidc", include_in_schema=False,
                    dependencies=[Depends(validar_canal_bff)])
router = APIRouter(prefix="/admin/sso", tags=["Administracao"],
                   dependencies=[Depends(exigir_modo_oidc)])


class Corpo(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Inicio(Corpo):
    finalidade: Literal["LOGIN", "TESTE"] = "LOGIN"
    vinculo: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class Retorno(Inicio):
    state: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")
    code: str | None = Field(default=None, min_length=1, max_length=16384)
    error: str | None = Field(default=None, min_length=1, max_length=256)

    @model_validator(mode="after")
    def resposta_unica(self):
        if (self.code is None) == (self.error is None):
            raise ValueError("Retorno exige codigo ou cancelamento")
        return self


class Revisao(Corpo):
    versao_esperada: int = Field(ge=0)
    nome: str = Field(min_length=1, max_length=128)
    issuer: str = Field(min_length=1, max_length=2048)
    client_id: str = Field(min_length=1, max_length=512)
    segredo: SecretStr = Field(min_length=1, max_length=8192)
    scopes: list[str] = Field(default_factory=lambda: ["openid", "profile", "email"], max_length=20)
    metodo_autenticacao: Literal["client_secret_post", "client_secret_basic"] = "client_secret_post"


class Ativacao(Corpo):
    revisao_id: int = Field(gt=0)
    versao_esperada: int = Field(ge=0)
    revisao_acl: int = Field(ge=0)
    conceder_admin_testado: StrictBool = False
    teste_id: UUID | None = None


def _executar(chamada: Callable):
    try:
        return chamada()
    except hierarquia.ProprietarioNecessarioError as exc:
        raise HTTPException(403, {"codigo": exc.codigo, "mensagem": str(exc)}) from exc
    except UltimoAdministradorError:
        raise HTTPException(409, "O provedor precisa de uma pessoa ativa com acesso direto de administrador global, sem expiracao") from None
    except repositorio.TransicaoOidcOcupada:
        raise HTTPException(409, "Aguarde as coletas terminarem e atualize os coletores antes de ativar") from None
    except repositorio.VersaoOidcDivergente:
        raise HTTPException(409, "A configuracao ou as permissoes mudaram; atualize e refaca o teste") from None
    except (repositorio.FluxoOidcInvalido, fluxo.FalhaOidc):
        raise HTTPException(400, "O login corporativo nao foi concluido; inicie novamente") from None
    except ValueError:
        raise HTTPException(422, "Configuracao de login corporativo invalida") from None


def _material(revisao_id: int):
    material = repositorio.obter_material_login(
        revisao_id, chave=get_settings().sso_key.get_secret_value(),
    )
    politica, transporte = configuracao_rede()
    descoberta = fluxo.descobrir(material.configuracao, revisao_id=revisao_id,
                                criar_transporte=transporte, validar_url=politica.validar_url)
    return material, descoberta, politica, transporte


@interno.post("/iniciar")
def iniciar(corpo: Inicio, request: Request):
    validar_origem(request)
    autor = None
    if corpo.finalidade == "TESTE":
        autor = autenticar_oidc(request)
        exigir_admin_sso(autor)

    def executar():
        with cursor() as cur:
            exigir_instalacao_operacional(cur)
        estado = repositorio.ler_configuracao()
        revisao = estado["ativa" if corpo.finalidade == "LOGIN" else "candidata"]
        if revisao is None:
            raise HTTPException(409, "Nao ha provedor preparado para este fluxo")
        material, descoberta, politica, _ = _material(revisao["revisao_id"])
        inicio = repositorio.criar_transacao(
            revisao["revisao_id"], corpo.vinculo, chave=get_settings().sso_key.get_secret_value(),
            finalidade=corpo.finalidade,
            iniciador_sujeito_id=autor.sujeito_id if autor else None,
            vinculo_iniciador=referencia_sessao(request) if autor else None,
        )
        url = fluxo.criar_url_login(
            material, inicio, descoberta, redirect_uri=callback_uri(corpo.finalidade),
            origem_publica=get_settings().public_origin, validar_url=politica.validar_url,
        )
        return {"authorization_url": url, "valida_ate": inicio.valida_ate}
    try:
        with oidc_admissao.admitir(request):
            return _executar(executar)
    except oidc_admissao.LimiteAdmissaoOidc as exc:
        raise HTTPException(429, "Muitas tentativas de login; aguarde antes de tentar novamente",
                            headers={"Retry-After": str(exc.retry_after)}) from None
    except HTTPException:
        raise
    except Exception:
        logging.getLogger("govweb.oidc_runtime").warning("Inicio OIDC temporariamente indisponivel")
        raise HTTPException(503, "Login corporativo temporariamente indisponivel") from None


@interno.post("/callback")
def callback(corpo: Retorno, request: Request):
    def executar():
        # Consumo confirmado ANTES de discovery/troca; timeout nao permite replay.
        contexto = repositorio.consumir_transacao(
            corpo.state, corpo.vinculo, finalidade=corpo.finalidade,
            chave=get_settings().sso_key.get_secret_value(),
        )
        if corpo.error is not None:
            raise HTTPException(401, "Login cancelado pelo provedor")
        material, descoberta, politica, transporte = _material(contexto.revisao_id)
        identidade = fluxo.concluir_login(
            material, contexto, descoberta, codigo=corpo.code,
            redirect_uri=callback_uri(corpo.finalidade), origem_publica=get_settings().public_origin,
            criar_transporte=transporte, validar_url=politica.validar_url,
        )
        argumentos = dict(issuer=identidade.issuer, subject=identidade.subject,
                          claims=identidade.claims, expira_prova_oidc=identidade.expira_em,
                          chave=get_settings().sso_key.get_secret_value())
        if corpo.finalidade == "TESTE":
            # Prova de teste nao registra pessoa, sessao, nem grants.
            with cursor() as cur:
                revisao_acl = int(cur.execute(
                    "SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1",
                ).fetchval())
            repositorio.registrar_prova_teste(contexto, revisao_acl=revisao_acl, rotulo=identidade.rotulo, **argumentos)
            return {"finalidade": "TESTE", "concluido": True}
        registrar_identidade_verificada(
            identidade.issuer, identidade.subject, identidade.rotulo,
            correlacao_id=getattr(request.state, "correlacao_id", None),
        )
        sessao = repositorio.emitir_sessao(contexto, **argumentos)
        # Espelho de ultimo login para Administracao/Usuarios; nunca autoriza.
        # A autoridade de pessoas/grants continua nas tabelas de ACL.
        try:
            with leitura_snapshot() as cur:
                atual = repositorio.obter_sessao_no_cursor(
                    cur, sessao.token, chave=get_settings().sso_key.get_secret_value(),
                )
                if atual is not None:
                    usuario = usuario_de_sessao(cur, atual)
            if atual is not None:
                _jit_usuario(usuario)
        except Exception:
            logging.getLogger("govweb.oidc_runtime").warning("Espelho do ultimo login OIDC indisponivel")
        return {"finalidade": "LOGIN", "session_token": sessao.token,
                "csrf_token": sessao.csrf, "valida_ate": sessao.valida_ate}
    return _executar(executar)


@interno.get("/sessao")
def sessao(request: Request):
    usuario = autenticar_oidc(request)
    publico = sessao_publica(usuario, request.state.sessao_oidc_valida_ate)
    publico.update(getattr(request.state, "sessao_local_publica", {}))
    return publico


@interno.post("/logout", status_code=204)
def logout(request: Request):
    autenticar_oidc(request)
    from .local_repositorio import revogar_sessao as revogar_local

    revogar_local(referencia_sessao(request))
    repositorio.revogar_sessao(referencia_sessao(request))


@router.get("")
def configuracao(request: Request, usuario: Usuario = Depends(obter_usuario_atual)):
    exigir_admin_sso(usuario)
    estado = repositorio.ler_configuracao()
    with leitura_snapshot() as cur:
        proprietario = hierarquia.proprietario_no_cursor(cur, usuario)
    estado["pode_ativar"] = proprietario
    estado["motivo_bloqueio_ativacao"] = None if proprietario else hierarquia.PROPRIETARIO_NECESSARIO
    prova = repositorio.ultima_prova_teste(usuario, referencia_sessao(request), chave=get_settings().sso_key.get_secret_value())
    estado["teste"] = ({k: v for k, v in prova.items() if k != "prova_id"} | {"concluido": True, "teste_id": prova["prova_id"]}
                       if prova else None)
    return estado


@router.post("/revisoes", status_code=201)
def criar_revisao(corpo: Revisao, request: Request, usuario: Usuario = Depends(obter_usuario_atual)):
    exigir_admin_sso(usuario)

    def executar():
        config = repositorio.ConfiguracaoOidc(
            corpo.nome, corpo.issuer, corpo.client_id, tuple(corpo.scopes), corpo.metodo_autenticacao,
        )
        politica, transporte = configuracao_rede()
        # Validar discovery/limites antes de persistir; nenhuma rede sob lock SQL.
        fluxo.descobrir(config, revisao_id=1, criar_transporte=transporte, validar_url=politica.validar_url)
        referencia = referencia_sessao(request)

        def validar_autor(cur, autor):
            sessao = obter_sessao_autenticada_no_cursor(
                cur, referencia, chave=get_settings().sso_key.get_secret_value(),
            )
            if sessao is None or "farol:" + sessao["pessoa_id"] != autor.sujeito_id:
                raise HTTPException(401, "Sessao iniciadora indisponivel")
            exigir_admin_sso(usuario_de_sessao(cur, sessao))

        return repositorio.criar_revisao(
            config, corpo.segredo.get_secret_value(), chave=get_settings().sso_key.get_secret_value(),
            versao_esperada=corpo.versao_esperada, autor=usuario,
            revisao_acl=usuario.politica.revisao, validar_autor=validar_autor,
        )
    return _executar(executar)


@router.post("/ativar")
def ativar(corpo: Ativacao, request: Request, usuario: Usuario = Depends(obter_usuario_atual)):
    exigir_admin_sso(usuario)

    def executar():
        with leitura_snapshot() as cur:
            if not hierarquia.proprietario_no_cursor(cur, usuario):
                raise hierarquia.ProprietarioNecessarioError(hierarquia.PROPRIETARIO_NECESSARIO)
        prova = repositorio.ultima_prova_teste(usuario, referencia_sessao(request))
        if prova is None:
            raise HTTPException(409, "Teste a conta administradora antes de ativar")
        if ((corpo.conceder_admin_testado and corpo.teste_id is None)
                or (corpo.teste_id is not None and str(corpo.teste_id) != prova["prova_id"])):
            raise HTTPException(409, "A conta testada mudou; confira a identidade e confirme novamente")
        return repositorio.ativar_revisao(
            corpo.revisao_id, versao_esperada=corpo.versao_esperada, revisao_acl=corpo.revisao_acl,
            prova_id=prova["prova_id"], autor=usuario, vinculo_iniciador=referencia_sessao(request),
            chave=get_settings().sso_key.get_secret_value(),
            validar_administradores=autorizador_ativacao(request, conceder_admin_testado=corpo.conceder_admin_testado),
        )
    return _executar(executar)
