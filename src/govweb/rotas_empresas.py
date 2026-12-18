"""Cadastro de empresas do inventario; leitura publica autenticada e escrita ADMIN."""
from __future__ import annotations

import pyodbc
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from . import auditoria
from .acesso_contexto import predicado_contexto_fonte
from .acesso_http import exigir_recurso, predicado_fonte, travar_politica_escrita
from .autorizacao import Acao, Recurso, TipoEscopo
from .db import leitura_snapshot, linhas_como_dict, transacao
from .esquemas import RESPOSTAS_ESCRITA
from .seguranca import Usuario, obter_usuario_atual

router = APIRouter(tags=["Coleta"], dependencies=[Depends(obter_usuario_atual)],
                   responses=RESPOSTAS_ESCRITA)


class DadosEmpresa(BaseModel):
    nome: str = Field(min_length=1, max_length=128)
    esta_ativa: bool = True

    @field_validator("nome", mode="before")
    @classmethod
    def normalizar_nome(cls, valor):
        return valor.strip() if isinstance(valor, str) else valor


class EditarEmpresa(DadosEmpresa):
    versao_esperada: str = Field(pattern=r"^e1:[0-9A-Fa-f]{16}$")


class Empresa(BaseModel):
    EmpresaId: int
    Nome: str
    EstaAtiva: bool
    VersaoEmpresa: str


class ListaEmpresas(BaseModel):
    itens: list[Empresa]


def _ler(cur, empresa_id: int) -> dict:
    cur.execute("SELECT EmpresaId, Nome, EstaAtiva, VersaoEmpresa "
                "FROM pub.vEmpresa WHERE EmpresaId=?", empresa_id)
    itens = linhas_como_dict(cur)
    if not itens:
        raise HTTPException(404, "Empresa não encontrada")
    return itens[0]


@router.get("/empresas", response_model=ListaEmpresas)
def listar_empresas(usuario: Usuario = Depends(obter_usuario_atual)) -> ListaEmpresas:
    where, params = "", []
    if getattr(usuario, "politica", None) is not None:
        try:
            exigir_recurso(usuario, Acao.ADMIN_EMPRESAS, Recurso(TipoEscopo.GLOBAL))
        except HTTPException as exc:
            if exc.status_code != 403:
                raise
            predicado, params = predicado_contexto_fonte(usuario, "f.FonteId")
            where = f"WHERE EXISTS(SELECT 1 FROM ctrl.Fonte AS f WHERE f.EmpresaId=e.EmpresaId AND ({predicado}))"
    else:
        # Valida modo dev explicito; ausencia de politica em OIDC nunca amplia.
        predicado_fonte(usuario, "fonte.ler", "f.FonteId")
    with leitura_snapshot() as cur:
        cur.execute("SELECT EmpresaId, Nome, EstaAtiva, VersaoEmpresa "
                    f"FROM pub.vEmpresa AS e {where} ORDER BY Nome, EmpresaId", *params)
        return ListaEmpresas(itens=linhas_como_dict(cur))


@router.post("/gestao/empresas", status_code=201, response_model=Empresa)
def criar_empresa(corpo: DadosEmpresa, request: Request,
                  usuario: Usuario = Depends(obter_usuario_atual)) -> Empresa:
    with transacao() as cur:
        travar_politica_escrita(usuario, cur)
        exigir_recurso(usuario, Acao.ADMIN_EMPRESAS, Recurso(TipoEscopo.GLOBAL))
        try:
            cur.execute("INSERT INTO ctrl.Empresa (Nome, EstaAtiva) "
                        "OUTPUT INSERTED.EmpresaId VALUES (?,?)",
                        corpo.nome, corpo.esta_ativa)
            empresa_id = int(cur.fetchone()[0])
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, {"codigo": "EMPRESA_NOME_REPETIDO", "mensagem": "Já existe uma empresa com esse nome"}) from exc
        depois = _ler(cur, empresa_id)
        auditoria.registrar(usuario, "CRIAR_EMPRESA", "ctrl.Empresa", str(empresa_id),
                            antes=None, depois=depois,
                            correlacao_id=getattr(request.state, "correlacao_id", None), cur=cur)
    return Empresa(**depois)


@router.put("/gestao/empresas/{empresa_id}", response_model=Empresa)
def editar_empresa(empresa_id: int, corpo: EditarEmpresa, request: Request,
                   usuario: Usuario = Depends(obter_usuario_atual)) -> Empresa:
    with transacao() as cur:
        travar_politica_escrita(usuario, cur)
        exigir_recurso(usuario, Acao.ADMIN_EMPRESAS, Recurso(TipoEscopo.GLOBAL))
        antes = _ler(cur, empresa_id)
        try:
            atualizada = cur.execute(
                "UPDATE ctrl.Empresa SET Nome=?, EstaAtiva=? "
                "OUTPUT INSERTED.EmpresaId WHERE EmpresaId=? AND VersaoEmpresa=?",
                corpo.nome, corpo.esta_ativa, empresa_id,
                bytes.fromhex(corpo.versao_esperada[3:]),
            ).fetchone()
        except pyodbc.IntegrityError as exc:
            raise HTTPException(409, {"codigo": "EMPRESA_NOME_REPETIDO", "mensagem": "Já existe uma empresa com esse nome"}) from exc
        if atualizada is None:
            raise HTTPException(409, {"codigo": "EMPRESA_VERSAO_DIVERGENTE", "mensagem": "A empresa foi alterada; recarregue antes de salvar"})
        depois = _ler(cur, empresa_id)
        auditoria.registrar(usuario, "EDITAR_EMPRESA", "ctrl.Empresa", str(empresa_id),
                            antes=antes, depois=depois,
                            correlacao_id=getattr(request.state, "correlacao_id", None), cur=cur)
    return Empresa(**depois)
