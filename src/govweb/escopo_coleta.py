"""Politica operacional por fonte e descoberta privada; independente do RBAC por banco."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import acesso_gestao as acl
from .db import linhas_como_dict

LIMITE_BANCOS = 1000


class EscopoBancos(BaseModel):
    model_config = ConfigDict(extra="forbid")
    modo: Literal["TODOS", "SELECIONADOS"] = "TODOS"
    bancos: list[str] = Field(default_factory=list, max_length=LIMITE_BANCOS)
    descoberta_solicitacao_id: int | None = Field(default=None, gt=0)

    @field_validator("bancos")
    @classmethod
    def nomes_exatos(cls, value):
        if any(not v or len(v.encode("utf-16-le")) > 256 or "\x00" in v for v in value):
            raise ValueError("Nome de banco invalido")
        if len(set(value)) != len(value):
            raise ValueError("Selecione cada banco uma unica vez")
        return sorted(value)

    @model_validator(mode="after")
    def modo_coerente(self):
        if self.modo == "TODOS" and self.bancos:
            raise ValueError("O modo Todos nao recebe uma lista de bancos")
        return self


class EditarEscopoBancos(EscopoBancos):
    versao_esperada: str = Field(pattern=r"^e1:[0-9A-Fa-f]{16}$")


def ler_politica(cur, fonte_id: int, *, bloquear=False) -> dict:
    hint = " WITH (UPDLOCK,HOLDLOCK)" if bloquear else ""
    row = cur.execute(
        "SELECT Modo,BancosJson,CONVERT(BINARY(8),VersaoEscopo) "
        f"FROM ctrl.FonteEscopoColeta{hint} WHERE FonteId=?", fonte_id,
    ).fetchone()
    return {"modo": row[0] if row else "TODOS", "bancos": json.loads(row[1]) if row else [],
            "versao_escopo": "e1:" + (bytes(row[2]).hex().upper() if row else "0000000000000000")}


def solicitar_descoberta(cur, solicitacao_id: int) -> None:
    cur.execute(
        "IF NOT EXISTS (SELECT 1 FROM ctrl.DescobertaBancosSolicitacao WITH (UPDLOCK,HOLDLOCK) "
        "WHERE SolicitacaoId=?) INSERT ctrl.DescobertaBancosSolicitacao(SolicitacaoId) VALUES(?)",
        solicitacao_id, solicitacao_id,
    )


def ler_descoberta(cur, usuario, solicitacao_id: int, *, contexto: dict | None = None) -> dict:
    permitido, params = acl.predicado_solicitacao(usuario)
    cur.execute(
        "SELECT s.SolicitacaoId,s.ServidorAlvo,s.CredencialId,s.Status,s.ResultadoResumo,"
        "s.ConsumidaEm,d.Estado,d.BancosJson,d.CapturadoEm,a.Ambiente,a.FonteId "
        "FROM ctrl.SolicitacaoExecucao s "
        "JOIN ctrl.DescobertaBancosSolicitacao d ON d.SolicitacaoId=s.SolicitacaoId "
        "LEFT JOIN web.AutorizacaoSolicitacao a ON a.SolicitacaoId=s.SolicitacaoId "
        "WHERE s.SolicitacaoId=? AND s.Dominio='TESTE_CONEXAO' AND s.SolicitadoPor=? "
        f"AND ({permitido})", solicitacao_id, usuario.email, *params,
    )
    rows = linhas_como_dict(cur)
    if not rows:
        raise HTTPException(404, "Descoberta nao encontrada ou acesso indisponivel")
    row = rows[0]
    if contexto is not None:
        if (str(row["ServidorAlvo"]).strip().lower() != contexto["servidor"].strip().lower()
                or row["CredencialId"] != contexto["credencial_id"]
                or (acl.moderno(usuario) and (row["Ambiente"] != contexto["ambiente"].upper()
                    or row["FonteId"] != contexto.get("fonte_id")))):
            raise HTTPException(422, "Refaca a descoberta para esta fonte e credencial")
    observado = row["CapturadoEm"]
    if observado is not None:
        observado = observado.replace(tzinfo=UTC)
    consumida = row["ConsumidaEm"]
    expira = consumida.replace(tzinfo=UTC) + timedelta(minutes=10) if consumida else None
    estado = row["Estado"]
    if row["Status"] in ("PENDENTE", "EXECUTANDO"):
        estado = "PENDENTE"
    elif row["Status"] != "CONSUMIDA" or not str(row["ResultadoResumo"] or "").startswith("OK:"):
        estado = "INDISPONIVEL"
    elif expira is None or datetime.now(UTC) >= expira:
        estado = "EXPIRADA"
    itens = json.loads(row["BancosJson"]) if estado == "DISPONIVEL" else []
    return {"versao_contrato": 1, "solicitacao_id": solicitacao_id, "estado": estado,
            "observado_em": observado, "expira_em": expira, "itens": itens,
            "total": len(itens), "limite": LIMITE_BANCOS}


def gravar_politica(cur, usuario, fonte_id: int, corpo: EscopoBancos, contexto: dict,
                    *, versao_esperada: str | None = None) -> tuple[dict, dict]:
    antes = ler_politica(cur, fonte_id, bloquear=True)
    if versao_esperada is not None and antes["versao_escopo"].upper() != versao_esperada.upper():
        raise HTTPException(409, {"codigo": "ESCOPO_COLETA_DIVERGENTE",
                                "mensagem": "A selecao mudou; recarregue antes de salvar"})
    adicionados = set(corpo.bancos) - set(antes["bancos"])
    if adicionados:
        if corpo.descoberta_solicitacao_id is None:
            raise HTTPException(422, "Atualize a lista de bancos antes de ampliar a selecao")
        descoberta = ler_descoberta(cur, usuario, corpo.descoberta_solicitacao_id, contexto=contexto)
        disponiveis = {b["nome"] for b in descoberta["itens"] if b["elegivel"]}
        if descoberta["estado"] != "DISPONIVEL" or not adicionados <= disponiveis:
            raise HTTPException(422, "A selecao exige uma descoberta recente dos bancos elegiveis")
    if corpo.modo != antes["modo"] or corpo.bancos != antes["bancos"]:
        cur.execute(
            "UPDATE ctrl.FonteEscopoColeta SET Modo=?,BancosJson=? WHERE FonteId=?; "
            "IF @@ROWCOUNT=0 INSERT ctrl.FonteEscopoColeta(FonteId,Modo,BancosJson) VALUES(?,?,?)",
            corpo.modo, json.dumps(corpo.bancos, ensure_ascii=False), fonte_id,
            fonte_id, corpo.modo, json.dumps(corpo.bancos, ensure_ascii=False),
        )
    return antes, ler_politica(cur, fonte_id)
