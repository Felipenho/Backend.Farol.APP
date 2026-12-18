"""Consulta/edicao da selecao de bancos com CAS independente da conexao."""
from __future__ import annotations

import json
from datetime import UTC

from fastapi import APIRouter, Depends, HTTPException, Path, Request

from . import acesso_gestao as acl
from . import auditoria
from .acesso_http import predicado_fonte
from .db import leitura_snapshot, linhas_como_dict, transacao
from .escopo_coleta import EditarEscopoBancos, gravar_politica, ler_descoberta, ler_politica
from .rotas_gestao import _fonte_por_id
from .seguranca import Usuario, obter_usuario_atual

router = APIRouter(prefix="/gestao", tags=["Gestao"], dependencies=[Depends(obter_usuario_atual)])


def _ler_autorizado(cur, usuario, fonte_id):
    gerir, p1 = predicado_fonte(usuario, "fonte.gerir", "f.FonteId")
    operar, p2 = predicado_fonte(usuario, "operacao.ler", "f.FonteId")
    if not cur.execute(
        f"SELECT 1 FROM ctrl.Fonte f WHERE f.FonteId=? AND (({gerir}) OR ({operar}))",
        fonte_id, *p1, *p2,
    ).fetchone():
        raise HTTPException(404, "Fonte nao encontrada ou acesso indisponivel")


def _resposta(cur, fonte_id):
    politica = ler_politica(cur, fonte_id)
    cur.execute(
        "SELECT TOP(1001) NomeBanco,DescricaoEstado,EhSistema,EhSnapshot,ObservadoEmUtc AS ObservadoEm "
        "FROM pub.vInventarioSqlServer WHERE FonteId=? AND SituacaoObservacao='OBSERVADO' "
        "ORDER BY NomeBanco",
        fonte_id,
    )
    observados = linhas_como_dict(cur)
    bancos = []
    for banco in observados[:1000]:
        motivo = ("SISTEMA" if banco["EhSistema"] else "SNAPSHOT" if banco["EhSnapshot"]
                  else "NAO_ONLINE" if banco["DescricaoEstado"] != "ONLINE" else None)
        selecionado = politica["modo"] == "TODOS" or banco["NomeBanco"] in politica["bancos"]
        bancos.append({"nome": banco["NomeBanco"], "estado": banco["DescricaoEstado"],
                       "elegivel": motivo is None, "motivo": motivo,
                       "selecionado": selecionado and motivo is None})
    row = cur.execute(
        "SELECT TOP(1) CicloId,EscopoColetaModo,EscopoColetaBancosJson FROM ctrl.CicloColeta "
        "WHERE FonteId=? AND EncerradoEm IS NULL ORDER BY CicloId DESC", fonte_id,
    ).fetchone()
    return {"versao_contrato": 1, **politica, "aplicacao": "PROXIMO_CICLO",
            "ciclo_em_andamento": {"ciclo_id": int(row[0]), "modo": row[1],
                                    "bancos": json.loads(row[2])} if row else None,
            "bancos_observados": bancos,
            "observado_em": observados[0]["ObservadoEm"].replace(tzinfo=UTC) if observados else None,
            "origem_observacao": "INVENTARIO" if observados else "SEM_OBSERVACAO",
            "lista_limitada": len(observados) > 1000}


@router.get("/fontes/{fonte_id}/escopo-coleta")
def obter_escopo_coleta(fonte_id: int = Path(gt=0), usuario: Usuario = Depends(obter_usuario_atual)):
    with leitura_snapshot() as cur:
        _ler_autorizado(cur, usuario, fonte_id)
        return _resposta(cur, fonte_id)


@router.put("/fontes/{fonte_id}/escopo-coleta")
def editar_escopo_coleta(corpo: EditarEscopoBancos, request: Request,
                        fonte_id: int = Path(gt=0), usuario: Usuario = Depends(acl.usuario_gestao)):
    with transacao() as cur:
        acl.alvo(usuario, cur, "fonte.gerir", fonte_id)
        fonte = _fonte_por_id(cur, fonte_id)
        antes, depois = gravar_politica(
            cur, usuario, fonte_id, corpo,
            {"servidor": fonte["NomeServidor"], "credencial_id": fonte["CredencialId"],
             "ambiente": fonte["Ambiente"], "fonte_id": fonte_id},
            versao_esperada=corpo.versao_esperada,
        )
        if antes != depois:
            auditoria.registrar(usuario, "EDITAR_ESCOPO_COLETA", "ctrl.FonteEscopoColeta", str(fonte_id),
                                antes=antes, depois=depois,
                                correlacao_id=getattr(request.state, "correlacao_id", None), cur=cur)
        return _resposta(cur, fonte_id)


@router.get("/solicitacoes/{solicitacao_id}/bancos")
def obter_descoberta_bancos(solicitacao_id: int = Path(gt=0),
                           usuario: Usuario = Depends(acl.usuario_gestao)):
    with leitura_snapshot() as cur:
        return ler_descoberta(cur, usuario, solicitacao_id)
