"""Prévia e download de diagnóstico da fonte inteira, com exportação auditada."""
from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from . import auditoria, diagnostico
from .acesso_http import exigir_recurso, resolver_fonte, travar_politica_escrita
from .autorizacao import Acao
from .db import leitura_snapshot, linhas_como_dict, transacao
from .esquemas import RESPOSTAS_COMUNS
from .seguranca import obter_usuario_atual

router = APIRouter(dependencies=[Depends(obter_usuario_atual)], responses=RESPOSTAS_COMUNS)
_MAX_ID = 9_223_372_036_854_775_807


class SelecaoDiagnostico(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fonte_id: int | None = Field(default=None, strict=True, gt=0, le=2_147_483_647)
    execucao_id: int | None = Field(default=None, strict=True, gt=0, le=_MAX_ID)
    inicio: AwareDatetime | None = None
    fim: AwareDatetime | None = None

    @model_validator(mode="after")
    def recorte_exclusivo(self):
        if (self.fonte_id is None) == (self.execucao_id is None):
            raise ValueError("Escolha uma fonte ou uma execução")
        if self.execucao_id is not None:
            if self.inicio is not None or self.fim is not None:
                raise ValueError("Execução específica não aceita período")
        else:
            if self.inicio is None or self.fim is None:
                raise ValueError("Informe início e fim com fuso horário")
            self.inicio = self.inicio.astimezone(UTC)
            self.fim = self.fim.astimezone(UTC)
            if not timedelta(0) < self.fim - self.inicio <= timedelta(days=30):
                raise ValueError("O período deve ser maior que zero e de até 30 dias")
        return self


class CorpoPacoteDiagnostico(BaseModel):
    model_config = ConfigDict(extra="forbid")

    selecao: SelecaoDiagnostico
    assinatura_previa: str = Field(pattern=r"^[a-f0-9]{64}$")


def _resolver(cur, usuario, selecao: SelecaoDiagnostico, *, exportar=False, bloquear=False):
    fonte_id = selecao.fonte_id
    if selecao.execucao_id is not None:
        # Nunca inclui rotinas internas sem fonte, mesmo para administrador global.
        row = cur.execute("SELECT FonteId FROM pub.vExecucaoDetalhe WHERE ExecucaoId=?",
                          selecao.execucao_id).fetchone()
        if row is None or row[0] is None:
            raise HTTPException(404, "Recurso não encontrado")
        fonte_id = int(row[0])
    recurso = resolver_fonte(usuario, Acao.OPERACAO_LER, fonte_id, cur=cur, bloquear=bloquear)
    if exportar:
        exigir_recurso(usuario, Acao.DADOS_EXPORTAR, recurso)
    return recurso


def _pode_exportar(usuario, recurso) -> bool:
    try:
        exigir_recurso(usuario, Acao.DADOS_EXPORTAR, recurso)
        return True
    except HTTPException as exc:
        if exc.status_code not in {403, 404}:
            raise
        return False


@router.get("/operacao/diagnostico/previa", tags=["Operacao"],
            summary="Revisar o conteúdo seguro do diagnóstico de uma fonte")
def previa_diagnostico(
    response: Response,
    fonte_id: int | None = Query(default=None, gt=0, le=2_147_483_647),
    execucao_id: int | None = Query(default=None, gt=0, le=_MAX_ID),
    dias: int | None = Query(default=None, ge=1, le=30),
    usuario=Depends(obter_usuario_atual),
) -> dict:
    if (fonte_id is None) == (execucao_id is None) or (execucao_id is not None and dias is not None):
        raise HTTPException(422, "Escolha uma fonte e período ou uma execução específica")
    agora = datetime.now(UTC).replace(microsecond=0)
    selecao = SelecaoDiagnostico(
        fonte_id=fonte_id, execucao_id=execucao_id,
        inicio=agora - timedelta(days=dias or 7) if fonte_id is not None else None,
        fim=agora if fonte_id is not None else None,
    )
    with leitura_snapshot() as cur:
        recurso = _resolver(cur, usuario, selecao)
        documento = diagnostico.coletar(cur, selecao, recurso.fonte_id)
        cur.execute("SELECT FonteId,NomeFonte,Ambiente,NomeServidor,TipoFonte "
                    "FROM pub.vFonte WHERE FonteId=?", recurso.fonte_id)
        fonte = linhas_como_dict(cur)[0]
    response.headers["Cache-Control"] = "no-store"
    return {
        "versao_contrato": 1, "gerado_em": agora, "fonte": fonte,
        "selecao": selecao.model_dump(mode="json"), "assinatura_previa": diagnostico.assinatura_previa(documento),
        "pode_baixar": _pode_exportar(usuario, recurso),
        **diagnostico.projetar_previa(documento),
    }


@router.post("/operacao/diagnostico/pacote", tags=["Operacao"],
             summary="Baixar diagnóstico seguro, limitado e auditado", response_class=Response,
             responses={200: {"description": "ZIP com relatório e JSON seguro",
                              "content": {"application/zip": {"schema": {"type": "string", "format": "binary"}}}}})
def baixar_pacote_diagnostico(corpo: CorpoPacoteDiagnostico, request: Request,
                             usuario=Depends(obter_usuario_atual)) -> Response:
    with leitura_snapshot() as cur:
        recurso = _resolver(cur, usuario, corpo.selecao, exportar=True)
        documento = diagnostico.coletar(cur, corpo.selecao, recurso.fonte_id)
    assinatura_previa = diagnostico.assinatura_previa(documento)
    if not hmac.compare_digest(assinatura_previa, corpo.assinatura_previa):
        raise HTTPException(409, "O diagnóstico mudou. Atualize a prévia antes de baixar")
    agora = datetime.now(UTC)
    pacote = diagnostico.gerar_zip(documento, agora)
    # Revalida a política e o ambiente da fonte imediatamente antes da auditoria.
    # Falha de registro nunca entrega um download sem trilha.
    with transacao() as cur:
        travar_politica_escrita(usuario, cur)
        _resolver(cur, usuario, corpo.selecao, exportar=True, bloquear=True)
        auditoria.registrar(
            usuario, "EXPORTAR_DIAGNOSTICO", "ctrl.Fonte", str(recurso.fonte_id),
            antes=None, depois={"versao_contrato": 1, "assinatura": diagnostico.assinatura(documento),
                                "assinatura_previa": assinatura_previa,
                                "execucoes": documento["resumo"]["execucoes"],
                                "limitado": documento["resumo"]["limitado"], "bytes": len(pacote)},
            correlacao_id=getattr(request.state, "correlacao_id", None), cur=cur,
        )
    return Response(pacote, media_type="application/zip", headers={
        "Content-Disposition": 'attachment; filename="farol-diagnostico.zip"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    })
