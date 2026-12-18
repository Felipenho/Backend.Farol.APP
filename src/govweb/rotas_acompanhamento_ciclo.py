"""CM09: progresso por trabalho do plano persistido, em uma unica leitura."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Path
from pydantic import BaseModel, ConfigDict

from .acesso_http import resolver_fonte
from .autorizacao import Acao
from .db import leitura_snapshot, linhas_como_dict
from .esquemas import RESPOSTAS_COMUNS
from .seguranca import obter_usuario_atual

router = APIRouter(dependencies=[Depends(obter_usuario_atual)], responses=RESPOSTAS_COMUNS)

_DOMINIOS = frozenset({"CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL"})
_ATIVOS = frozenset({"ABERTO", "COLETANDO", "PUBLICANDO", "BLOQUEADO"})
_TERMINAIS = frozenset({"CONCLUIDO", "PARCIAL", "FALHOU", "CANCELADO"})
_FASES = frozenset({"HARVEST", "STAGING_PRONTO", "PROMOCAO", "RECONCILIACAO"})
_CONTADORES = {"EXECUTANDO": "em_execucao", "AGUARDANDO": "aguardando", "CONCLUIDO": "sucesso",
               "PARCIAL": "parcial", "FALHOU": "falha", "BLOQUEADO": "bloqueado",
               "IGNORADO": "ignorado", "NAO_INICIADO": "nao_iniciado"}
_CAMPOS_CICLO = ("CicloId,FonteId,Modo,Status,CriadoEm,IniciadoEm,AtualizadoEm,EncerradoEm,"
                "PlanoVersao,TotalPrevisto,ExecucoesForaPlano")


class _DTO(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CicloAcompanhado(_DTO):
    ciclo_id: int
    fonte_id: int
    modo: str
    status: str
    plano_versao: int | None
    criado_em: datetime
    iniciado_em: datetime | None
    atualizado_em: datetime
    encerrado_em: datetime | None


class TrabalhoAcompanhado(_DTO):
    dominio: str
    ordem: int
    origem: Literal["SOLICITADO", "AUTOMATICO"]
    estado: Literal["AGUARDANDO", "NAO_INICIADO", "EXECUTANDO", "CONCLUIDO",
                    "PARCIAL", "FALHOU", "BLOQUEADO", "IGNORADO"]
    execucao_id: int | None
    fase: str | None
    encerrado_em: datetime | None


class ResumoTrabalhos(_DTO):
    previstos: int
    encerrados: int
    em_execucao: int
    aguardando: int
    sucesso: int
    parcial: int
    falha: int
    bloqueado: int
    ignorado: int
    nao_iniciado: int


class AcompanhamentoCiclo(_DTO):
    versao_contrato: Literal[1] = 1
    fonte_id: int
    lido_em: datetime
    estado: Literal["DISPONIVEL", "SEM_CICLO", "SEM_PLANO", "AMBIGUO", "INCONSISTENTE"]
    criterio: Literal["EM_ANDAMENTO", "ULTIMO_ENCERRADO"] | None = None
    ciclo: CicloAcompanhado | None = None
    trabalhos: list[TrabalhoAcompanhado] = []
    resumo: ResumoTrabalhos | None = None
    percentual_encerrado: float | None = None


def _utc(valor: datetime | None) -> datetime | None:
    """DATETIME2 do metastore representa UTC, embora o ODBC nao traga o fuso."""
    if valor is None:
        return None
    return valor.replace(tzinfo=UTC) if valor.tzinfo is None else valor.astimezone(UTC)


def montar_acompanhamento(fonte_id: int, lido_em: datetime, ciclos: list[dict],
                         trabalhos: list[dict]) -> AcompanhamentoCiclo:
    """Recebe a selecao ja autorizada; nunca deriva o denominador da fila."""
    resposta = AcompanhamentoCiclo(fonte_id=fonte_id, lido_em=_utc(lido_em), estado="SEM_CICLO")
    if not ciclos:
        return resposta
    if len(ciclos) > 1:
        resposta.estado = "AMBIGUO"
        return resposta
    ciclo = ciclos[0]
    resposta.ciclo = CicloAcompanhado(
        ciclo_id=ciclo["CicloId"], fonte_id=ciclo["FonteId"], modo=ciclo["Modo"],
        status=ciclo["Status"], plano_versao=ciclo["PlanoVersao"],
        criado_em=_utc(ciclo["CriadoEm"]), iniciado_em=_utc(ciclo["IniciadoEm"]),
        atualizado_em=_utc(ciclo["AtualizadoEm"]), encerrado_em=_utc(ciclo["EncerradoEm"]),
    )
    ativo = ciclo["EncerradoEm"] is None
    resposta.criterio = "EM_ANDAMENTO" if ativo else "ULTIMO_ENCERRADO"
    resposta.estado = "INCONSISTENTE"
    if (ciclo["FonteId"] != fonte_id or ciclo["CicloId"] <= 0
            or ciclo["Modo"] not in {"EVENTUAL", "CICLO_CONSISTENTE"}
            or ciclo["Status"] not in (_ATIVOS if ativo else _TERMINAIS)):
        return resposta
    # Execucoes legadas nao pertencem a um plano: ForaPlano pode ser positivo.
    # Essa ausencia nao e uma inconsistencia nem autoriza reconstruir um plano.
    if ciclo["PlanoVersao"] is None:
        resposta.estado = "SEM_PLANO"
        return resposta
    if (ciclo["PlanoVersao"] != 1 or not 1 <= ciclo["TotalPrevisto"] <= 6
            or ciclo["TotalPrevisto"] != len(trabalhos) or ciclo["ExecucoesForaPlano"] != 0):
        return resposta
    if ([t["Ordem"] for t in trabalhos] != list(range(1, len(trabalhos) + 1))
            or len({t["Dominio"] for t in trabalhos}) != len(trabalhos)
            or not any(t["Origem"] == "SOLICITADO" for t in trabalhos)):
        return resposta
    contadores = dict.fromkeys(_CONTADORES.values(), 0)
    itens = []
    execucoes = set()
    for trabalho in trabalhos:
        if (trabalho["CicloId"] != ciclo["CicloId"] or trabalho["FonteId"] != fonte_id
                or trabalho["Dominio"] not in _DOMINIOS
                or trabalho["Origem"] not in {"SOLICITADO", "AUTOMATICO"}
                or trabalho["Origem"] == "AUTOMATICO" and trabalho["Dominio"] != "CATALOGO"):
            return resposta
        correspondentes = trabalho["ExecucoesCorrespondentes"]
        eid, status, fim = trabalho["ExecucaoId"], trabalho["StatusExecucao"], trabalho["EncerradoEmExecucao"]
        if correspondentes == 0:
            if any(trabalho[campo] is not None for campo in (
                    "ExecucaoId", "StatusExecucao", "Fase", "EncerradoEmExecucao")):
                return resposta
            estado = "AGUARDANDO" if ativo else "NAO_INICIADO"
        elif correspondentes == 1:
            if (eid is None or eid <= 0 or eid in execucoes
                    or status not in _CONTADORES or status in {"AGUARDANDO", "NAO_INICIADO"}
                    or (status == "EXECUTANDO") != (fim is None)
                    or status == "EXECUTANDO" and not ativo):
                return resposta
            estado = status
            execucoes.add(eid)
        else:
            return resposta
        contadores[_CONTADORES[estado]] += 1
        itens.append(TrabalhoAcompanhado(
            dominio=trabalho["Dominio"], ordem=trabalho["Ordem"], origem=trabalho["Origem"],
            estado=estado, execucao_id=eid,
            fase=trabalho["Fase"] if trabalho["Fase"] in _FASES else None,
            encerrado_em=_utc(fim),
        ))
    if ciclo["Status"] == "CONCLUIDO" and any(contadores[c] for c in (
            "nao_iniciado", "falha", "bloqueado", "parcial")):
        return resposta
    previstos = len(itens)
    encerrados = previstos - contadores["em_execucao"] - contadores["aguardando"]
    resposta.estado = "DISPONIVEL"
    resposta.trabalhos = itens
    resposta.resumo = ResumoTrabalhos(previstos=previstos, encerrados=encerrados, **contadores)
    resposta.percentual_encerrado = round(100 * encerrados / previstos, 2)
    return resposta


@router.get("/fontes/{fonte_id}/acompanhamento-ciclo", tags=["Operacao"],
            response_model=AcompanhamentoCiclo)
def acompanhamento_ciclo(fonte_id: int = Path(gt=0, le=2147483647),
                         usuario=Depends(obter_usuario_atual)) -> AcompanhamentoCiclo:
    with leitura_snapshot() as cur:
        resolver_fonte(usuario, Acao.OPERACAO_LER, fonte_id, cur=cur)
        lido_em = cur.execute("SELECT SYSUTCDATETIME()").fetchval()
        # TOP 2 detecta ambiguidade sem fundir ciclos ou paginar um plano.
        cur.execute(f"SELECT TOP (2) {_CAMPOS_CICLO} FROM pub.vCicloColetaAcompanhamento "
                    "WHERE FonteId=? AND EncerradoEm IS NULL ORDER BY CicloId DESC", fonte_id)
        ciclos = linhas_como_dict(cur)
        if not ciclos:
            cur.execute(f"SELECT TOP (1) {_CAMPOS_CICLO} FROM pub.vCicloColetaAcompanhamento "
                        "WHERE FonteId=? AND EncerradoEm IS NOT NULL "
                        "ORDER BY EncerradoEm DESC,CicloId DESC", fonte_id)
            ciclos = linhas_como_dict(cur)
        trabalhos = []
        if len(ciclos) == 1 and ciclos[0]["PlanoVersao"] is not None:
            # A versao 1 tem no maximo seis trabalhos; o setimo denuncia dados
            # fora do contrato sem aceitar truncamento como plano completo.
            cur.execute("""
                SELECT TOP (7) CicloId,FonteId,Dominio,Ordem,Origem,
                       ExecucoesCorrespondentes,ExecucaoId,StatusExecucao,Fase,EncerradoEmExecucao
                FROM pub.vCicloColetaTrabalho WHERE CicloId=? AND FonteId=? ORDER BY Ordem
            """, ciclos[0]["CicloId"], fonte_id)
            trabalhos = linhas_como_dict(cur)
        return montar_acompanhamento(fonte_id, lido_em, ciclos, trabalhos)
