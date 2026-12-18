"""UX14: fontes paginadas, matriz completa sob demanda e backups separados."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query

from .acesso_http import exigir_em_algum_escopo, predicado_fonte, resolver_ambiente_filtrado, resolver_fonte
from .autorizacao import Acao
from .contexto_ambiente import FiltroAmbienteLeitura
from .db import leitura_snapshot, linhas_como_dict
from .esquemas import RESPOSTAS_COMUNS
from .paginacao import parametros_pagina
from .seguranca import obter_usuario_atual

router = APIRouter(dependencies=[Depends(obter_usuario_atual)], responses=RESPOSTAS_COMUNS)
_FONTE = ("FonteId, NomeFonte, Ambiente, NomeServidor, TipoFonte, UltimaTentativaEm, "
          "EscoposSemTentativa, EscoposComProblema, EscoposEmExecucao, EscoposConcluidos, EscoposIgnorados")
_BACKUP = ("BancoDadosId, FonteId, NomeFonte, Ambiente, NomeServidor, TipoFonte, NomeBanco, "
           "UltimoFullEm, UltimoDiffEm, UltimoLogEm, UltimoRegistroEm, DiasDesdeRegistro, SemBackup")
_FILTROS_FONTE = {
    "atencao": "(EscoposSemTentativa>0 OR EscoposComProblema>0)",
    "executando": "EscoposEmExecucao>0", "sem_tentativa": "EscoposSemTentativa>0",
    "concluidas": "EscoposConcluidos=6",
}


def _contexto(cur, ambiente, fonte_id, usuario):
    ambiente = resolver_ambiente_filtrado(cur, usuario, ambiente)
    predicado, valores = predicado_fonte(usuario, Acao.OPERACAO_LER, "v.FonteId")
    filtros = [predicado]
    if ambiente is not None:
        filtros.append("Ambiente=?")
        valores.append(ambiente)
    if fonte_id is not None:
        filtros.append("FonteId=?")
        valores.append(fonte_id)
    return filtros, valores


def _pagina(cur, view: str, campos: str, filtros: list, valores: list, pag: dict, ordem: str) -> dict:
    where = " AND ".join(filtros) or "1=1"
    cur.execute(f"SELECT COUNT_BIG(*) FROM {view} v WHERE {where}", *valores)
    total = int(cur.fetchone()[0])
    paginas = max(1, (total + pag["tamanho"] - 1) // pag["tamanho"])
    pagina = min(pag["pagina"], paginas)
    cur.execute(f"SELECT {campos} FROM {view} v WHERE {where} ORDER BY {ordem} "
                "OFFSET ? ROWS FETCH NEXT ? ROWS ONLY", *valores,
                (pagina - 1) * pag["tamanho"], pag["tamanho"])
    return {"versao_contrato": 1, "itens": linhas_como_dict(cur), "total": total,
            "pagina": pagina, "tamanho": pag["tamanho"], "paginas": paginas,
            "pagina_ajustada": pagina != pag["pagina"]}


@router.get("/operacao/saude/fontes", tags=["Operacao"])
def saude_fontes(
    ambiente: FiltroAmbienteLeitura | None = None, fonte_id: int | None = Query(None, gt=0),
    situacao: Literal["atencao", "executando", "sem_tentativa", "concluidas"] | None = None,
    pag: dict = Depends(parametros_pagina),
    usuario=Depends(obter_usuario_atual),
) -> dict:
    exigir_em_algum_escopo(usuario, Acao.OPERACAO_LER)
    with leitura_snapshot() as cur:
        filtros, valores = _contexto(cur, ambiente, fonte_id, usuario)
        if situacao is not None:
            filtros.append(_FILTROS_FONTE[situacao])
        resultado = _pagina(cur, "pub.vSaudeFonteResumo", _FONTE, filtros, valores, pag, "FonteId")
        where = " AND ".join(filtros) or "1=1"
        cur.execute(f"""
            SELECT fontes=COUNT_BIG(*),
                   fontes_atencao=COALESCE(SUM(CASE WHEN EscoposSemTentativa>0 OR EscoposComProblema>0 THEN 1 ELSE 0 END),0),
                   fontes_executando=COALESCE(SUM(CASE WHEN EscoposEmExecucao>0 THEN 1 ELSE 0 END),0)
            FROM pub.vSaudeFonteResumo v WHERE {where}
        """, *valores)
        resultado["resumo"] = linhas_como_dict(cur)[0]
        return resultado


@router.get("/operacao/saude/fontes/{fonte_id}/escopos", tags=["Operacao"])
def saude_escopos(fonte_id: int = Path(gt=0), ambiente: FiltroAmbienteLeitura | None = None,
                  usuario=Depends(obter_usuario_atual)) -> dict:
    with leitura_snapshot() as cur:
        resolver_fonte(usuario, Acao.OPERACAO_LER, fonte_id, cur=cur)
        filtros, valores = _contexto(cur, ambiente, fonte_id, usuario)
        erro = ("UltimoErro" if getattr(usuario, "politica", None) is None else
                "CAST(NULL AS NVARCHAR(4000)) AS UltimoErro")
        cur.execute(f"""
            SELECT FonteId, NomeFonte, Ambiente, NomeServidor, TipoFonte, Dominio,
                   UltimoStatus, UltimoInicioEm, UltimaDuracaoSeg, UltimasLinhas,
                   {erro}, Total7d, Sucesso7d
            FROM pub.vSaudeMatrizV2 v WHERE """ + " AND ".join(filtros) + " ORDER BY OrdemEscopo", *valores)
        itens = linhas_como_dict(cur)
        if not itens:
            raise HTTPException(404, "Fonte ativa nao encontrada no recorte selecionado.")
        return {"versao_contrato": 2, "itens": [
            {**item, "diagnostico_disponivel": getattr(usuario, "politica", None) is None} for item in itens]}


@router.get("/operacao/saude/backups", tags=["Operacao"])
def saude_backups(
    ambiente: FiltroAmbienteLeitura | None = None, fonte_id: int | None = Query(None, gt=0),
    situacao: Literal["sem_completo", "com_completo"] | None = None,
    pag: dict = Depends(parametros_pagina),
    usuario=Depends(obter_usuario_atual),
) -> dict:
    exigir_em_algum_escopo(usuario, Acao.OPERACAO_LER)
    with leitura_snapshot() as cur:
        filtros, valores = _contexto(cur, ambiente, fonte_id, usuario)
        if situacao is not None:
            filtros.append("SemBackup=?")
            valores.append(int(situacao == "sem_completo"))
        return _pagina(cur, "pub.vSaudeBackupDetalhe", _BACKUP, filtros, valores, pag, "FonteId, BancoDadosId")


@router.get("/operacao/saude/contagens", tags=["Operacao"])
def saude_contagens(ambiente: FiltroAmbienteLeitura | None = None,
                    fonte_id: int | None = Query(None, gt=0),
                    usuario=Depends(obter_usuario_atual)) -> dict:
    exigir_em_algum_escopo(usuario, Acao.OPERACAO_LER)
    with leitura_snapshot() as cur:
        filtros, valores = _contexto(cur, ambiente, fonte_id, usuario)
        where = " AND ".join(filtros) or "1=1"
        cur.execute(f"""
            SELECT fontes=COUNT_BIG(*),
                   fontes_atencao=COALESCE(SUM(CASE WHEN EscoposSemTentativa>0 OR EscoposComProblema>0 THEN 1 ELSE 0 END),0)
            FROM pub.vSaudeFonteResumo v WHERE {where}
        """, *valores)
        resultado = linhas_como_dict(cur)[0]
        cur.execute(f"SELECT bancos=COUNT_BIG(*), bancos_sem_completo=COALESCE(SUM(CONVERT(int,SemBackup)),0) "
                    f"FROM pub.vSaudeBackupDetalhe v WHERE {where}", *valores)
        return {"versao_contrato": 1, **resultado, **linhas_como_dict(cur)[0]}
