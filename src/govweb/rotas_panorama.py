"""Panorama por ambiente: leitura publicada, sem inferir cobertura ou risco.

As contagens descrevem registros atuais. Resultado de coleta, ultima tentativa
e ultima conclusao sao evidencias distintas; nenhuma delas certifica acesso efetivo.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from threading import BoundedSemaphore
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import StringConstraints

from .acesso_contexto import predicado_contexto_fonte, resolver_contexto_fonte
from .acesso_http import predicado_banco, predicado_fonte, resolver_ambiente_filtrado
from .autorizacao import ACOES_CONTEXTO_FONTE, Acao, Recurso, TipoEscopo
from .config import get_settings
from .contexto_ambiente import FiltroAmbienteLeitura
from .db import leitura_snapshot, linhas_como_dict
from .esquemas import RESPOSTAS_COMUNS
from .paginacao import parametros_pagina
from .seguranca import obter_usuario_atual

router = APIRouter(tags=["Inicio"], dependencies=[Depends(obter_usuario_atual)],
                   responses=RESPOSTAS_COMUNS)
TextoBusca = Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)]
Situacao = Literal["atencao", "sem_coleta", "concluida"]
_ID_MAX = 2_147_483_647
_vagas = BoundedSemaphore(get_settings().insights_resumo_max_concorrentes)


@contextmanager
def _vaga() -> Iterator[None]:
    if not _vagas.acquire(blocking=False):
        raise HTTPException(503, "Panorama temporariamente ocupado", headers={"Retry-After": "3"})
    try:
        yield
    finally:
        _vagas.release()


def _literal(valor: str) -> str:
    return valor.replace("~", "~~").replace("%", "~%").replace("_", "~_").replace("[", "~[")


def _ambiente(cur, sigla: str, usuario) -> dict:
    resolvido = resolver_ambiente_filtrado(cur, usuario, sigla)
    predicado, valores = predicado_contexto_fonte(usuario, "f.FonteId")
    politica = getattr(usuario, "politica", None)
    direto = politica is None or any(
        politica.avaliar(acao, Recurso(TipoEscopo.AMBIENTE, ambiente=resolvido),
                        agora=datetime.now(UTC)).permitido for acao in ACOES_CONTEXTO_FONTE
    )
    guarda = "1=1" if direto else (
        "EXISTS (SELECT 1 FROM ctrl.Fonte f WHERE f.Ambiente=a.Sigla "
        f"AND ({predicado}))"
    )
    cur.execute(
        "SELECT a.Sigla, a.Nome, a.EhProducao, a.Ativo FROM ctrl.Ambiente a "
        f"WHERE a.Sigla=? AND ({guarda})", resolvido, *(valores if not direto else []),
    )
    ambientes = linhas_como_dict(cur)
    if not ambientes:
        raise HTTPException(404, "Recurso nao encontrado")
    return ambientes[0]


def _tem_area_ambiente(cur, usuario, acao, ambiente: str) -> bool:
    predicado, valores = predicado_contexto_fonte(usuario, "f.FonteId", acao=acao)
    politica = getattr(usuario, "politica", None)
    if politica is None:
        return True
    if politica.avaliar(acao, Recurso(TipoEscopo.AMBIENTE, ambiente=ambiente),
                        agora=datetime.now(UTC)).permitido:
        return True
    return cur.execute(
        f"SELECT TOP(1) 1 FROM ctrl.Fonte f WHERE f.Ambiente=? AND ({predicado})",
        ambiente, *valores,
    ).fetchone() is not None


def _permissoes_fonte(usuario) -> tuple[str, list]:
    campos, valores = [], []
    instante = datetime.now(UTC)
    for area, acao in (
        ("catalogo", Acao.CATALOGO_LER), ("privacidade", Acao.PRIVACIDADE_LER),
        ("acessos", Acao.ACESSOS_LER), ("operacao", Acao.OPERACAO_LER), ("gestao", Acao.FONTE_GERIR),
    ):
        predicado, params = predicado_fonte(usuario, acao, "f.FonteId", agora=instante)
        campos.append(f"{area}=CONVERT(bit,CASE WHEN ({predicado}) THEN 1 ELSE 0 END)")
        valores.extend(params)
        navegavel, p_navegavel = predicado_contexto_fonte(usuario, "f.FonteId", acao=acao, agora=instante)
        campos.append(f"n_{area}=CONVERT(bit,CASE WHEN ({navegavel}) THEN 1 ELSE 0 END)")
        valores.extend(p_navegavel)
    return "CROSS APPLY (SELECT " + ", ".join(campos) + ") visibilidade", valores


def _projetar_areas(fontes: list[dict], usuario) -> None:
    for fonte in fontes:
        areas = {area: bool(fonte.pop("__" + area)) for area in
                 ("catalogo", "privacidade", "acessos", "operacao", "gestao")}
        navegaveis = {area: bool(fonte.pop("__n_" + area)) for area in areas}
        if getattr(usuario, "politica", None) is not None:
            fonte["areas_disponiveis"] = areas
            fonte["areas_navegaveis"] = navegaveis
            fonte["contexto_parcial"] = any(navegaveis[a] and not areas[a] for a in areas)


def _resumo_ambiente(cur, usuario, sigla: str) -> dict:
    campos, valores = [], []
    for nome, acao, view, alias, adicional in (
        ("Fontes", "fonte.ler", "pub.vFonte", "f", ""),
        ("Bancos", Acao.CATALOGO_LER, "pub.vEspacoBancoContexto", "b", " AND EstaPresente=1"),
        ("CandidatosPendentes", Acao.PRIVACIDADE_LER, "pub.vFilaCuradoriaPii", "p",
         " AND StatusRevisao='PENDENTE'"),
    ):
        if acao != "fonte.ler" and not _tem_area_ambiente(cur, usuario, acao, sigla):
            campos.append(f"{nome}=CONVERT(bigint,NULL)")
            continue
        predicado, params = (predicado_contexto_fonte(usuario, alias + ".FonteId") if acao == "fonte.ler" else
                             predicado_banco(usuario, acao, alias + ".FonteId", alias + ".RecursoBancoId"))
        campos.append(f"{nome}=(SELECT COUNT_BIG(*) FROM {view} {alias} "
                      f"WHERE Ambiente=? AND ({predicado}){adicional})")
        valores.extend([sigla, *params])
    cur.execute("SELECT " + ", ".join(campos) + " OPTION (MAXDOP 1)", *valores)
    return linhas_como_dict(cur)[0]


def _pagina(total: int, pag: dict) -> dict:
    paginas = max(1, (total + pag["tamanho"] - 1) // pag["tamanho"])
    pagina = min(pag["pagina"], paginas)
    return {"total": total, "pagina": pagina, "tamanho": pag["tamanho"],
            "paginas": paginas, "pagina_ajustada": pagina != pag["pagina"]}


# Ultima tentativa usa a identidade monotona da execucao, inclusive IGNORADO.
# A conclusao e lida separadamente, sem transformar uma tentativa falha em frescor.
_SEGURANCA = """
OUTER APPLY (
    SELECT TOP (1) ExecucaoId, Status, IniciadoEm, EncerradoEm
    FROM pub.vExecucaoColeta e
    WHERE e.FonteId=f.FonteId AND e.Dominio='SEGURANCA'
    ORDER BY e.ExecucaoId DESC
) seg
"""
_CAMPOS_FONTE = """
f.FonteId, f.NomeFonte, f.Ambiente, f.NomeServidor, f.TipoFonte,
EstaAtiva=CASE WHEN visibilidade.operacao=1 OR visibilidade.gestao=1 THEN f.EstaAtiva END,
ServidorObservado=CASE WHEN visibilidade.catalogo=1 THEN
    (SELECT MAX(i.NomeServidor) FROM pub.vInstancia i WHERE i.FonteId=f.FonteId) END,
{contagens},
SegurancaExecucaoId=CASE WHEN visibilidade.operacao=1 THEN seg.ExecucaoId END,
SegurancaStatus=CASE WHEN visibilidade.operacao=1 THEN seg.Status END,
SegurancaTentativaEm=CASE WHEN visibilidade.operacao=1 THEN seg.IniciadoEm END,
SegurancaEncerradaEm=CASE WHEN visibilidade.operacao=1 THEN seg.EncerradoEm END,
__catalogo=visibilidade.catalogo, __privacidade=visibilidade.privacidade,
__acessos=visibilidade.acessos, __operacao=visibilidade.operacao, __gestao=visibilidade.gestao,
__n_catalogo=visibilidade.n_catalogo, __n_privacidade=visibilidade.n_privacidade,
__n_acessos=visibilidade.n_acessos, __n_operacao=visibilidade.n_operacao, __n_gestao=visibilidade.n_gestao
"""


def _campos_fonte(usuario):
    contagens, valores = [], []
    for campo, area, view, alias, condicao in (
        ("Bancos", "catalogo", "pub.vEspacoBancoContexto", "b", "b.EstaPresente=1"),
        ("Objetos", "catalogo", "pub.vAtivoCabecalho", "a", "a.EstaNoCatalogo=1"),
        ("CandidatosPendentes", "privacidade", "pub.vFilaCuradoriaPii", "p", "p.StatusRevisao='PENDENTE'"),
    ):
        sql, params = predicado_banco(usuario, area + ".ler", alias + ".FonteId", alias + ".RecursoBancoId")
        contagens.append(f"{campo}=CASE WHEN visibilidade.n_{area}=1 THEN "
                         f"(SELECT COUNT_BIG(*) FROM {view} {alias} "
                         f"WHERE {alias}.FonteId=f.FonteId AND {condicao} AND ({sql})) END")
        valores.extend(params)
    return _CAMPOS_FONTE.format(contagens=", ".join(contagens)), valores


@router.get("/panorama", summary="Fontes e indicadores publicados de um ambiente")
def panorama(
    ambiente: FiltroAmbienteLeitura,
    q: TextoBusca = "",
    situacao: Situacao | None = None,
    pag: dict = Depends(parametros_pagina),
    usuario=Depends(obter_usuario_atual),
) -> dict:
    with _vaga(), leitura_snapshot() as cur:
        contexto = _ambiente(cur, ambiente, usuario)
        permitido, valores_contexto = predicado_contexto_fonte(usuario, "f.FonteId")
        visibilidade, valores_visibilidade = _permissoes_fonte(usuario)
        campos, valores_campos = _campos_fonte(usuario)
        where, params = f"f.Ambiente=? AND ({permitido})", [contexto["Sigla"], *valores_contexto]
        if q:
            where += " AND (f.NomeFonte LIKE ? ESCAPE '~' OR f.NomeServidor LIKE ? ESCAPE '~')"
            params.extend([f"%{_literal(q)}%"] * 2)
        if situacao is not None:
            if not _tem_area_ambiente(cur, usuario, Acao.OPERACAO_LER, contexto["Sigla"]):
                raise HTTPException(403, "Filtro de situacao exige leitura da operacao")
            # A mesma pessoa pode ter operacao em A e apenas catalogo em B.
            # O filtro so usa o status das fontes com permissao operacional.
            where += " AND visibilidade.operacao=1"
        if situacao == "atencao":
            where += " AND seg.Status IN ('PARCIAL','FALHOU','BLOQUEADO')"
        elif situacao == "sem_coleta":
            where += " AND seg.ExecucaoId IS NULL"
        elif situacao == "concluida":
            where += " AND seg.Status='CONCLUIDO'"

        resumo = _resumo_ambiente(cur, usuario, contexto["Sigla"])
        base = f"FROM pub.vFonte f {_SEGURANCA} {visibilidade} WHERE {where}"
        valores = [*valores_visibilidade, *params]
        cur.execute(f"SELECT COUNT_BIG(*) {base}", *valores)
        pagina = _pagina(int(cur.fetchone()[0]), pag)
        cur.execute(f"""
            SELECT {campos} {base}
            ORDER BY f.NomeFonte COLLATE Latin1_General_CI_AI, f.FonteId
            OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
            OPTION (MAXDOP 1)
        """, *valores_campos, *valores, (pagina["pagina"] - 1) * pagina["tamanho"], pagina["tamanho"])
        itens = linhas_como_dict(cur)
        _projetar_areas(itens, usuario)
    return {"versao_contrato": 1, "ambiente": contexto, "resumo": resumo,
            "consultado_em": datetime.now(UTC), "q": q, "situacao": situacao,
            **pagina, "itens": itens}


@router.get("/panorama/fontes/{fonte_id}", summary="Investigar registros publicados de uma fonte")
def panorama_fonte(
    ambiente: FiltroAmbienteLeitura,
    fonte_id: int = Path(gt=0, le=_ID_MAX),
    banco: TextoBusca = "",
    pag: dict = Depends(parametros_pagina),
    usuario=Depends(obter_usuario_atual),
) -> dict:
    with _vaga(), leitura_snapshot() as cur:
        contexto = _ambiente(cur, ambiente, usuario)
        resolver_contexto_fonte(cur, usuario, fonte_id)
        visibilidade, valores_visibilidade = _permissoes_fonte(usuario)
        campos, valores_campos = _campos_fonte(usuario)
        cur.execute(f"""
            SELECT {campos} FROM pub.vFonte f {_SEGURANCA} {visibilidade}
            WHERE f.FonteId=? AND f.Ambiente=? OPTION (MAXDOP 1)
        """, *valores_campos, *valores_visibilidade, fonte_id, contexto["Sigla"])
        fontes = linhas_como_dict(cur)
        if not fontes:
            raise HTTPException(404, "Fonte nao encontrada neste ambiente.")
        areas = {area: bool(fontes[0]["__" + area]) for area in
                 ("catalogo", "privacidade", "acessos", "operacao", "gestao")}
        _projetar_areas(fontes, usuario)
        fonte = fontes[0]
        dominios = []
        if areas["operacao"]:
            cur.execute("""
                WITH dominios(Dominio, Ordem) AS (
                    SELECT * FROM (VALUES ('CATALOGO',1),('SEGURANCA',2),
                      ('CLASSIFICACAO',3),('LINHAGEM',4),('QUALIDADE',5),('OPERACIONAL',6)) d(Dominio,Ordem)
                )
                SELECT d.Dominio, UltimaExecucaoId=u.ExecucaoId, UltimoStatus=u.Status,
                       UltimaTentativaEm=u.IniciadoEm, UltimoEncerramentoEm=u.EncerradoEm,
                       UltimaConcluidaId=c.ExecucaoId, UltimaConcluidaEm=c.EncerradoEm
                FROM dominios d
                OUTER APPLY (SELECT TOP(1) ExecucaoId, Status, IniciadoEm, EncerradoEm
                             FROM pub.vExecucaoColeta WHERE FonteId=? AND Dominio=d.Dominio
                             ORDER BY ExecucaoId DESC) u
                OUTER APPLY (SELECT TOP(1) ExecucaoId, EncerradoEm FROM pub.vExecucaoColeta
                             WHERE FonteId=? AND Dominio=d.Dominio AND Status='CONCLUIDO'
                             ORDER BY ExecucaoId DESC) c
                ORDER BY d.Ordem
            """, fonte_id, fonte_id)
            dominios = linhas_como_dict(cur)
        contextos, p_contextos = [], []
        sql_areas, p_sql_areas = [], []
        for area in ("catalogo", "privacidade", "acessos"):
            predicado, valores = predicado_banco(usuario, area + ".ler", "b.FonteId", "b.RecursoBancoId")
            contextos.append(f"({predicado})")
            p_contextos.extend(valores)
            sql_areas.append(f"__{area}=CONVERT(bit,CASE WHEN ({predicado}) THEN 1 ELSE 0 END)")
            p_sql_areas.extend(valores)
        where = "b.FonteId=? AND b.EstaPresente=1 AND (" + " OR ".join(contextos) + ")"
        params = [fonte_id, *p_contextos]
        if banco:
            where += " AND b.NomeBanco COLLATE Latin1_General_CI_AI LIKE ? ESCAPE '~'"
            params.append(f"%{_literal(banco)}%")
        cur.execute(f"SELECT COUNT_BIG(*) FROM pub.vEspacoBancoContexto b WHERE {where}", *params)
        pagina = _pagina(int(cur.fetchone()[0]), pag)
        cur.execute(f"""
            SELECT b.BancoDadosId, b.NomeBanco, b.RecursoBancoId, {", ".join(sql_areas)}
            FROM pub.vEspacoBancoContexto b WHERE {where}
            ORDER BY b.NomeBanco COLLATE Latin1_General_CI_AI, b.BancoDadosId
            OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
        """, *p_sql_areas, *params, (pagina["pagina"] - 1) * pagina["tamanho"], pagina["tamanho"])
        bancos = linhas_como_dict(cur)
        if bancos:
            for item in bancos:
                item["areas_disponiveis"] = {area: bool(item.pop("__" + area)) for area in
                                             ("catalogo", "privacidade", "acessos")}
            nomes = [item["NomeBanco"] for item in bancos]
            marcadores = ",".join("?" for _ in nomes)
            por_chave = {(item["NomeBanco"], item["RecursoBancoId"]): item for item in bancos}
            agregacoes = (
                ("catalogo", "pub.vCatalogoDados", "ObjetoRecursoBancoId", ("Objetos",),
                 "Objetos=COUNT_BIG(DISTINCT ObjetoId)", ""),
                ("catalogo", "pub.vCatalogoDados", "ColunaRecursoBancoId", ("Colunas",),
                 "Colunas=COUNT_BIG(DISTINCT ColunaId)", " AND ColunaId IS NOT NULL"),
                ("acessos", "pub.vMatrizAcesso", "RecursoBancoId", ("PermissoesRegistradas",),
                 "PermissoesRegistradas=COUNT_BIG(*)", ""),
                ("privacidade", "pub.vFilaCuradoriaPii", "RecursoBancoId", ("CandidatosPendentes",),
                 "CandidatosPendentes=COUNT_BIG(*)", " AND StatusRevisao='PENDENTE'"),
                ("privacidade", "pub.vCoberturaClassificacao", "RecursoBancoId", ("ColunasComMarcacao", "ColunasComRotulo"),
                 "ColunasComMarcacao=SUM(CONVERT(bigint,ComMarcacaoOficial)), "
                 "ColunasComRotulo=SUM(CONVERT(bigint,ComRotuloNativo))", ""),
            )
            for area, view, coluna_recurso, campos_contagem, colunas, adicional in agregacoes:
                for item in bancos:
                    item.update(dict.fromkeys(campos_contagem, 0 if item["areas_disponiveis"][area] else None))
                predicado, p_predicado = predicado_banco(usuario, area + ".ler", "v.FonteId", "v." + coluna_recurso)
                cur.execute(f"""
                    SELECT NomeBanco, RecursoBancoId={coluna_recurso}, {colunas} FROM {view} v
                    WHERE FonteId=? AND NomeBanco IN ({marcadores}) AND ({predicado}) {adicional}
                    GROUP BY NomeBanco, {coluna_recurso} OPTION (MAXDOP 1)
                """, fonte_id, *nomes, *p_predicado)
                for registro in linhas_como_dict(cur):
                    chave = (registro.pop("NomeBanco"), registro.pop("RecursoBancoId"))
                    if chave in por_chave:
                        por_chave[chave].update(registro)
    return {"versao_contrato": 1, "ambiente": contexto, "fonte": fonte,
            "consultado_em": datetime.now(UTC), "dominios": dominios if areas["operacao"] else None, "banco": banco,
            **pagina, "itens": bancos}
