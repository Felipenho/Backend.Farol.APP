"""Rotas F1 (read-only) do govweb-api. Leitura pelo CONTRATO pub.* (docs/11 §3).

Padroes: paginacao server-side em toda lista; filtros parametrizados (nunca
concatenar input em SQL); nomes de campos pt-BR sem acento.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from itertools import zip_longest
from threading import BoundedSemaphore
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, StringConstraints

from .acesso_contexto import (
    areas_navegaveis_fonte,
    predicado_contexto_fonte,
    resolver_contexto_fonte,
)
from .acesso_http import (
    exigir_em_algum_escopo,
    exigir_recurso,
    predicado_banco,
    predicado_exportacao,
    predicado_exportacao_banco,
    predicado_fonte,
    resolver_ambiente_filtrado,
    resolver_banco,
    resolver_fonte,
)
from .autorizacao import ACOES_CONTEXTO_FONTE, ACOES_PUBLICADAS, Recurso, TipoEscopo
from .config import get_settings
from .contexto_ambiente import FiltroAmbienteLeitura
from .contratos_agendas import (
    ItemAgenda,
    RespostaListaAgendas,
    derivar_item_agenda,
    token_janela,
)
from .contratos_fontes import BancoFonteLeitura, RespostaDetalheFonte, RespostaListaFontes
from .contratos_insights_execucoes import (
    RESULTADOS_EXECUCAO,
    InstanteExecucao,
    PeriodoExecucoes,
    RecorteInsightsExecucoes,
    RespostaInsightsExecucoes,
    periodo_execucoes,
    series_resultados,
)
from .db import cursor, leitura_snapshot, linhas_como_dict
from .esquemas import RESPOSTA_CSV, RESPOSTAS_COMUNS
from .identidade_fonte import OrigemIdentidadeFonte, resolver_fonte_id
from .paginacao import envelope, parametros_pagina
from .seguranca import obter_usuario_atual

logger = logging.getLogger(__name__)

# todo o router exige usuario autenticado (viewer ja le tudo)
router = APIRouter(dependencies=[Depends(obter_usuario_atual)],
                   responses=RESPOSTAS_COMUNS)



def _moderno(usuario) -> bool:
    # This also rejects absent policy in OIDC mode, malformed snapshots and users.
    predicado_fonte(usuario, "fonte.ler", "f.FonteId")
    return getattr(usuario, "politica", None) is not None


def _tem_area(usuario, acao) -> bool:
    try:
        exigir_em_algum_escopo(usuario, acao)
        return True
    except HTTPException as exc:
        if exc.status_code == 403:
            return False
        raise


def _tem_recurso(usuario, acao, recurso) -> bool:
    try:
        exigir_recurso(usuario, acao, recurso)
        return True
    except HTTPException as exc:
        if exc.status_code in (403, 404):
            return False
        raise


def _global(usuario, acao) -> bool:
    return _tem_recurso(usuario, acao, Recurso(TipoEscopo.GLOBAL))


def _resolver_nome_fonte(cur, usuario, fonte_id, fonte, *, origem="catalogo", acao="catalogo.ler"):
    if not _moderno(usuario):
        return resolver_fonte_id(cur, fonte_id, fonte, origem=origem)
    if fonte_id is not None or fonte is None:
        return fonte_id
    # Names are an adapter only; hidden names cannot cause an ambiguity response.
    views = {
        "catalogo": "pub.vCatalogoDados", "colunas_sensiveis": "pub.vColunasSensiveis",
        "matriz_acesso": "pub.vMatrizAcesso", "alto_privilegio": "pub.vAltoPrivilegio",
        "permissoes_servidor": "pub.vPermissaoServidor", "membros_role": "pub.vMembroRole",
        "principais_risco": "pub.vPrincipalRisco",
    }
    if origem == "catalogo":
        sql, params = predicado_banco(usuario, acao, "v.FonteId", "v.ObjetoRecursoBancoId")
    elif origem == "permissoes_servidor":
        sql, params = predicado_fonte(usuario, acao, "v.FonteId")
    else:
        sql, params = predicado_banco(usuario, acao, "v.FonteId", "v.RecursoBancoId")
    cur.execute(f"SELECT DISTINCT TOP (2) v.FonteId FROM {views[origem]} v "
                f"WHERE v.NomeFonte = ? AND ({sql}) ORDER BY v.FonteId", fonte, *params)
    ids = [int(row[0]) for row in cur.fetchall()]
    if len(ids) > 1:
        raise HTTPException(409, "Nome de fonte ambiguo; informe fonte_id para selecionar a fonte.")
    return ids[0] if ids else None


def _autorizar_ativo(cur, usuario, objeto_id, acao="catalogo.ler", *, granular=False):
    cur.execute("SELECT FonteId, RecursoBancoId FROM pub.vAtivoCabecalho WHERE ObjetoId = ?", objeto_id)
    row = cur.fetchone()
    if row is None:
        raise HTTPException(404, "Recurso nao encontrado")
    if granular and row.RecursoBancoId is not None:
        try:
            return resolver_banco(usuario, acao, int(row.RecursoBancoId), cur=cur)
        except HTTPException as exc:
            if exc.status_code not in (403, 404):
                raise
            # A leitura ampla conserva metadados sem continuidade granular.
    try:
        return resolver_fonte(usuario, acao, int(row.FonteId), cur=cur)
    except HTTPException as exc:
        if not granular and exc.status_code in (403, 404) and row.RecursoBancoId is not None:
            resolver_banco(usuario, acao, int(row.RecursoBancoId), cur=cur)
            raise HTTPException(409, {
                "codigo": "COBERTURA_BANCO_INDISPONIVEL",
                "mensagem": "Esta informacao ainda nao possui cobertura por banco neste alcance.",
            }) from exc
        raise



def _predicado_execucao(usuario, coluna="e.FonteId"):
    # Internal maintenance runs have no source and require a GLOBAL operation grant.
    sql, params = predicado_fonte(usuario, "operacao.ler", coluna)
    if _global(usuario, "operacao.ler"):
        return "1=1", []
    return sql, params


def _autorizar_execucao(cur, usuario, execucao_id):
    cur.execute("SELECT FonteId, Dominio FROM pub.vExecucaoDetalhe WHERE ExecucaoId = ?", execucao_id)
    row = cur.fetchone()
    if row is None:
        raise HTTPException(404, "Recurso nao encontrado")
    if row[0] is None:
        recurso = Recurso(TipoEscopo.GLOBAL)
        if not _global(usuario, "operacao.ler"):
            raise HTTPException(404, "Recurso nao encontrado")
    else:
        recurso = resolver_fonte(usuario, "operacao.ler", int(row[0]), cur=cur)
    return recurso, row[1]


def _pode_diagnostico(usuario, recurso, dominio):
    if not _moderno(usuario):
        return True
    # Error text and discarded samples may contain metadata of that domain.
    acao = {
        "CATALOGO": "catalogo.ler", "LINHAGEM": "catalogo.ler",
        "QUALIDADE": "catalogo.ler", "OPERACIONAL": "catalogo.ler",
        "SEGURANCA": "acessos.ler", "CLASSIFICACAO": "privacidade.ler",
        "DETECCAO_PII": "privacidade.ler",
    }.get(dominio)
    return (_tem_recurso(usuario, acao, recurso) if acao else
            _global(usuario, "admin.auditoria"))


def _predicado_restricao(usuario):
    if not _moderno(usuario):
        return "1=1", []
    origem, p_origem = predicado_banco(usuario, "catalogo.ler", "restricao.FonteId", "restricao.RecursoBancoId")
    destino, p_destino = predicado_banco(usuario, "catalogo.ler", "dest.FonteId", "dest.RecursoBancoId")
    amplo, p_amplo = predicado_fonte(usuario, "catalogo.ler", "dest.FonteId")
    prova = f"(({amplo}) OR restricao.RecursoBancoDestinoId=dest.RecursoBancoId)"
    return (f"({origem}) AND (restricao.TipoRestricao <> 'FK' OR EXISTS ("
            f"SELECT 1 FROM pub.vAtivoCabecalho dest "
            f"WHERE dest.ObjetoId=restricao.ObjetoReferenciadoId AND ({destino}) AND ({prova})))",
            [*p_origem, *p_destino, *p_amplo])



def _predicado_linhagem(usuario, *, exportacao=False):
    if not _moderno(usuario):
        return "1=1", []
    pred = predicado_exportacao_banco if exportacao else predicado_banco
    fonte = predicado_exportacao if exportacao else predicado_fonte
    partes, params = [], []
    for ponta, alias in (("Origem", "lo"), ("Destino", "ld")):
        fato, pf = pred(usuario, "catalogo.ler", f"l.Fonte{ponta}Id", f"l.RecursoBanco{ponta}Id")
        alvo, pa = pred(usuario, "catalogo.ler", f"{alias}.FonteId", f"{alias}.RecursoBancoId")
        amplo, pam = fonte(usuario, "catalogo.ler", f"{alias}.FonteId")
        partes.append(f"({fato}) AND EXISTS (SELECT 1 FROM pub.vAtivoCabecalho {alias} "
                      f"WHERE {alias}.ObjetoId=l.Objeto{ponta}Id AND ({alvo}) "
                      f"AND (({amplo}) OR {alias}.RecursoBancoId=l.RecursoBanco{ponta}Id))")
        params.extend([*pf, *pa, *pam])
    return " AND ".join(f"({p})" for p in partes), params


class FonteContextoLeitura(BaseModel):
    FonteId: int
    TipoFonte: str
    NomeFonte: str
    NomeServidor: str
    Ambiente: str
    ColecaoId: int | None
    EmpresaId: int | None
    Hospedagem: str | None = None
    Localizacao: str | None = None
    ModeloServico: str | None = None
    Descricao: str | None = None
    EstaAtiva: bool | None = None
    CredencialId: int | None = None
    versao_fonte: str | None = None
    areas_disponiveis: dict[str, bool]
    capacidades: list[str] = Field(default_factory=list)
    areas_navegaveis: dict[str, bool] = Field(default_factory=dict)
    contexto_parcial: bool = False


class ListaFontesLeitura(BaseModel):
    versao_contrato: Literal[3] = 3
    itens: list[FonteContextoLeitura]
    total: int


class DetalheFonteLeitura(FonteContextoLeitura):
    versao_contrato: Literal[3] = 3
    credencial: dict | None = None
    instancia: dict | None = None
    bancos: list[BancoFonteLeitura] | None = None
    teste_conexao: dict | None = None
    teste_conexao_disponivel: bool = False
    saude_por_dominio: list[dict] | None = None


def _fontes_contexto(cur, usuario, fonte_id=None):
    sql, params = predicado_contexto_fonte(usuario, "f.FonteId")
    if fonte_id is not None:
        resolver_contexto_fonte(cur, usuario, fonte_id)
        sql += " AND f.FonteId = ?"
        params.append(fonte_id)
    cur.execute(f"""SELECT f.FonteId, f.TipoFonte, f.NomeFonte, f.NomeServidor,
                           f.Ambiente, f.ColecaoId, f.EmpresaId
                    FROM pub.vFonte f WHERE ({sql}) ORDER BY f.NomeFonte, f.FonteId""", *params)
    fontes = linhas_como_dict(cur)
    for fonte in fontes:
        recurso = Recurso(TipoEscopo.FONTE, fonte_id=fonte["FonteId"], ambiente=fonte["Ambiente"])
        areas = {nome: _tem_recurso(usuario, acao, recurso) for nome, acao in {
            "catalogo": "catalogo.ler", "privacidade": "privacidade.ler",
            "acessos": "acessos.ler", "operacao": "operacao.ler", "gestao": "fonte.gerir",
        }.items()}
        fonte["areas_disponiveis"] = areas
        fonte["areas_navegaveis"] = areas_navegaveis_fonte(cur, usuario, fonte["FonteId"], areas)
        fonte["contexto_parcial"] = any(fonte["areas_navegaveis"][a] and not areas[a] for a in areas)
        fonte["capacidades"] = [acao.value for acao in ACOES_PUBLICADAS
                                if _tem_recurso(usuario, acao, recurso)]
        # Configuration is a separate projection, never the navigation payload.
        if areas["gestao"]:
            cur.execute("""SELECT Hospedagem, Localizacao, ModeloServico, Descricao,
                                  EstaAtiva, CredencialId, versao_fonte = VersaoFonte
                           FROM pub.vFonte WHERE FonteId = ?""", fonte["FonteId"])
            fonte.update(linhas_como_dict(cur)[0])
        elif areas["operacao"]:
            cur.execute("SELECT EstaAtiva FROM pub.vFonte WHERE FonteId = ?", fonte["FonteId"])
            fonte["EstaAtiva"] = bool(cur.fetchone()[0])
    return fontes


def _detalhe_fonte_local(cur, usuario, fonte_id):
    fonte = _fontes_contexto(cur, usuario, fonte_id)[0]
    areas = fonte["areas_disponiveis"]
    if areas["catalogo"]:
        cur.execute("""SELECT FonteId, NomeFonte, NomeServidor, VersaoProduto, NivelProduto,
                              Edicao, Collation, EhClusterizada, HadrHabilitado, Bancos, ColetadoEm
                       FROM pub.vInstancia WHERE FonteId = ?""", fonte_id)
        instancias = linhas_como_dict(cur)
        fonte["instancia"] = instancias[0] if instancias else None
    if fonte["areas_navegaveis"]["catalogo"]:
        leitura, p_leitura = predicado_banco(usuario, "catalogo.ler", "b.FonteId", "b.RecursoBancoId")
        pii, p_pii = predicado_banco(usuario, "privacidade.ler", "b.FonteId", "b.RecursoBancoId")
        medidas = ("UsadoMB, TamanhoDadosMB, LivreMB, MedidoEm" if areas["catalogo"] else
                   "UsadoMB=CONVERT(decimal(19,2),NULL), TamanhoDadosMB=CONVERT(decimal(19,2),NULL), "
                   "LivreMB=CONVERT(decimal(19,2),NULL), MedidoEm=CONVERT(datetime2,NULL)")
        cur.execute(f"""SELECT RecursoBancoId, NomeBanco, DescricaoEstado, ModeloRecuperacao, EhSomenteLeitura,
                               EstaCriptografado=CASE WHEN ({pii}) THEN EstaCriptografado END, {medidas}
                        FROM pub.vBancoFonte b WHERE FonteId=? AND ({leitura}) ORDER BY NomeBanco""",
                    *p_pii, fonte_id, *p_leitura)
        fonte["bancos"] = linhas_como_dict(cur)
    if areas["gestao"]:
        cid = fonte.get("CredencialId")
        # Managing a source does not grant access to a referenced credential.
        cred_recurso = Recurso(TipoEscopo.CREDENCIAL, credencial_id=cid) if cid else None
        if cid and (_global(usuario, "credencial.gerir")
                    or _tem_recurso(usuario, "credencial.usar", cred_recurso)):
            cur.execute("""SELECT CredencialId, NomeCredencial, TipoAutenticacao, OrigemSegredo, EstaAtiva
                           FROM ctrl.Credencial WHERE CredencialId = ?""", cid)
            itens = linhas_como_dict(cur)
            fonte["credencial"] = itens[0] if itens else None
        # Pre-registration tests have no source owner; endpoint text cannot resolve scope.
        # Their raw payload remains available only through the authorized request route.
    if areas["operacao"]:
        cur.execute("""SELECT Dominio, IniciadoEm, DuracaoSegundos, LinhasColetadas,
                              LinhasDescartadas, UltimoStatus = Status, UltimaTentativaEm = IniciadoEm
                       FROM (SELECT e.*, rn = ROW_NUMBER() OVER (
                           PARTITION BY Dominio ORDER BY IniciadoEm DESC, ExecucaoId DESC)
                           FROM pub.vExecucaoColeta e WHERE FonteId = ?) u
                       WHERE rn = 1 ORDER BY Dominio""", fonte_id)
        fonte["saude_por_dominio"] = linhas_como_dict(cur)
    return DetalheFonteLeitura(**fonte)


def _predicado_ambiente(usuario):
    fonte_sql, params = predicado_contexto_fonte(usuario, "af.FonteId")
    if not _moderno(usuario):
        return "1=1", []
    # An explicit environment scope remains selectable before its first source.
    from datetime import UTC

    from .autorizacao import ACOES_POR_PERFIL
    politica = usuario.politica
    agora = datetime.now(UTC)
    ambientes = set()
    global_contexto = False
    if politica.pessoa_ativa:
        for item in politica.atribuicoes:
            if item.valida_ate is not None and agora >= item.valida_ate:
                continue
            if not (ACOES_POR_PERFIL[item.perfil] & ACOES_CONTEXTO_FONTE):
                continue
            global_contexto |= item.escopo.tipo is TipoEscopo.GLOBAL
            if item.escopo.tipo is TipoEscopo.AMBIENTE:
                ambientes.add(item.escopo.ambiente)
    if global_contexto:
        return "1=1", []
    return (f"EXISTS (SELECT 1 FROM ctrl.Fonte af WHERE af.Ambiente = a.Sigla AND ({fonte_sql})) "
            "OR a.Sigla IN (SELECT value FROM OPENJSON(?))",
            [*params, json.dumps(sorted(ambientes))])



def _resumo_batimento(cur):
    cur.execute("""
        SELECT UltimoTickEm      = MAX(b.UltimoTickEm),
               AtrasoSeg         = DATEDIFF(SECOND, MAX(b.UltimoTickEm), SYSUTCDATETIME()),
               LimiarSeg         = p.LimiarSeg,
               UltimoTickCheioEm = MAX(b.UltimoTickCheioEm),
               AtrasoCheioSeg    = DATEDIFF(SECOND, MAX(b.UltimoTickCheioEm), SYSUTCDATETIME()),
               LimiarCheioSeg    = p.LimiarCheioSeg,
               ReplicasVivas     = SUM(CASE WHEN b.UltimoTickEm >=
                                           DATEADD(SECOND, -p.LimiarSeg, SYSUTCDATETIME())
                                           THEN 1 ELSE 0 END),
               ReplicasParadas   = SUM(CASE WHEN b.UltimoTickEm <
                                           DATEADD(SECOND, -p.LimiarSeg, SYSUTCDATETIME())
                                           AND b.UltimoTickEm >= DATEADD(DAY, -7, SYSUTCDATETIME())
                                           THEN 1 ELSE 0 END)
        FROM ctrl.BatimentoColetor b
        CROSS JOIN (SELECT
            LimiarSeg = ISNULL((SELECT TRY_CONVERT(INT, Valor) FROM ctrl.ParametroSistema
                                WHERE Nome = 'BatimentoLimiarSeg'), 300),
            LimiarCheioSeg = ISNULL((SELECT TRY_CONVERT(INT, Valor) FROM ctrl.ParametroSistema
                                     WHERE Nome = 'TickCheioLimiarSeg'), 600)) p
        WHERE b.Nome LIKE 'scheduler:%'  -- exclui marcador legado sem identidade de replica
        GROUP BY p.LimiarSeg, p.LimiarCheioSeg
    """)
    bat = cur.fetchone()
    tem = bat is not None and bat.UltimoTickEm is not None
    return (
        {"ultimo_tick": bat.UltimoTickEm.isoformat(), "atraso_seg": int(bat.AtrasoSeg),
         "sem_batimento": bat.AtrasoSeg > bat.LimiarSeg,
         "ultimo_tick_cheio": bat.UltimoTickCheioEm.isoformat() if bat.UltimoTickCheioEm else None,
         "atraso_cheio_seg": int(bat.AtrasoCheioSeg) if bat.AtrasoCheioSeg is not None else None,
         "coleta_parada": (bat.AtrasoCheioSeg is None or bat.AtrasoCheioSeg > bat.LimiarCheioSeg),
         "replicas_vivas": int(bat.ReplicasVivas or 0),
         "replicas_paradas": int(bat.ReplicasParadas or 0)}
        if tem else {"ultimo_tick": None, "atraso_seg": None, "sem_batimento": True,
                     "ultimo_tick_cheio": None, "atraso_cheio_seg": None, "coleta_parada": True,
                     "replicas_vivas": 0, "replicas_paradas": 0}
    )


def _resumo_execucoes_24h(cur, usuario, periodo):
    if not _tem_area(usuario, "operacao.ler"):
        return {"execucoes_24h": None, "descartes_24h": None, "recorte_execucoes_24h": None}
    filtros, params, _ = _contexto_consulta_execucoes(cur, usuario, None, None, None)
    where, params = _recorte_consulta_execucoes(filtros, params, periodo=periodo)
    cur.execute(f"""SELECT Status, Qtde = COUNT(*), Descartes = SUM(COALESCE(LinhasDescartadas, 0))
                    FROM pub.vExecucaoColeta e {where}
                    GROUP BY Status""", *params)
    execucoes = linhas_como_dict(cur)
    return {
        "execucoes_24h": {r["Status"]: r["Qtde"] for r in execucoes},
        "descartes_24h": sum(r["Descartes"] for r in execucoes),
        "recorte_execucoes_24h": {
            "inicio": periodo.inicio.isoformat().replace("+00:00", "Z"),
            "fim": periodo.fim.isoformat().replace("+00:00", "Z"),
            "base": "INICIO", "fuso": "UTC",
        },
    }


def _resumo_local(cur, usuario, periodo_execucoes_24h):
    def contar(acao, view, expressao="COUNT(*)", where="1=1", *, recurso=None):
        if not _tem_area(usuario, acao):
            return None
        acl, params = (predicado_banco(usuario, acao, "v.FonteId", "v." + recurso) if recurso
                       else predicado_fonte(usuario, acao, "v.FonteId"))
        cur.execute(f"SELECT {expressao} FROM {view} v WHERE ({acl}) AND ({where}) OPTION (MAXDOP 1)", *params)
        return int(cur.fetchone()[0])
    env_acl, env_params = _predicado_ambiente(usuario)
    cur.execute(f"SELECT COUNT(*) FROM ctrl.Ambiente a WHERE a.Ativo = 1 AND ({env_acl})", *env_params)
    ambientes = int(cur.fetchone()[0])
    calculado_em = _agora_agendas()
    agendas = _itens_agenda(cur, usuario=usuario, calculado_em=calculado_em,
                           tolerancia_min=get_settings().tolerancia_atraso_min)
    resumo = {
        "ambientes": ambientes,
        "fontes_ativas": contar("operacao.ler", "ctrl.Fonte", where="EstaAtiva = 1"),
        "objetos_catalogados": contar("catalogo.ler", "pub.vCatalogoDados", "COUNT(DISTINCT ObjetoId)", recurso="ObjetoRecursoBancoId"),
        "colunas_catalogadas": contar("catalogo.ler", "pub.vCatalogoDados", "COUNT(ColunaId)", recurso="ColunaRecursoBancoId"),
        "pii_pendentes": contar("privacidade.ler", "pub.vColunasSensiveis", where="StatusRevisaoPii = 'PENDENTE'", recurso="RecursoBancoId"),
        "colunas_sensiveis": contar("privacidade.ler", "pub.vColunasSensiveis", "COUNT(DISTINCT ColunaId)", recurso="RecursoBancoId"),
        "alto_privilegio": contar("acessos.ler", "pub.vAltoPrivilegio", recurso="RecursoBancoId"),
        "agendas_ativas": sum(a.EstadoEfetivo == "ATIVA" for a in agendas) if _tem_area(usuario, "operacao.ler") else None,
        "dependencias_linhagem": None,
        "scheduler": _resumo_batimento(cur) if _global(usuario, "operacao.ler") else None,
    }
    if _tem_area(usuario, "catalogo.ler"):
        acl, params = _predicado_linhagem(usuario)
        cur.execute(f"SELECT COUNT(*) FROM pub.vLinhagem l WHERE ({acl})", *params)
        resumo["dependencias_linhagem"] = int(cur.fetchone()[0])
    resumo.update(_resumo_execucoes_24h(cur, usuario, periodo_execucoes_24h))
    resumo["areas_disponiveis"] = {a: _tem_area(usuario, a + ".ler")
                                  for a in ("catalogo", "privacidade", "acessos", "operacao")}
    return resumo


def _total(cur, sql_base: str, params: list) -> int:
    cur.execute(f"SELECT COUNT(*) FROM ({sql_base}) t", *params)
    return int(cur.fetchone()[0])


def _paginado(cur, sql_base: str, params: list, ordem: str, pag: dict) -> tuple[list[dict], int]:
    total = _total(cur, sql_base, params)
    cur.execute(
        f"{sql_base} ORDER BY {ordem} OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
        *params, pag["offset"], pag["tamanho"],
    )
    return linhas_como_dict(cur), total


_SQL_AGENDAS = """
    SELECT AgendaId, FonteId, NomeFonte, Dominio, JanelaId, NomeJanela,
           ExpressaoCron, FusoHorario, JanelaAtiva, EstaAtiva,
           UltimaExecucaoEm, Observacao, FonteAtiva, VersaoAgenda, VersaoJanela
    FROM pub.vAgenda
    ORDER BY AgendaId
"""


def _agora_agendas() -> datetime:
    """Um unico relogio UTC naive, no mesmo referencial DATETIME2 do metastore."""
    import datetime as dt

    return dt.datetime.now(dt.UTC).replace(tzinfo=None)


def _itens_agenda(cur, *, usuario, calculado_em: datetime, tolerancia_min: int) -> list[ItemAgenda]:
    sql_acl, params = predicado_fonte(usuario, "operacao.ler", "a.FonteId")
    cur.execute(_SQL_AGENDAS.replace("FROM pub.vAgenda", f"FROM pub.vAgenda a WHERE ({sql_acl})"), *params)
    itens = []
    for dados in linhas_como_dict(cur):
        item = derivar_item_agenda(
            dados,
            calculado_em=calculado_em,
            tolerancia_atraso_min=tolerancia_min,
        )
        if _moderno(usuario):
            recurso = (Recurso(TipoEscopo.GLOBAL) if item.FonteId is None
                       else resolver_fonte(usuario, "operacao.ler", item.FonteId, cur=cur))
            acao_gestao = "admin.parametros" if item.FonteId is None else "operacao.agendar"
            item.capacidades = [acao for acao in ("operacao.ler", acao_gestao)
                                if _tem_recurso(usuario, acao, recurso)
                                and (item.FonteId is not None or _global(usuario, "admin.parametros"))]
            estado_autorizacao = cur.execute(
                "SELECT CASE WHEN au.AgendaId IS NULL THEN 'PENDENTE' "
                "WHEN au.Ativa=0 OR au.RevogadaEm IS NOT NULL THEN 'REVOGADA' "
                "WHEN au.VersaoAgenda<>a.VersaoConfiguracao OR au.Dominio<>a.Dominio "
                "OR ISNULL(au.FonteId,-1)<>ISNULL(a.FonteId,-1) "
                "OR (a.FonteId IS NOT NULL AND (au.Ambiente IS NULL OR au.Ambiente<>f.Ambiente)) "
                "THEN 'CONFIGURACAO_ALTERADA' ELSE 'AUTORIZADA' END "
                "FROM ctrl.Agenda a LEFT JOIN ctrl.Fonte f ON f.FonteId=a.FonteId "
                "LEFT JOIN web.AutoridadeAgenda au ON au.AgendaId=a.AgendaId WHERE a.AgendaId=?",
                item.AgendaId,
            ).fetchval()
            item.autorizacao_execucao = estado_autorizacao
            item.execucao_autorizada = estado_autorizacao == "AUTORIZADA"
        itens.append(item)
    return itens


# ============================== INICIO / INSIGHTS ==============================
# Cada processo protege sua capacidade; a configuracao so muda apos reiniciar.
_vagas_resumo = BoundedSemaphore(get_settings().insights_resumo_max_concorrentes)


@contextmanager
def _vaga_resumo() -> Iterator[None]:
    # Nao esperar aqui: uma fila consumiria os workers que atendem as outras rotas.
    if not _vagas_resumo.acquire(blocking=False):
        raise HTTPException(
            status_code=503,
            detail="Resumo temporariamente ocupado",
            headers={"Retry-After": "3"},
        )
    try:
        yield
    finally:
        _vagas_resumo.release()


@router.get("/insights/resumo", tags=["Inicio"],
            summary="Numeros do painel inicial e batimento do coletor")
def insights_resumo( usuario=Depends(obter_usuario_atual)) -> dict:
    with _vaga_resumo(), leitura_snapshot() as cur:
        fim = datetime.now(UTC)
        periodo_execucoes_24h = PeriodoExecucoes(fim - timedelta(hours=24), fim)
        if _moderno(usuario):
            return _resumo_local(cur, usuario, periodo_execucoes_24h)
        def val(sql: str):
            cur.execute(sql)
            return cur.fetchone()[0]

        calculado_em = _agora_agendas()
        agendas = _itens_agenda(
            cur,
            usuario=usuario, calculado_em=calculado_em,
            tolerancia_min=get_settings().tolerancia_atraso_min,
        )
        resumo = {
            # alimenta o checklist "Primeiros passos" da home: ambiente e o passo 1 e
            # bloqueia o cadastro de fonte (FK) - sem ele o cliente nao sai do lugar
            "ambientes": val("SELECT COUNT(*) FROM ctrl.Ambiente WHERE Ativo = 1"),
            "fontes_ativas": val("SELECT COUNT(*) FROM ctrl.Fonte WHERE EstaAtiva = 1"),
            # R30: limitar so estas contagens reduz os grants paralelos que
            # esgotavam a memoria de execucao sob dois resumos simultaneos.
            "objetos_catalogados": val("SELECT COUNT(DISTINCT ObjetoId) FROM pub.vCatalogoDados OPTION (MAXDOP 1)"),
            "colunas_catalogadas": val(
                "SELECT COUNT(ColunaId) FROM pub.vCatalogoDados "
                "WHERE ColunaId IS NOT NULL OPTION (MAXDOP 1)"
            ),
            "pii_pendentes": val("SELECT COUNT(*) FROM pub.vColunasSensiveis WHERE StatusRevisaoPii = 'PENDENTE'"),
            # DISTINCT: a view tem fan-out por candidato (coluna com N padroes
            # contava N vezes no numero que vai p/ gestao/DPO)
            "colunas_sensiveis": val("SELECT COUNT(DISTINCT ColunaId) FROM pub.vColunasSensiveis OPTION (MAXDOP 1)"),
            "alto_privilegio": val("SELECT COUNT(*) FROM pub.vAltoPrivilegio"),
            "agendas_ativas": sum(a.EstadoEfetivo == "ATIVA" for a in agendas),
            "dependencias_linhagem": val("SELECT COUNT(*) FROM pub.vLinhagem"),
        }
        resumo.update(_resumo_execucoes_24h(cur, usuario, periodo_execucoes_24h))

        # batimento do coletor (sql/18): sem batimento recente -> banner na home.
        # A23: o batimento comum vem da faixa INTERATIVA (prova que o PROCESSO
        # vive); UltimoTickCheioEm vem da faixa de COLETA (prova que a varredura
        # de agendas/zumbis/reaper completa voltas). Cada um tem limiar proprio -
        # sem o segundo, a faixa de coleta travada deixava o banner verde com as
        # coletas paradas (o falso negativo que o ADR-0021 trocou pelo positivo).
        # A15: uma linha POR REPLICA ("scheduler:<host>") - vivo = a batida mais
        # recente entre todas; replica PARADA = bateu na ultima semana mas parou
        # ha mais que o limiar (com --scale N, a morte de uma so nao aparecia).
        # os limiares entram por CROSS JOIN: subquery dentro de agregado e proibido
        # pelo SQL Server (a suite pegou com um 500 limpo)
        resumo["scheduler"] = _resumo_batimento(cur)
        return resumo


@router.get("/insights/tendencias", tags=["Inicio"])
def insights_tendencias(dias: int = Query(30, ge=7, le=180), usuario=Depends(obter_usuario_atual)) -> dict:
    """Series diarias p/ sparklines do Inicio (F4)."""
    with leitura_snapshot() as cur:
        sql_acl, p_acl = _predicado_execucao(usuario)
        cur.execute(f"""
            SELECT Dia = CAST(IniciadoEm AS DATE), Status, Qtde = COUNT(*)
            FROM pub.vExecucaoColeta e
            WHERE IniciadoEm >= DATEADD(DAY, -?, SYSUTCDATETIME()) AND ({sql_acl})
            GROUP BY CAST(IniciadoEm AS DATE), Status ORDER BY Dia
        """, dias, *p_acl)
        execucoes = linhas_como_dict(cur)
        cur.execute(f"""
            SELECT Dia = CAST(IniciadoEm AS DATE), Total = ISNULL(SUM(LinhasDescartadas), 0)
            FROM pub.vExecucaoColeta e
            WHERE IniciadoEm >= DATEADD(DAY, -?, SYSUTCDATETIME()) AND ({sql_acl})
            GROUP BY CAST(IniciadoEm AS DATE) ORDER BY Dia
        """, dias, *p_acl)
        descartes = linhas_como_dict(cur)
        crescimento = None
        if _global(usuario, "catalogo.ler"):
            cur.execute("""
                SELECT Data, UsadoMB = SUM(UsadoMB)
                FROM pub.vCrescimentoBancoDiario
                WHERE Data >= DATEADD(DAY, -?, SYSUTCDATETIME())
                GROUP BY Data ORDER BY Data
            """, dias)
            crescimento = linhas_como_dict(cur)
    operacao = _tem_area(usuario, "operacao.ler")
    return {"execucoes": execucoes if operacao else None,
            "descartes": descartes if operacao else None, "crescimento": crescimento}


# ==================================== FONTES ===================================
@router.get(
    "/fontes",
    tags=["Coleta"],
    response_model=RespostaListaFontes | ListaFontesLeitura,
    summary="Listar fontes cadastradas",
)
def listar_fontes( usuario=Depends(obter_usuario_atual)) -> RespostaListaFontes:
    with leitura_snapshot() as cur:
        if _moderno(usuario):
            itens = _fontes_contexto(cur, usuario)
            return ListaFontesLeitura(itens=itens, total=len(itens))
        cur.execute("""
            SELECT FonteId, TipoFonte, Hospedagem, NomeFonte, NomeServidor,
                   Ambiente, Descricao, EstaAtiva, ColecaoId, CredencialId,
                   EmpresaId, Localizacao, ModeloServico,
                   versao_fonte = VersaoFonte
            FROM pub.vFonte
            ORDER BY NomeFonte, FonteId
        """)
        itens = linhas_como_dict(cur)
    return RespostaListaFontes(versao_contrato=2, itens=itens, total=len(itens))


@router.get("/colecoes", tags=["Coleta"])
def listar_colecoes( usuario=Depends(obter_usuario_atual)) -> dict:
    """Arvore de colecoes do Mapa de Dados (lista chapada; a UI monta a arvore)."""
    with leitura_snapshot() as cur:
        if _moderno(usuario) and not _global(usuario, "admin.parametros"):
            sql_acl, params = predicado_contexto_fonte(usuario, "f.FonteId")
            cur.execute(f"""
                WITH Visiveis AS (
                    SELECT c.ColecaoId, c.ColecaoPaiId, c.Nome
                    FROM ctrl.Colecao c
                    WHERE EXISTS (SELECT 1 FROM ctrl.Fonte f
                                  WHERE f.ColecaoId = c.ColecaoId AND ({sql_acl}))
                    UNION ALL
                    SELECT p.ColecaoId, p.ColecaoPaiId, p.Nome
                    FROM ctrl.Colecao p JOIN Visiveis v ON v.ColecaoPaiId = p.ColecaoId
                )
                SELECT DISTINCT ColecaoId, ColecaoPaiId, Nome, Descricao = CAST(NULL AS NVARCHAR(400))
                FROM Visiveis ORDER BY ColecaoPaiId, Nome OPTION (MAXRECURSION 100)
            """, *params)
            return {"itens": linhas_como_dict(cur)}
        cur.execute("""
            SELECT ColecaoId, ColecaoPaiId, Nome, Descricao
            FROM ctrl.Colecao ORDER BY ColecaoPaiId, Nome
        """)
        return {"itens": linhas_como_dict(cur)}


@router.get("/janelas", tags=["Coleta"], )
def listar_janelas( usuario=Depends(obter_usuario_atual)) -> dict:
    """Cadencias nomeadas (ctrl.Janela): alimentam o dropdown do form de agenda e
    a tela de Gestao de Janelas (escrita exige OPERADOR - Web#10/AP32: a docstring
    dizia ADMIN, o codigo sempre foi por capability). UsadaPor conta as agendas
    atreladas — o raio de explosao ao desativar (a UI confirma antes de pausar N)."""
    exigir_em_algum_escopo(usuario, "operacao.agendar")
    with cursor() as cur:
        sql_acl, params = predicado_fonte(usuario, "operacao.agendar", "a.FonteId")
        cur.execute(f"""
            SELECT j.JanelaId, j.Nome, j.ExpressaoCron, j.FusoHorario, j.Descricao,
                   j.Ativo, j.AtualizadoEm, j.VersaoJanela,
                   UsadaPor = (SELECT COUNT(*) FROM ctrl.Agenda a WHERE a.JanelaId = j.JanelaId AND ({sql_acl}))
            FROM ctrl.Janela j ORDER BY j.Ativo DESC, j.Nome
        """, *params)
        itens = linhas_como_dict(cur)
        for item in itens:
            item["versao_janela"] = token_janela(item.pop("VersaoJanela"))
            if _moderno(usuario):
                # Nao revelar contagem de fontes ocultas. O booleano informa
                # apenas se esta configuracao compartilhada pode ser editada.
                pendente = cur.execute(
                    f"SELECT TOP(1) 1 FROM ctrl.Agenda a WHERE a.JanelaId=? "
                    f"AND ((a.FonteId IS NULL AND ?=0) OR (a.FonteId IS NOT NULL AND NOT ({sql_acl})))",
                    item["JanelaId"], int(_global(usuario, "admin.parametros")), *params,
                ).fetchone()
                item["impacto_disponivel"] = pendente is None
                item["capacidades"] = ["operacao.agendar"] if pendente is None else []
                if pendente is not None:
                    item["UsadaPor"] = None
        return {"itens": itens}


@router.get("/ambientes", tags=["Coleta"])
def listar_ambientes( usuario=Depends(obter_usuario_atual)) -> dict:
    """Ambientes cadastrados (nomenclatura livre). Alimenta o dropdown do cadastro
    de fonte e o destaque de producao dos badges (EhProducao, nao mais '=== PRD').
    Todos os papeis leem; INSERT/UPDATE so a tela ADMIN (rotas_gestao)."""
    with cursor() as cur:
        sql_acl, params = _predicado_ambiente(usuario)
        cur.execute(f"""
            SELECT Sigla, Nome, EhProducao, Ordem, Ativo
            FROM ctrl.Ambiente a WHERE ({sql_acl}) ORDER BY Ordem, Sigla
        """, *params)
        return {"itens": linhas_como_dict(cur)}


FonteIdPath = Annotated[int, Path(ge=1)]


@router.get(
    "/fontes/{fonte_id}",
    tags=["Coleta"],
    response_model=RespostaDetalheFonte | DetalheFonteLeitura,
    summary="Exibir a ficha tecnica e operacional de uma fonte",
)
def detalhar_fonte(fonte_id: FonteIdPath, usuario=Depends(obter_usuario_atual)) -> RespostaDetalheFonte:
    # A ficha junta configuracao, inventario, teste e saude. RCSI estabiliza cada
    # SELECT isolado; o snapshot curto impede que uma resposta misture instantes.
    with leitura_snapshot() as cur:
        if _moderno(usuario):
            return _detalhe_fonte_local(cur, usuario, fonte_id)
        cur.execute("""
            SELECT FonteId, TipoFonte, Hospedagem, NomeFonte, NomeServidor,
                   Ambiente, Descricao, EstaAtiva, ColecaoId, CredencialId,
                   EmpresaId, Localizacao, ModeloServico,
                   versao_fonte = VersaoFonte
            FROM pub.vFonte
            WHERE FonteId = ?
        """, fonte_id)
        linhas = linhas_como_dict(cur)
        if not linhas:
            raise HTTPException(404, "Fonte nao encontrada")
        fonte = linhas[0]

        # credencial usada nos alvos (nunca expoe segredo - so identificacao)
        fonte["credencial"] = None
        if fonte["CredencialId"] is not None:
            cur.execute("""
                SELECT CredencialId, NomeCredencial, TipoAutenticacao,
                       OrigemSegredo, EstaAtiva
                FROM ctrl.Credencial
                WHERE CredencialId = ?
            """, fonte["CredencialId"])
            creds = linhas_como_dict(cur)
            fonte["credencial"] = creds[0] if creds else None

        # ficha tecnica do servidor - o que o PROPRIO SQL Server informou na coleta
        cur.execute("""
            SELECT FonteId, NomeFonte, NomeServidor, VersaoProduto, NivelProduto,
                   Edicao, Collation, EhClusterizada, HadrHabilitado, Bancos,
                   ColetadoEm
            FROM pub.vInstancia
            WHERE FonteId = ?
        """, fonte_id)
        instancias = linhas_como_dict(cur)
        fonte["instancia"] = instancias[0] if instancias else None

        # bases mapeadas (pedido do time 2026-07-22): estado + tamanho por banco
        cur.execute("""
            SELECT NomeBanco, DescricaoEstado, ModeloRecuperacao, EhSomenteLeitura,
                   EstaCriptografado, UsadoMB, TamanhoDadosMB, LivreMB, MedidoEm
            FROM pub.vBancoFonte WHERE FonteId = ? ORDER BY NomeBanco
        """, fonte_id)
        fonte["bancos"] = linhas_como_dict(cur)

        # registro do teste que validou o cadastro (PRE-teste por ServidorAlvo;
        # casa tambem a CREDENCIAL da fonte - o veredito de outra credencial no
        # mesmo servidor nao vale para esta ficha)
        cur.execute("""
            SELECT TOP 1 Status, SolicitadoEm, ConsumidaEm, ResultadoResumo
            FROM ctrl.SolicitacaoExecucao
            WHERE Dominio = 'TESTE_CONEXAO' AND ServidorAlvo = ?
              AND ((CredencialId IS NULL AND ? IS NULL) OR CredencialId = ?)
            ORDER BY SolicitacaoId DESC
        """, fonte["NomeServidor"], fonte["CredencialId"], fonte["CredencialId"])
        testes = linhas_como_dict(cur)
        fonte["teste_conexao"] = testes[0] if testes else None

        # frescor dos DADOS por dominio (ultima CONCLUIDA) + o ULTIMO STATUS real
        # (AP31): a ficha filtrava so CONCLUIDO - fonte falhando ha uma semana
        # mostrava os dados da ultima coleta boa sem bandeira nenhuma. O frescor
        # continua vindo da ultima boa; a bandeira vem da ultima TENTATIVA.
        cur.execute("""
            SELECT u.Dominio,
                   IniciadoEm        = c.IniciadoEm,
                   DuracaoSegundos   = c.DuracaoSegundos,
                   LinhasColetadas   = c.LinhasColetadas,
                   LinhasDescartadas = c.LinhasDescartadas,
                   UltimoStatus      = u.Status,
                   UltimaTentativaEm = u.IniciadoEm
            FROM (
                SELECT Dominio, Status, IniciadoEm,
                       rn = ROW_NUMBER() OVER (
                           PARTITION BY Dominio ORDER BY IniciadoEm DESC
                       )
                FROM pub.vExecucaoColeta WHERE FonteId = ?
            ) u
            LEFT JOIN (
                SELECT Dominio, IniciadoEm, DuracaoSegundos, LinhasColetadas,
                       LinhasDescartadas,
                       rn = ROW_NUMBER() OVER (
                           PARTITION BY Dominio ORDER BY IniciadoEm DESC
                       )
                FROM pub.vExecucaoColeta
                WHERE FonteId = ? AND Status = 'CONCLUIDO'
            ) c
                   ON c.Dominio = u.Dominio AND c.rn = 1
            WHERE u.rn = 1 ORDER BY u.Dominio
        """, fonte_id, fonte_id)
        fonte["saude_por_dominio"] = linhas_como_dict(cur)
    return RespostaDetalheFonte(versao_contrato=2, **fonte)


# ==================================== AGENDAS ==================================
@router.get(
    "/agendas",
    tags=["Coleta"],
    response_model=RespostaListaAgendas,
    summary="Listar agendas e seu estado operacional calculado",
)
def listar_agendas( usuario=Depends(obter_usuario_atual)) -> RespostaListaAgendas:
    """Projeta pausa, validade do cron e atraso sem alterar o claim do scheduler."""
    exigir_em_algum_escopo(usuario, "operacao.ler")
    calculado_em = _agora_agendas()
    tolerancia_min = get_settings().tolerancia_atraso_min
    with (leitura_snapshot() if _moderno(usuario) else cursor()) as cur:
        itens = _itens_agenda(
            cur,
            usuario=usuario, calculado_em=calculado_em,
            tolerancia_min=tolerancia_min,
        )
    return RespostaListaAgendas(
        versao_contrato=3,
        calculado_em=calculado_em,
        tolerancia_atraso_min=tolerancia_min,
        total=len(itens),
        itens=itens,
    )


# =================================== EXECUCOES =================================
FiltroDominioExecucao = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=20),
]
FiltroStatusExecucao = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=12),
]
class LinhaExecucaoColeta(BaseModel):
    diagnostico_disponivel: bool = True
    ExecucaoId: int
    FonteId: int | None
    NomeFonte: str
    Ambiente: str | None
    NomeServidor: str | None
    Dominio: str = Field(
        description=(
            "Codigo historico do trabalho executado; inclui escopos de coleta, "
            "DETECCAO_PII e rotinas internas."
        ),
    )
    Status: str
    TipoExecucao: str
    IniciadoEm: datetime
    EncerradoEm: datetime | None
    DuracaoSegundos: int | None
    LinhasColetadas: int | None
    LinhasDescartadas: int | None
    MensagemErro: str | None
    TipoFonte: str | None = Field(
        description="Tecnologia da fonte; nula para trabalhos internos sem fonte.",
    )


class RespostaExecucoes(BaseModel):
    versao_contrato: Literal[2]
    itens: list[LinhaExecucaoColeta]
    total: int = Field(ge=0)
    pagina: int = Field(ge=1)
    tamanho: int = Field(ge=1, le=500)


class ErroDetalheExecucao(BaseModel):
    ErroId: int
    ExecucaoId: int
    Contexto: str | None
    NumeroErro: int | None
    MensagemErro: str | None
    CapturadoEm: datetime


class ReconciliacaoDetalheExecucao(BaseModel):
    Entidade: str
    LinhasRecebidas: int
    LinhasDescartadas: int
    RegistradoEm: datetime


class DescarteDetalheExecucao(BaseModel):
    Entidade: str
    CodigoMotivo: str
    NomeBanco: str | None
    NomeEsquema: str | None
    NomeObjeto: str | None
    NomeColuna: str | None
    Detalhe: str | None
    Dica: str
    RegistradoEm: datetime


class RespostaDetalheExecucao(LinhaExecucaoColeta):
    versao_contrato: Literal[2]
    NomeColetor: str | None
    VersaoColetor: str | None
    HeartbeatEm: datetime | None
    CicloId: int | None
    CatalogoExecucaoBaseId: int | None
    Fase: str | None
    erros: list[ErroDetalheExecucao]
    reconciliacao: list[ReconciliacaoDetalheExecucao]
    descartes: list[DescarteDetalheExecucao]


class RespostaDetalheExecucaoLocal(RespostaDetalheExecucao):
    """v3 distingue secoes inacessiveis de secoes consultadas e vazias."""

    versao_contrato: Literal[3]
    erros: list[ErroDetalheExecucao] | None
    reconciliacao: list[ReconciliacaoDetalheExecucao] | None
    descartes: list[DescarteDetalheExecucao] | None


ExecucaoIdPath = Annotated[
    int,
    Path(ge=1, le=9_223_372_036_854_775_807),
]


def _contexto_consulta_execucoes(cur, usuario, fonte_id, dominio, ambiente):
    """Mesmo ACL/contexto antes de agregar ou paginar; concessão BANCO não vira FONTE."""
    sql_acl, params = _predicado_execucao(usuario)
    filtros = [f"({sql_acl})"]
    if fonte_id is not None:
        filtros.append("e.FonteId = ?"); params.append(fonte_id)
    if dominio:
        filtros.append("e.Dominio = ?"); params.append(dominio.upper())
    ambiente_resolvido = resolver_ambiente_filtrado(cur, usuario, ambiente)
    if ambiente_resolvido is not None:
        filtros.append("e.Ambiente = ?"); params.append(ambiente_resolvido)
    return filtros, params, ambiente_resolvido


def _recorte_consulta_execucoes(filtros, params, *, periodo: PeriodoExecucoes | None = None,
                              status=None, com_resultado=False, com_descartes=False):
    filtros, params = list(filtros), list(params)
    if periodo is not None:
        # DATETIME2 do metastore guarda UTC sem offset; nunca usar horário local do servidor.
        filtros.extend(["e.IniciadoEm >= ?", "e.IniciadoEm < ?"])
        params.extend([periodo.inicio.replace(tzinfo=None), periodo.fim.replace(tzinfo=None)])
    if com_resultado:
        filtros.append("e.Status IN (" + ", ".join("?" for _ in RESULTADOS_EXECUCAO) + ")")
        params.extend(RESULTADOS_EXECUCAO)
    if status:
        filtros.append("e.Status = ?"); params.append(status.upper())
    if com_descartes:
        filtros.append("e.LinhasDescartadas > 0")
    return "WHERE " + " AND ".join(filtros), params


@router.get("/insights/execucoes", tags=["Inicio"], response_model=RespostaInsightsExecucoes,
            summary="Resultados de execuções no período UTC e trabalhos em andamento")
def insights_execucoes(
    inicio: InstanteExecucao,
    fim: InstanteExecucao,
    fonte_id: int | None = Query(default=None, ge=1),
    dominio: FiltroDominioExecucao | None = None,
    ambiente: FiltroAmbienteLeitura | None = None,
    usuario=Depends(obter_usuario_atual),
) -> RespostaInsightsExecucoes:
    periodo = periodo_execucoes(inicio, fim)
    exigir_em_algum_escopo(usuario, "operacao.ler")
    with leitura_snapshot() as cur:
        calculado_em = datetime.now(UTC)
        filtros, params, ambiente_resolvido = _contexto_consulta_execucoes(
            cur, usuario, fonte_id, dominio, ambiente,
        )
        where, valores = _recorte_consulta_execucoes(filtros, params, periodo=periodo, com_resultado=True)
        cur.execute(f"""
            SELECT Dia = CAST(e.IniciadoEm AS DATE), e.Status, Qtde = COUNT_BIG(*)
            FROM pub.vExecucaoColeta e {where}
            GROUP BY CAST(e.IniciadoEm AS DATE), e.Status ORDER BY Dia, e.Status
        """, *valores)
        resultados, serie = series_resultados(periodo, linhas_como_dict(cur))
        # Executando é uma situação atual no mesmo contexto, independentemente do início.
        where_ativas, valores_ativas = _recorte_consulta_execucoes(filtros, params, status="EXECUTANDO")
        cur.execute(f"SELECT COUNT_BIG(*) FROM pub.vExecucaoColeta e {where_ativas}", *valores_ativas)
        em_execucao = int(cur.fetchone()[0])
    return RespostaInsightsExecucoes(
        calculado_em=calculado_em,
        recorte=RecorteInsightsExecucoes(inicio=periodo.inicio, fim=periodo.fim, fonte_id=fonte_id,
                                       ambiente=ambiente_resolvido, dominio=dominio.upper() if dominio else None),
        resultados=resultados, serie=serie, total=sum(r.quantidade for r in resultados),
        em_execucao=em_execucao,
    )


@router.get(
    "/execucoes",
    tags=["Coleta"],
    response_model=RespostaExecucoes,
    summary="Historico paginado de coletas, deteccoes e rotinas internas",
)
def listar_execucoes(
    pag: dict = Depends(parametros_pagina),
    fonte_id: int | None = Query(default=None, ge=1),
    dominio: FiltroDominioExecucao | None = None,
    status: FiltroStatusExecucao | None = None,
    ambiente: FiltroAmbienteLeitura | None = None,
    com_descartes: bool = False,
    inicio: InstanteExecucao | None = None,
    fim: InstanteExecucao | None = None,
    com_resultado: bool = False,
    usuario=Depends(obter_usuario_atual),
) -> RespostaExecucoes:
    """Lista trabalhos historicos sem impor a taxonomia da matriz de saude.

    `Dominio` e o nome legado do discriminador de trabalho. Alem dos seis
    escopos coletaveis, o historico inclui DETECCAO_PII e rotinas internas como
    EXPURGO/EXPORT_LEDGER/DIGEST_LEDGER; estas linhas nao viram escopos de saude.
    """
    periodo = periodo_execucoes(inicio, fim)
    exigir_em_algum_escopo(usuario, "operacao.ler")
    with leitura_snapshot() as cur:
        filtros, params, _ = _contexto_consulta_execucoes(cur, usuario, fonte_id, dominio, ambiente)
        where, params = _recorte_consulta_execucoes(filtros, params, periodo=periodo,
                                                 status=status, com_resultado=com_resultado,
                                                 com_descartes=com_descartes)
        mensagem = "MensagemErro" if not _moderno(usuario) else "CAST(NULL AS NVARCHAR(4000)) AS MensagemErro"
        sql = f"""
            SELECT ExecucaoId, FonteId, NomeFonte, Ambiente, NomeServidor, Dominio,
                   Status, TipoExecucao, IniciadoEm, EncerradoEm, DuracaoSegundos,
                   LinhasColetadas, LinhasDescartadas, {mensagem}, TipoFonte
            FROM pub.vExecucaoColeta e {where}
        """
        itens, total = _paginado(
            cur, sql, params, "IniciadoEm DESC, ExecucaoId DESC", pag,
        )
    return RespostaExecucoes(
        versao_contrato=2,
        itens=[{**item, "diagnostico_disponivel": not _moderno(usuario)} for item in itens],
        total=total,
        pagina=pag["pagina"],
        tamanho=pag["tamanho"],
    )


@router.get(
    "/execucoes/{execucao_id}",
    tags=["Coleta"],
    response_model=RespostaDetalheExecucao | RespostaDetalheExecucaoLocal,
    summary="Detalhar uma coleta, deteccao ou rotina interna",
)
def detalhar_execucao(execucao_id: ExecucaoIdPath, usuario=Depends(obter_usuario_atual)) -> RespostaDetalheExecucao | RespostaDetalheExecucaoLocal:
    with leitura_snapshot() as cur:
        recurso, dominio = _autorizar_execucao(cur, usuario, execucao_id)
        cur.execute("""
            SELECT ExecucaoId, FonteId, NomeFonte, Ambiente, NomeServidor, Dominio,
                   Status, TipoExecucao, IniciadoEm, EncerradoEm, DuracaoSegundos,
                   LinhasColetadas, LinhasDescartadas, MensagemErro, TipoFonte,
                   NomeColetor, VersaoColetor, HeartbeatEm, CicloId,
                   CatalogoExecucaoBaseId, Fase
            FROM pub.vExecucaoDetalhe WHERE ExecucaoId = ?
        """, execucao_id)
        linhas = linhas_como_dict(cur)
        if not linhas:
            raise HTTPException(404, "Execucao nao encontrada")
        detalhe = linhas[0]
        if not _pode_diagnostico(usuario, recurso, dominio):
            detalhe.update(MensagemErro=None, erros=None, reconciliacao=None, descartes=None,
                           diagnostico_disponivel=False)
            return RespostaDetalheExecucaoLocal(versao_contrato=3, **detalhe)
        cur.execute("""
            SELECT ErroId, ExecucaoId, Contexto, NumeroErro, MensagemErro, CapturadoEm
            FROM pub.vErroColeta WHERE ExecucaoId = ?
            ORDER BY CapturadoEm, ErroId
        """, execucao_id)
        detalhe["erros"] = linhas_como_dict(cur)
        cur.execute("""
            SELECT Entidade, LinhasRecebidas, LinhasDescartadas, RegistradoEm
            FROM pub.vReconciliacao WHERE ExecucaoId = ?
            ORDER BY Entidade, RegistradoEm, LinhasRecebidas, LinhasDescartadas
        """, execucao_id)
        detalhe["reconciliacao"] = linhas_como_dict(cur)
        # A27 fase 2: QUAIS linhas descartaram e POR QUE - amostra com o elo que
        # quebrou e a dica de remediacao (a contagem acima diz so o quanto)
        cur.execute("""
            SELECT Entidade, CodigoMotivo, NomeBanco, NomeEsquema, NomeObjeto,
                   NomeColuna, Detalhe, Dica, RegistradoEm
            FROM pub.vLinhaDescartada WHERE ExecucaoId = ?
            ORDER BY Entidade, CodigoMotivo, NomeBanco, NomeEsquema, NomeObjeto,
                     NomeColuna, RegistradoEm, Detalhe, Dica
        """, execucao_id)
        detalhe["descartes"] = linhas_como_dict(cur)
    if _moderno(usuario):
        return RespostaDetalheExecucaoLocal(versao_contrato=3, diagnostico_disponivel=True, **detalhe)
    return RespostaDetalheExecucao(versao_contrato=2, **detalhe)


@router.get("/execucoes/{execucao_id}/descartes/csv", tags=["Coleta"],
            summary="Amostra de linhas descartadas em CSV (motivo + dica)",
            response_class=StreamingResponse, responses=RESPOSTA_CSV)
def descartes_csv(execucao_id: ExecucaoIdPath, usuario=Depends(obter_usuario_atual)):
    """A27 fase 2: o relatorio que o operador leva - cada linha descartada da
    amostra com a identidade, o elo da cadeia que quebrou e a dica de remediacao
    (padrao do melhor da classe no mercado: erro por item, categorizado e
    exportavel). A amostra respeita DescarteAmostraMax por entidade; o TOTAL
    esta em ctrl.Reconciliacao e vai no rodape - CSV truncado sem marca e
    evidencia que mente (licao do AP27)."""
    with leitura_snapshot() as cur:
        recurso, dominio = _autorizar_execucao(cur, usuario, execucao_id)
        exigir_recurso(usuario, "dados.exportar", recurso)
        if not _pode_diagnostico(usuario, recurso, dominio):
            raise HTTPException(403, "Leitura do dominio exigida para exportar diagnosticos")
        cur.execute("SELECT ExecucaoId FROM pub.vExecucaoDetalhe WHERE ExecucaoId = ?", execucao_id)
        if cur.fetchone() is None:
            raise HTTPException(404, "Execucao nao encontrada")
        cur.execute("""
            SELECT Entidade, CodigoMotivo, NomeBanco, NomeEsquema, NomeObjeto,
                   NomeColuna, Detalhe, Dica
            FROM pub.vLinhaDescartada WHERE ExecucaoId = ?
            ORDER BY Entidade, CodigoMotivo, NomeBanco, NomeEsquema, NomeObjeto,
                     NomeColuna, RegistradoEm, Detalhe, Dica
        """, execucao_id)
        linhas = linhas_como_dict(cur)
        cur.execute("SELECT ISNULL(SUM(LinhasDescartadas), 0) FROM pub.vReconciliacao "
                    "WHERE ExecucaoId = ?", execucao_id)
        total = int(cur.fetchone()[0])
    colunas = ["Entidade", "CodigoMotivo", "NomeBanco", "NomeEsquema", "NomeObjeto",
               "NomeColuna", "Detalhe", "Dica"]
    if total > len(linhas):
        linhas.append({"Entidade": f"AMOSTRA: {len(linhas)} de {total} descartes "
                                   f"(teto DescarteAmostraMax por entidade; total por "
                                   f"entidade em ctrl.Reconciliacao)"})
    return _csv_resposta(f"descartes_execucao_{execucao_id}.csv", colunas, linhas)


# ==================================== CATALOGO =================================
TermoBuscaCatalogo = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=2, max_length=120),
]


def _escapar_like_literal(valor: str, escape: str = "~") -> str:
    """Escapa metacaracteres do LIKE sem alterar a busca por texto comum.

    O termo da API e sempre literal: `%`, `_` e `[` digitados pelo usuario nao
    podem ampliar a consulta. O proprio caractere de escape precisa ser dobrado
    antes dos demais para continuar pesquisavel.
    """
    return (
        valor.replace(escape, escape * 2)
        .replace("%", f"{escape}%")
        .replace("_", f"{escape}_")
        .replace("[", f"{escape}[")
    )


# Grupos de apresentação do provedor, não uma lista fechada de tipos coletáveis.
# TipoObjeto continua sendo a identidade técnica; um novo código permanece visível.
_GRUPOS_CATALOGO_SQLSERVER = {
    "TABELAS": ("Tabelas", ("U",)),
    "VIEWS": ("Views", ("V",)),
    "PROCEDURES": ("Procedures", ("P",)),
    "FUNCOES": ("Funções", ("FN", "IF", "TF")),
    "GATILHOS": ("Gatilhos", ("TR",)),
    "SEQUENCIAS": ("Sequências", ("SO",)),
    "SINONIMOS": ("Sinônimos", ("SN",)),
}
FiltroNomeCatalogo = Annotated[str, StringConstraints(max_length=120)]
GrupoTipoCatalogo = Annotated[str, StringConstraints(min_length=1, max_length=64)]


def _filtro_tipo_catalogo(
    grupo_tipo: str | None, tipo_objeto: str | None, alias: str = "",
) -> tuple[str, list]:
    prefixo = f"{alias}." if alias else ""
    coluna = f"LTRIM(RTRIM({prefixo}TipoObjeto))"
    extra, params = "", []
    if grupo_tipo is not None:
        grupo = _GRUPOS_CATALOGO_SQLSERVER.get(grupo_tipo)
        if grupo:
            codigos = grupo[1]
            extra += (f" AND {prefixo}TipoFonte = ? AND {coluna} IN ("
                      + ", ".join("?" for _ in codigos) + ")")
            params.extend(["SQLSERVER", *codigos])
        elif grupo_tipo.startswith("TIPO:") and grupo_tipo[5:].strip():
            extra += f" AND {coluna} = ?"
            params.append(grupo_tipo[5:])
        else:
            raise HTTPException(status_code=422, detail="Grupo de tipo inválido.")
    if tipo_objeto:
        extra += f" AND {coluna} = ?"
        params.append(tipo_objeto.strip())
    return extra, params


@router.get("/catalogo/tipos", tags=["Catalogo"])
def catalogo_tipos(
    fonte_id: int = Query(ge=1),
    banco: str = Query(min_length=1),
    esquema: str = Query(min_length=1),
    ambiente: FiltroAmbienteLeitura | None = None,
    filtro_nome: FiltroNomeCatalogo | None = None, usuario=Depends(obter_usuario_atual)) -> dict:
    """Contagens completas do esquema, antes de paginar os ativos.

    A view preserva objetos sem coluna. DISTINCT por ObjetoId evita que a
    quantidade de colunas infle os grupos; o filtro de nome é literal.
    """
    exigir_em_algum_escopo(usuario, "catalogo.ler")
    with leitura_snapshot() as cur:
        ambiente_resolvido = resolver_ambiente_filtrado(cur, usuario, ambiente)
        sql_acl, p_acl = predicado_banco(usuario, "catalogo.ler", "v.FonteId", "v.ObjetoRecursoBancoId")
        extra, params = f" AND ({sql_acl})", [fonte_id, banco, esquema, *p_acl]
        if ambiente_resolvido is not None:
            extra += " AND Ambiente = ?"
            params.append(ambiente_resolvido)
        if filtro_nome:
            extra += " AND NomeObjetoBusca LIKE ? ESCAPE '~'"
            params.append(f"%{_escapar_like_literal(filtro_nome)}%")
        cur.execute(f"""
            SELECT TipoFonte, TipoObjeto = LTRIM(RTRIM(TipoObjeto)),
                   DescricaoTipo = MAX(DescricaoTipo), Objetos = COUNT(DISTINCT ObjetoId)
            FROM pub.vCatalogoDados v
            WHERE FonteId = ? AND NomeBanco = ? AND NomeEsquema = ?{extra}
            GROUP BY TipoFonte, LTRIM(RTRIM(TipoObjeto))
            ORDER BY TipoFonte, LTRIM(RTRIM(TipoObjeto))
        """, *params)
        grupos: dict[str, dict] = {}
        for item in linhas_como_dict(cur):
            tipo = item["TipoObjeto"]
            codigo, nome, tipos = f"TIPO:{tipo}", item["DescricaoTipo"] or tipo, (tipo,)
            if item["TipoFonte"].upper() == "SQLSERVER":
                for chave, (rotulo, codigos) in _GRUPOS_CATALOGO_SQLSERVER.items():
                    if tipo in codigos:
                        codigo, nome, tipos = chave, rotulo, codigos
                        break
            grupo = grupos.setdefault(codigo, {
                "Codigo": codigo, "Nome": nome, "TiposObjeto": list(tipos), "Objetos": 0,
            })
            grupo["Objetos"] += item["Objetos"]
        ordem = list(_GRUPOS_CATALOGO_SQLSERVER)
        itens = sorted(grupos.values(), key=lambda grupo: (
            ordem.index(grupo["Codigo"]) if grupo["Codigo"] in ordem else len(ordem),
            grupo["Nome"].casefold(), grupo["Codigo"],
        ))
        return {"versao_contrato": 1, "itens": itens,
                "total": sum(item["Objetos"] for item in itens)}


@router.get("/catalogo/arvore", tags=["Catalogo"])
def catalogo_arvore(
    fonte_id: int | None = Query(default=None, ge=1),
    fonte: str | None = None,
    banco: str | None = None,
    esquema: str | None = None,
    grupo_tipo: GrupoTipoCatalogo | None = None,
    tipo_objeto: str | None = None,
    filtro_nome: FiltroNomeCatalogo | None = None,
    pag: dict = Depends(parametros_pagina),
    ambiente: FiltroAmbienteLeitura | None = None, usuario=Depends(obter_usuario_atual)) -> dict:
    """Navegacao lazy v2 com FonteId canonico e objetos paginados.

    ADR-0020: o GROUP BY e o `=` vao na coluna de IDENTIDADE (binaria) - dois
    bancos que a origem distingue pela caixa tem que virar DOIS nos da arvore.
    Ja o ORDER BY declara CI_AI: ordem binaria poe `Zebra` antes de `alfa`, e
    ninguem le uma arvore assim."""
    exigir_em_algum_escopo(usuario, "catalogo.ler")
    filtro_tipo, params_tipo = _filtro_tipo_catalogo(grupo_tipo, tipo_objeto)
    if (grupo_tipo is not None or tipo_objeto is not None or filtro_nome is not None) and esquema is None:
        raise HTTPException(status_code=422, detail="Filtros de ativos exigem fonte, banco e esquema.")
    tem_fonte = fonte_id is not None or fonte is not None
    if banco is not None and not tem_fonte:
        raise HTTPException(
            status_code=422,
            detail="banco exige a fonte pai; informe fonte_id (preferencial) ou fonte.",
        )
    if esquema is not None and banco is None:
        raise HTTPException(
            status_code=422,
            detail="esquema exige banco e a fonte pai.",
        )

    with leitura_snapshot() as cur:
        ambiente_resolvido = resolver_ambiente_filtrado(cur, usuario, ambiente)
        filtro_ambiente = " AND Ambiente = ?" if ambiente_resolvido is not None else ""
        params_ambiente = [ambiente_resolvido] if ambiente_resolvido is not None else []
        sql_acl, p_acl = predicado_banco(usuario, "catalogo.ler", "v.FonteId", "v.ObjetoRecursoBancoId")
        filtro_ambiente += f" AND ({sql_acl})"
        params_ambiente.extend(p_acl)
        fonte_resolvida = _resolver_nome_fonte(cur, usuario, fonte_id, fonte) if tem_fonte else None
        if not tem_fonte:
            cur.execute(f"""
                SELECT FonteId, Nome = NomeFonte, Ambiente, NomeServidor,
                       Objetos = COUNT(DISTINCT ObjetoId)
                FROM pub.vCatalogoDados v WHERE 1=1{filtro_ambiente}
                GROUP BY FonteId, NomeFonte, Ambiente, NomeServidor
                ORDER BY NomeFonte COLLATE Latin1_General_CI_AI, FonteId
            """, *params_ambiente)
            itens = linhas_como_dict(cur)
            return {"versao_contrato": 2, "nivel": "fonte",
                    "itens": itens, "total": len(itens)}
        elif banco is None:
            cur.execute(f"""
                SELECT Nome = NomeBanco, RecursoBancoId = MAX(ObjetoRecursoBancoId), Objetos = COUNT(DISTINCT ObjetoId)
                FROM pub.vCatalogoDados v WHERE FonteId = ?{filtro_ambiente}
                GROUP BY NomeBanco
                ORDER BY NomeBanco COLLATE Latin1_General_CI_AI,
                         NomeBanco COLLATE Latin1_General_100_BIN2
            """, fonte_resolvida, *params_ambiente)
            itens = linhas_como_dict(cur)
            resposta = {"versao_contrato": 2, "nivel": "banco",
                        "itens": itens, "total": len(itens)}
            if fonte_id is None and fonte is not None:
                # Adaptador do deep link legado: o SQL Server, dono da collation
                # CI_AI, resolve o rotulo. O frontend nunca replica essa regra.
                resposta["fonte_id_resolvido"] = fonte_resolvida
            return resposta
        elif esquema is None:
            cur.execute(f"""
                SELECT Nome = NomeEsquema, Objetos = COUNT(DISTINCT ObjetoId)
                FROM pub.vCatalogoDados v WHERE FonteId = ? AND NomeBanco = ?{filtro_ambiente}
                GROUP BY NomeEsquema
                ORDER BY NomeEsquema COLLATE Latin1_General_CI_AI,
                         NomeEsquema COLLATE Latin1_General_100_BIN2
            """, fonte_resolvida, banco, *params_ambiente)
            itens = linhas_como_dict(cur)
            return {"versao_contrato": 2, "nivel": "esquema",
                    "itens": itens, "total": len(itens)}
        else:
            # o COLLATE do ORDER BY fica FORA do DISTINCT: `SELECT DISTINCT ... ORDER BY
            # <expressao>` e Msg 145 ("ORDER BY items must appear in the select list").
            # Envolver e melhor que expor uma coluna de ordenacao no payload.
            filtro_ativos = filtro_tipo
            params_ativos = list(params_tipo)
            if filtro_nome:
                filtro_ativos += " AND NomeObjetoBusca LIKE ? ESCAPE '~'"
                params_ativos.append(f"%{_escapar_like_literal(filtro_nome)}%")
            sql = f"""
                SELECT Nome, ObjetoId, TipoObjeto, DescricaoTipo, RecursoBancoId FROM (
                    SELECT DISTINCT Nome = NomeObjeto, ObjetoId, TipoObjeto, DescricaoTipo,
                           RecursoBancoId = ObjetoRecursoBancoId
                    FROM pub.vCatalogoDados v
                    WHERE FonteId = ? AND NomeBanco = ? AND NomeEsquema = ?{filtro_ambiente}{filtro_ativos}
                ) t
            """
            itens, total = _paginado(
                cur,
                sql,
                [fonte_resolvida, banco, esquema, *params_ambiente, *params_ativos],
                "Nome COLLATE Latin1_General_CI_AI, ObjetoId",
                pag,
            )
            return {
                "versao_contrato": 2,
                "nivel": "objeto",
                **envelope(itens, total, pag),
                **({"filtros_aplicados": {
                    "grupo_tipo": grupo_tipo, "tipo_objeto": tipo_objeto,
                    "filtro_nome": filtro_nome or "",
                }} if grupo_tipo is not None or tipo_objeto is not None or filtro_nome is not None else {}),
            }


@router.get("/catalogo/busca", tags=["Catalogo"])
def catalogo_busca(
    q: Annotated[
        TermoBuscaCatalogo,
        Query(description="Texto literal, de 2 a 120 caracteres"),
    ],
    pag: dict = Depends(parametros_pagina),
    fonte_id: int | None = Query(default=None, ge=1),
    fonte: str | None = None,
    banco: str | None = None,
    tipo_objeto: str | None = None,
    grupo_tipo: GrupoTipoCatalogo | None = None,
    esquema: str | None = None,
    so_pii: bool = False,
    ambiente: FiltroAmbienteLeitura | None = None, usuario=Depends(obter_usuario_atual)) -> dict:
    """Busca com RANKING (F4) reescrita em DUAS PERNAS (docs/13): a view tem 1
    linha por coluna, entao match de objeto duplicava N vezes (1 por coluna) e
    inflava o total. Perna (a) = objetos DISTINTOS; perna (b) = colunas que
    casam. Facetas opcionais (fonte/banco/tipo/PII) e badge EhPii por linha.
    Ranking: comeca-com > contem; objeto > coluna. Desempate unico p/ paginacao."""
    exigir_em_algum_escopo(usuario, "catalogo.ler")
    if so_pii:
        exigir_em_algum_escopo(usuario, "privacidade.ler")
    filtro_tipo, params_tipo = _filtro_tipo_catalogo(grupo_tipo, tipo_objeto, "v")
    if esquema is not None and (banco is None or (fonte_id is None and fonte is None)):
        raise HTTPException(status_code=422, detail="esquema exige banco e a fonte pai.")
    termo_like = _escapar_like_literal(q)
    padrao, prefixo = f"%{termo_like}%", f"{termo_like}%"
    def facetas(alias: str, *, coluna=False) -> tuple[str, list]:
        identidade = "ColunaRecursoBancoId" if coluna else "ObjetoRecursoBancoId"
        sql_acl, params = predicado_banco(usuario, "catalogo.ler", f"{alias}.FonteId", f"{alias}.{identidade}")
        extra = f" AND ({sql_acl})"
        if coluna:
            pai_acl, pai_params = predicado_banco(usuario, "catalogo.ler", f"{alias}.FonteId", f"{alias}.ObjetoRecursoBancoId")
            extra += f" AND ({pai_acl})"
            params.extend(pai_params)
        if so_pii:
            pii_acl, pii_params = predicado_banco(usuario, "privacidade.ler", f"{alias}.FonteId", f"{alias}.ColunaRecursoBancoId")
            extra += f" AND ({pii_acl})"
            params.extend(pii_params)
        if ambiente_resolvido is not None:
            extra += f" AND {alias}.Ambiente = ?"; params.append(ambiente_resolvido)
        if fonte_id is not None or fonte is not None:
            extra += f" AND {alias}.FonteId = ?"; params.append(fonte_resolvida)
        if banco:
            extra += f" AND {alias}.NomeBanco = ?"; params.append(banco)
        if esquema is not None:
            extra += f" AND {alias}.NomeEsquema = ?"; params.append(esquema)
        return extra + filtro_tipo, [*params, *params_tipo]

    with leitura_snapshot() as cur:
        ambiente_resolvido = resolver_ambiente_filtrado(cur, usuario, ambiente)
        fonte_resolvida = _resolver_nome_fonte(cur, usuario, fonte_id, fonte)
        pii_acl, pii_params = predicado_banco(usuario, "privacidade.ler", "v.FonteId", "v.ColunaRecursoBancoId")
        f_obj, p_obj = facetas("v")
        f_col, p_col = facetas("v", coluna=True)
        filtro_pii_col = (" AND EXISTS (SELECT 1 FROM pub.vColunasSensiveis s "
                          "WHERE s.ColunaId = v.ColunaId)") if so_pii else ""
        # Msg 130 (licao do projeto): NUNCA subquery dentro de agregacao - flag por
        # linha na derivada, agregacao por fora. so_pii do objeto via HAVING.
        having_obj = " HAVING MAX(d.FlagPii) = 1" if so_pii else ""

        sql = f"""
        SELECT d.FonteId, d.NomeFonte, d.Ambiente, d.NomeServidor, d.RecursoBancoId,
               d.NomeBanco, d.NomeEsquema, d.NomeObjeto, d.TipoObjeto,
               NomeColuna = CAST(NULL AS SYSNAME), d.ObjetoId, ColunaId = CAST(NULL AS BIGINT),
               TipoResultado = 'objeto',
               Rank = MIN(d.RankLinha),
               EhPii = MAX(d.FlagPii)
        FROM (
            SELECT v.FonteId, v.NomeFonte, v.Ambiente, v.NomeServidor,
                   RecursoBancoId = v.ObjetoRecursoBancoId, v.NomeBanco, v.NomeEsquema,
                   v.NomeObjeto, v.TipoObjeto, v.ObjetoId,
                   -- descricao casa como "contem" (rank 2): documentacao e busca util
                   -- ADR-0020: a IDENTIDADE em pub.* e binaria (dois objetos que a origem
                   -- distingue pela caixa sao dois). BUSCA e outra operacao - quem procura
                   -- "vendas" quer achar "VenDa" - e vai na coluna irma <Nome>Busca.
                    RankLinha = CASE WHEN v.NomeObjetoBusca LIKE ? ESCAPE '~' THEN 0
                                     WHEN v.NomeObjetoBusca LIKE ? ESCAPE '~'
                                       OR v.DescricaoObjeto LIKE ? ESCAPE '~' THEN 2
                                     ELSE 3 END,
                   FlagPii = CASE WHEN NOT ({pii_acl}) THEN NULL WHEN s.ColunaId IS NOT NULL THEN 1 ELSE 0 END
            FROM pub.vCatalogoDados v
            LEFT JOIN pub.vColunasSensiveis s ON s.ColunaId = v.ColunaId
            WHERE (v.NomeObjetoBusca LIKE ? ESCAPE '~'
               OR v.DescricaoObjeto LIKE ? ESCAPE '~'){f_obj}
        ) d
        WHERE d.RankLinha < 3
        GROUP BY d.FonteId, d.NomeFonte, d.Ambiente, d.NomeServidor, d.RecursoBancoId,
                 d.NomeBanco, d.NomeEsquema, d.NomeObjeto, d.TipoObjeto, d.ObjetoId
        {having_obj}
        UNION ALL
        SELECT v.FonteId, v.NomeFonte, v.Ambiente, v.NomeServidor, v.ColunaRecursoBancoId,
               v.NomeBanco, v.NomeEsquema, v.NomeObjeto, v.TipoObjeto,
               v.NomeColuna, v.ObjetoId, v.ColunaId,
               TipoResultado = 'coluna',
               Rank = CASE WHEN v.NomeColunaBusca LIKE ? ESCAPE '~' THEN 1 ELSE 2 END,
               EhPii = CASE WHEN NOT ({pii_acl}) THEN NULL WHEN EXISTS (SELECT 1 FROM pub.vColunasSensiveis s
                                         WHERE s.ColunaId = v.ColunaId) THEN 1 ELSE 0 END
        FROM pub.vCatalogoDados v
        WHERE (v.NomeColunaBusca LIKE ? ESCAPE '~'
           OR v.DescricaoColuna LIKE ? ESCAPE '~'){f_col}{filtro_pii_col}
        """
        params = [prefixo, padrao, padrao, *pii_params, padrao, padrao, *p_obj,
                  prefixo, *pii_params, padrao, padrao, *p_col]
        itens, total = _paginado(cur, f"SELECT * FROM ({sql}) t", params,
                                 "Rank, TipoResultado DESC, NomeObjeto COLLATE Latin1_General_CI_AI, "
                                 "NomeColuna COLLATE Latin1_General_CI_AI, ObjetoId, ColunaId",
                                 pag)
        return {
            **envelope(itens, total, pag),
            **({"filtros_aplicados": {
                "esquema": esquema, "grupo_tipo": grupo_tipo, "tipo_objeto": tipo_objeto,
            }} if esquema is not None or grupo_tipo is not None or tipo_objeto is not None else {}),
        }


MAX_TABELAS_DIAGRAMA = 80   # sementes; externos disputam o teto total de nós


@router.get("/catalogo/diagrama", tags=["Catalogo"])
def catalogo_diagrama(
    banco: str,
    esquema: str,
    fonte_id: int | None = Query(default=None, ge=1),
    fonte: str | None = None,
    foco: str | None = None,
    niveis: int = Query(1, ge=1, le=2), usuario=Depends(obter_usuario_atual)) -> dict:
    """Recorte ER consultivo: visão inicial ou vizinhança progressiva de tabela.
    Arestas, nós internos e externos compartilham limites explícitos.
    """
    from .grafo_recorte import MAX_ARESTAS_GRAFO, MAX_NOS_GRAFO, recortar_relacoes

    exigir_em_algum_escopo(usuario, "catalogo.ler")
    limites = {"limite_nos": MAX_NOS_GRAFO, "limite_arestas": MAX_ARESTAS_GRAFO,
               "niveis": niveis if foco else 1}
    if fonte_id is None and fonte is None:
        raise HTTPException(status_code=422, detail="Informe fonte_id (preferencial) ou fonte.")
    with leitura_snapshot() as cur:
        fonte_resolvida = _resolver_nome_fonte(cur, usuario, fonte_id, fonte)
        if fonte_resolvida is None:
            return {"tabelas": [], "arestas": [], "pii": None, "truncado": False,
                    "total_tabelas": 0, **limites}
        resolver_contexto_fonte(cur, usuario, fonte_resolvida, acao="catalogo.ler")
        leitura, p_leitura = predicado_banco(usuario, "catalogo.ler", "c.FonteId", "c.ObjetoRecursoBancoId")
        col_acl, p_col = predicado_banco(usuario, "catalogo.ler", "c.FonteId", "c.ColunaRecursoBancoId")
        pii_acl, p_pii = predicado_banco(usuario, "privacidade.ler", "s.FonteId", "s.RecursoBancoId")
        col_pii, p_col_pii = predicado_banco(usuario, "privacidade.ler", "c.FonteId", "c.ColunaRecursoBancoId")
        restricao, p_restricao = _predicado_restricao(usuario)
        restricao = restricao.replace("restricao.", "r.")
        escopo = f"""c.FonteId = ? AND c.NomeBanco = ? AND c.NomeEsquema = ?
                     AND LTRIM(RTRIM(c.TipoObjeto)) = 'U' AND ({leitura})"""
        p_escopo = [fonte_resolvida, banco, esquema, *p_leitura]
        cur.execute(f"SELECT COUNT(DISTINCT c.ObjetoId) FROM pub.vCatalogoDados c WHERE {escopo}", *p_escopo)
        total_tabelas = int(cur.fetchone()[0])
        filtro_foco = " AND c.NomeObjeto = ?" if foco else ""
        cur.execute(f"""
            SELECT DISTINCT TOP ({MAX_TABELAS_DIAGRAMA}) c.ObjetoId, c.NomeObjeto,
                   RecursoBancoId=c.ObjetoRecursoBancoId
            FROM pub.vCatalogoDados c WHERE {escopo}{filtro_foco}
            ORDER BY c.NomeObjeto, c.ObjetoId
        """, *p_escopo, *([foco] if foco else []))
        sementes = linhas_como_dict(cur)
        ids_final = [t["ObjetoId"] for t in sementes]
        if not ids_final:
            return {"tabelas": [], "arestas": [], "pii": None, "truncado": False,
                    "total_tabelas": total_tabelas, **limites}
        truncado = not foco and total_tabelas > len(sementes)
        arestas = []
        fronteira = ids_final
        for _ in range(limites["niveis"]):
            if not fronteira:
                break
            marcadores = ",".join("?" for _ in fronteira)
            cur.execute(f"""
                SELECT DISTINCT TOP ({MAX_ARESTAS_GRAFO + 1})
                       r.ObjetoId AS DeObjetoId, r.ObjetoReferenciadoId AS ParaObjetoId,
                       r.NomeRestricao, r.Definicao, r.ObjetoReferenciado
                FROM pub.vRestricao AS r
                WHERE r.TipoRestricao = 'FK' AND r.ObjetoReferenciadoId IS NOT NULL
                  AND r.ObjetoId IN (SELECT DISTINCT c.ObjetoId FROM pub.vCatalogoDados c WHERE {escopo})
                  AND ({restricao})
                  AND (r.ObjetoId IN ({marcadores}) OR r.ObjetoReferenciadoId IN ({marcadores}))
                ORDER BY r.ObjetoId, r.ObjetoReferenciadoId, r.NomeRestricao
            """, *p_escopo, *p_restricao, *fronteira, *fronteira)
            candidatas = linhas_como_dict(cur)
            anteriores = set(ids_final)
            ids_final, arestas, excedeu = recortar_relacoes(ids_final, [*arestas, *candidatas])
            truncado = truncado or excedeu or len(candidatas) > MAX_ARESTAS_GRAFO
            fronteira = [oid for oid in ids_final if oid not in anteriores]

        marcadores = ",".join("?" for _ in ids_final)
        cur.execute(f"""
            SELECT DISTINCT c.ObjetoId, c.NomeObjeto, RecursoBancoId=c.ObjetoRecursoBancoId
            FROM pub.vCatalogoDados c WHERE {escopo} AND c.ObjetoId IN ({marcadores})
            ORDER BY c.NomeObjeto, c.ObjetoId
        """, *p_escopo, *ids_final)
        tabelas = {t["ObjetoId"]: {**t, "colunas": [], "externa": False}
                   for t in linhas_como_dict(cur)}
        colunas: list[dict] = []
        for tabela in tabelas.values():
            tabela["total_colunas"] = 0
            tabela["colunas_truncadas"] = False
        if tabelas:
            marcadores = ",".join("?" for _ in tabelas)
            cur.execute(f"""
                WITH colunas_recorte AS (
                    SELECT c.ObjetoId, c.NomeColuna, c.TipoCompleto, c.PosicaoOrdinal, c.ColunaId,
                           RecursoBancoId=c.ColunaRecursoBancoId,
                           privacidade_disponivel=CONVERT(bit,CASE WHEN ({col_pii}) THEN 1 ELSE 0 END),
                           TotalColunas=COUNT_BIG(*) OVER (PARTITION BY c.ObjetoId),
                           OrdemNoCartao=ROW_NUMBER() OVER (PARTITION BY c.ObjetoId ORDER BY c.PosicaoOrdinal, c.ColunaId)
                    FROM pub.vCatalogoDados AS c
                    WHERE c.ObjetoId IN ({marcadores}) AND c.ColunaId IS NOT NULL AND ({col_acl})
                )
                SELECT * FROM colunas_recorte WHERE OrdemNoCartao <= 12
                ORDER BY ObjetoId, PosicaoOrdinal, ColunaId
            """, *p_col_pii, *tabelas.keys(), *p_col)
            colunas = linhas_como_dict(cur)

        pii = {}
        if colunas:
            ids_colunas = [col["ColunaId"] for col in colunas]
            cur.execute(f"""
                SELECT DISTINCT s.ColunaId, s.StatusRevisaoPii, s.CategoriaLgpd
                FROM pub.vColunasSensiveis AS s
                JOIN pub.vCatalogoDados AS c ON c.ColunaId = s.ColunaId
                WHERE c.FonteId = ? AND c.NomeBanco = ? AND c.NomeEsquema = ?
                  AND ({leitura}) AND ({col_acl}) AND ({pii_acl})
                  AND c.ColunaId IN ({",".join("?" for _ in ids_colunas)})
            """, fonte_resolvida, banco, esquema, *p_leitura, *p_col, *p_pii, *ids_colunas)
            pii = {p["ColunaId"]: p for p in linhas_como_dict(cur)}
        for col in colunas:
            info = pii.get(col["ColunaId"])
            col["ehPii"] = (info is not None) if col["privacidade_disponivel"] else None
            col["statusPii"] = info["StatusRevisaoPii"] if info else None
            total = int(col.pop("TotalColunas"))
            col.pop("OrdemNoCartao", None)
            if col["ObjetoId"] in tabelas:
                tabela = tabelas[col["ObjetoId"]]
                tabela["total_colunas"] = total
                tabela["colunas_truncadas"] = total > 12
                tabela["colunas"].append(col)
        for aresta in arestas:
            for ponta in ("DeObjetoId", "ParaObjetoId"):
                oid = aresta[ponta]
                if oid not in tabelas:
                    tabelas[oid] = {"ObjetoId": oid,
                                    "NomeObjeto": aresta["ObjetoReferenciado"] or "(externo)",
                                    "colunas": [], "externa": True, "total_colunas": 0, "colunas_truncadas": False}
        return {
            "tabelas": list(tabelas.values()), "arestas": arestas,
            "pii": sum(1 for c in colunas if c["ehPii"]) if colunas and all(c["privacidade_disponivel"] for c in colunas) and not any(t["colunas_truncadas"] for t in tabelas.values()) else None,
            "truncado": truncado, "total_tabelas": total_tabelas, **limites,
        }


@router.get("/catalogo/ativos/{objeto_id}/linhagem-grafo", tags=["Catalogo"])
def ativo_linhagem_grafo(objeto_id: int, niveis: int = Query(2, ge=1, le=3), usuario=Depends(obter_usuario_atual)) -> dict:
    """Ego-network de linhagem (F4): BFS nos dois sentidos ate N niveis.
    Nos externos usam a identidade tecnica completa para nao colidir quando
    nomes iguais existem em servidores, bancos ou esquemas diferentes."""
    from .grafo_recorte import MAX_ARESTAS_GRAFO, MAX_NOS_GRAFO

    limite_nos = MAX_NOS_GRAFO
    nos: dict[str, dict] = {}
    arestas_por_par: dict[tuple[str, str], dict] = {}
    truncado = False

    def flag(valor) -> bool | None:
        return None if valor is None else bool(valor)

    def combinar_flag(atual: bool | None, novo: bool | None) -> bool | None:
        if atual is True or novo is True:
            return True
        if atual is False and novo is False:
            return False
        return None

    def registrar_aresta(de: str, para: str, dados: dict) -> None:
        par = (de, para)
        classe = dados.get("ClasseDependencia")
        if par not in arestas_por_par:
            arestas_por_par[par] = {
                "de": de,
                "para": para,
                "crossDb": flag(dados.get("EhCrossDatabase")),
                "crossServer": flag(dados.get("EhCrossServer")),
                "ambigua": flag(dados.get("EhAmbigua")),
                "classes": [classe] if classe else [],
            }
            return
        aresta = arestas_por_par[par]
        aresta["crossDb"] = combinar_flag(aresta["crossDb"], flag(dados.get("EhCrossDatabase")))
        aresta["crossServer"] = combinar_flag(
            aresta["crossServer"], flag(dados.get("EhCrossServer")),
        )
        aresta["ambigua"] = combinar_flag(
            aresta["ambigua"], flag(dados.get("EhAmbigua")),
        )
        if classe and classe not in aresta["classes"]:
            aresta["classes"].append(classe)

    def chave(
        objeto: int | None,
        nome: str | None,
        servidor: str | None,
        banco: str | None,
        esquema: str | None,
    ) -> str:
        if objeto is not None:
            return str(objeto)
        partes = (servidor, banco, esquema, nome)

        def codificar(parte: str | None) -> str:
            # Ausencia precisa ser diferente de texto vazio e de qualquer
            # identificador SQL valido (inclusive "?").
            return "N" if parte is None else f"S{len(parte)}:{parte}"

        return "ext:" + "|".join(codificar(parte) for parte in partes)

    def registrar_no(
        k: str,
        objeto: int | None,
        nome: str | None,
        servidor: str | None,
        banco: str | None,
        esquema: str | None,
        nivel: int,
    ) -> bool:
        nonlocal truncado
        if k in nos:
            return True
        if len(nos) >= limite_nos:
            truncado = True
            return False
        nos[k] = {
            "id": k,
            "ObjetoId": objeto,
            "Nome": nome or "(referência sem nome)",
            "Servidor": servidor,
            "Banco": banco,
            "Esquema": esquema,
            "Nivel": nivel,
            "Externo": objeto is None,
        }
        return True

    with leitura_snapshot() as cur:
        _autorizar_ativo(cur, usuario, objeto_id, "catalogo.ler", granular=True)
        cur.execute("""
            SELECT TOP 1 NomeObjeto, NomeServidor, NomeBanco, NomeEsquema
            FROM pub.vCatalogoDados WHERE ObjetoId = ?
        """, objeto_id)
        linha = cur.fetchone()
        if linha is None:
            raise HTTPException(404, "Ativo nao encontrado")
        raiz = chave(
            objeto_id, linha.NomeObjeto, linha.NomeServidor,
            linha.NomeBanco, linha.NomeEsquema,
        )
        registrar_no(
            raiz, objeto_id, linha.NomeObjeto, linha.NomeServidor,
            linha.NomeBanco, linha.NomeEsquema, 0,
        )

        sql_acl, p_acl = _predicado_linhagem(usuario)
        fronteira = {objeto_id}
        for nivel in range(1, niveis + 1):
            if not fronteira:
                break
            marcadores = ",".join("?" * len(fronteira))
            ids = sorted(fronteira)
            proxima: set[int] = set()

            # upstream: o que a fronteira referencia (eu -> dependencia)
            cur.execute(f"""
                SELECT DISTINCT TOP ({limite_nos + 1})
                       ObjetoOrigemId, ObjetoOrigem, ServidorOrigem, BancoOrigem, EsquemaOrigem,
                       ObjetoDestinoId, ObjetoDestino, ServidorDestino, BancoDestino, EsquemaDestino,
                       EhCrossDatabase, EhCrossServer, EhAmbigua,
                       ClasseDependencia, EstaNoCatalogo
                FROM pub.vLinhagem l WHERE ObjetoOrigemId IN ({marcadores}) AND ({sql_acl})
                ORDER BY ServidorDestino, BancoDestino, EsquemaDestino, ObjetoDestino, ObjetoDestinoId
            """, *ids, *p_acl)
            linhas_upstream = linhas_como_dict(cur)
            if len(linhas_upstream) >= limite_nos + 1:
                truncado = True
            # downstream: quem referencia a fronteira (consumidor -> eu)
            cur.execute(f"""
                SELECT DISTINCT TOP ({limite_nos + 1})
                       ObjetoOrigemId, ObjetoOrigem, ServidorOrigem, BancoOrigem, EsquemaOrigem,
                       ObjetoDestinoId, ObjetoDestino, ServidorDestino, BancoDestino, EsquemaDestino,
                       EhCrossDatabase, EhCrossServer, EhAmbigua,
                       ClasseDependencia, EstaNoCatalogo
                FROM pub.vLinhagem l WHERE ObjetoDestinoId IN ({marcadores}) AND ({sql_acl})
                ORDER BY ServidorOrigem, BancoOrigem, EsquemaOrigem, ObjetoOrigem, ObjetoOrigemId
            """, *ids, *p_acl)
            linhas_downstream = linhas_como_dict(cur)
            if len(linhas_downstream) >= limite_nos + 1:
                truncado = True

            def registrar_relacao(
                d: dict,
                sentido: Literal["upstream", "downstream"],
                nivel_atual: int,
                proxima_atual: set[int],
            ) -> None:
                nonlocal truncado
                de = chave(
                    d["ObjetoOrigemId"], d["ObjetoOrigem"], d["ServidorOrigem"],
                    d["BancoOrigem"], d["EsquemaOrigem"],
                )
                para = chave(
                    d["ObjetoDestinoId"], d["ObjetoDestino"], d["ServidorDestino"],
                    d["BancoDestino"], d["EsquemaDestino"],
                )
                if (de, para) not in arestas_por_par and len(arestas_por_par) >= MAX_ARESTAS_GRAFO:
                    truncado = True
                    return
                if sentido == "upstream":
                    novo_id = d["ObjetoDestinoId"]
                    registrado = registrar_no(
                        para, novo_id, d["ObjetoDestino"], d["ServidorDestino"],
                        d["BancoDestino"], d["EsquemaDestino"], nivel_atual,
                    )
                else:
                    novo_id = d["ObjetoOrigemId"]
                    registrado = registrar_no(
                        de, novo_id, d["ObjetoOrigem"], d["ServidorOrigem"],
                        d["BancoOrigem"], d["EsquemaOrigem"], nivel_atual,
                    )
                if not registrado:
                    return
                registrar_aresta(de, para, d)
                if novo_id is not None:
                    proxima_atual.add(novo_id)

            # Cada nivel disputa um unico budget. Alternar os dois sentidos
            # impede que um fan-out grande upstream esconda todos os consumidores
            # (ou o inverso). O sentido inicial tambem alterna entre niveis para
            # nao criar preferencia fixa quando resta apenas uma vaga.
            for upstream, downstream in zip_longest(linhas_upstream, linhas_downstream):
                par = ((upstream, "upstream"), (downstream, "downstream"))
                if nivel % 2 == 0:
                    par = tuple(reversed(par))
                for relacao, sentido in par:
                    if relacao is not None:
                        registrar_relacao(relacao, sentido, nivel, proxima)

            fronteira = {o for o in proxima if str(o) not in nos or nos[str(o)]["Nivel"] == nivel}

    arestas = list(arestas_por_par.values())
    for aresta in arestas:
        aresta["classes"].sort()
    return {"raiz": raiz, "nos": list(nos.values()), "arestas": arestas,
            "niveis": niveis, "limite": limite_nos, "limite_arestas": MAX_ARESTAS_GRAFO, "truncado": truncado}


def _cabecalho_ativo(cur, objeto_id: int) -> dict:
    cur.execute("""
        SELECT TOP 1 NomeFonte, NomeBanco, NomeEsquema, NomeObjeto, TipoObjeto, DescricaoTipo,
               DescricaoObjeto, ObjetoId, FonteId, Ambiente, NomeServidor, TipoFonte,
               RecursoBancoId = ObjetoRecursoBancoId
        FROM pub.vCatalogoDados WHERE ObjetoId = ?
    """, objeto_id)
    linhas = linhas_como_dict(cur)
    if not linhas:
        raise HTTPException(404, "Ativo nao encontrado")
    return linhas[0]


def _cabecalho_ativo_ou_tombstone(cur, objeto_id: int) -> dict:
    """Identifica o ativo mesmo depois de ele (ou um ancestral) sair do catalogo."""
    cur.execute("""
        SELECT NomeFonte, NomeBanco, NomeEsquema, NomeObjeto, TipoObjeto,
               DescricaoTipo, DescricaoObjeto, ObjetoId, EstaNoCatalogo,
               FonteId, Ambiente, NomeServidor, TipoFonte, RecursoBancoId
        FROM pub.vAtivoCabecalho
        WHERE ObjetoId = ?
    """, objeto_id)
    linhas = linhas_como_dict(cur)
    if not linhas:
        raise HTTPException(404, "Ativo nao encontrado")
    return linhas[0]


@router.get("/catalogo/ativos/{objeto_id}", tags=["Catalogo"])
def ativo_visao_geral(objeto_id: int, usuario=Depends(obter_usuario_atual)) -> dict:
    with leitura_snapshot() as cur:
        recurso = _autorizar_ativo(cur, usuario, objeto_id, "catalogo.ler", granular=True)
        ativo = _cabecalho_ativo_ou_tombstone(cur, objeto_id)
        if _moderno(usuario):
            ativo["capacidades"] = [acao.value for acao in ACOES_PUBLICADAS if _tem_recurso(usuario, acao, recurso)]
            ativo["areas_disponiveis"] = {
                "catalogo": True, "privacidade": _tem_recurso(usuario, "privacidade.ler", recurso),
                "acessos": _tem_recurso(usuario, "acessos.ler", recurso),
            }
        fonte = Recurso(TipoEscopo.FONTE, fonte_id=ativo["FonteId"], ambiente=ativo["Ambiente"])
        fonte_integral = _tem_recurso(usuario, "catalogo.ler", fonte)
        ativo["funcionalidades_disponiveis"] = {
            "colunas": True, "estrutura": True,
            "classificacao": _tem_recurso(usuario, "privacidade.ler", recurso),
            "linhagem": True, "acessos": _tem_recurso(usuario, "acessos.ler", recurso),
            "historico": True,
        }
        if not ativo["EstaNoCatalogo"]:
            ativo.update({"qtde_colunas": 0, "qtde_indices": 0, "qtde_restricoes": 0,
                          "perfil": None, "perfil_disponivel": False})
            return ativo
        colunas, pc = predicado_banco(usuario, "catalogo.ler", "v.FonteId", "v.ColunaRecursoBancoId")
        cur.execute(f"SELECT COUNT(ColunaId) FROM pub.vCatalogoDados v "
                    f"WHERE ObjetoId=? AND ColunaId IS NOT NULL AND ({colunas})", objeto_id, *pc)
        ativo["qtde_colunas"] = int(cur.fetchone()[0])
        indices, pi = predicado_banco(usuario, "catalogo.ler", "v.FonteId", "v.RecursoBancoId")
        cur.execute(f"SELECT COUNT(*) FROM pub.vIndice v WHERE ObjetoId=? AND ({indices})", objeto_id, *pi)
        ativo["qtde_indices"] = int(cur.fetchone()[0])
        restricoes, pr = _predicado_restricao(usuario)
        cur.execute(f"SELECT COUNT(*) FROM pub.vRestricao restricao "
                    f"WHERE ObjetoId=? AND ({restricoes})", objeto_id, *pr)
        ativo["qtde_restricoes"] = int(cur.fetchone()[0])
        perfil_acl, p_perfil = predicado_banco(usuario, "catalogo.ler", "cab.FonteId", "p.RecursoBancoId")
        cur.execute(f"""SELECT p.LinhasEstimadas, p.EspacoUsadoMB, p.UltimaAtualizacaoDados, p.MedidoEm,
                               p.RecursoBancoId
                        FROM pub.vPerfilTabela p JOIN pub.vAtivoCabecalho cab ON cab.ObjetoId=p.ObjetoId
                        WHERE p.ObjetoId=? AND ({perfil_acl})
                          AND ({1 if fonte_integral else 0}=1 OR p.RecursoBancoId=cab.RecursoBancoId)""", objeto_id, *p_perfil)
        perfis = linhas_como_dict(cur)
        ativo["perfil"] = perfis[0] if perfis else None
        ativo["perfil_disponivel"] = fonte_integral or bool(perfis)
        return ativo


@router.get("/catalogo/ativos/{objeto_id}/colunas", tags=["Catalogo"])
def ativo_colunas(objeto_id: int, pag: dict = Depends(parametros_pagina), usuario=Depends(obter_usuario_atual)) -> dict:
    with leitura_snapshot() as cur:
        _autorizar_ativo(cur, usuario, objeto_id, "catalogo.ler", granular=True)
        _cabecalho_ativo(cur, objeto_id)
        permitido, params = predicado_banco(usuario, "catalogo.ler", "v.FonteId", "v.ColunaRecursoBancoId")
        privacidade, pp = predicado_banco(usuario, "privacidade.ler", "v.FonteId", "v.ColunaRecursoBancoId")
        sql = f"""
            SELECT NomeColuna, PosicaoOrdinal, TipoCompleto, PermiteNulo,
                   EstaMascarada=CASE WHEN ({privacidade}) THEN EstaMascarada END,
                   EstaCriptografada=CASE WHEN ({privacidade}) THEN EstaCriptografada END,
                   DescricaoColuna, ColunaId, RecursoBancoId=ColunaRecursoBancoId
            FROM pub.vCatalogoDados v WHERE ObjetoId=? AND ColunaId IS NOT NULL AND ({permitido})
        """
        itens, total = _paginado(cur, sql, [*pp, *pp, objeto_id, *params], "PosicaoOrdinal", pag)
        return envelope(itens, total, pag)


@router.get("/catalogo/ativos/{objeto_id}/estrutura", tags=["Catalogo"])
def ativo_estrutura(objeto_id: int, usuario=Depends(obter_usuario_atual)) -> dict:
    """Fotografia atomica da estrutura e dos ponteiros de publicacao.

    Uma unica statement sob READ_COMMITTED_SNAPSHOT impede combinar indices,
    restricoes e manifestos observados em instantes diferentes. Os ponteiros de
    ctrl sao a versao da publicacao; UltimaExecucaoId nao tem essa semantica.
    """
    with leitura_snapshot() as cur:
        recurso = _autorizar_ativo(cur, usuario, objeto_id, "catalogo.ler", granular=True)
        fonte_ampla = _tem_recurso(usuario, "catalogo.ler", Recurso(
            TipoEscopo.FONTE, fonte_id=recurso.fonte_id, ambiente=recurso.ambiente))
        sql_indice, p_indice = predicado_banco(usuario, "catalogo.ler", "indice.FonteId", "indice.RecursoBancoId")
        sql_coluna, p_coluna = predicado_banco(usuario, "catalogo.ler", "coluna.FonteId", "coluna.RecursoBancoId")
        col, pc = predicado_banco(usuario, "catalogo.ler", "coluna.FonteId", "coluna.ColunaRecursoBancoId")
        sql_coluna = f"({sql_coluna}) AND ({col})"
        p_coluna.extend(pc)
        sql_mapa, p_mapa = predicado_banco(usuario, "catalogo.ler", "mapa.FonteId", "mapa.RecursoBancoId")
        filha, pf = predicado_banco(usuario, "catalogo.ler", "mapa.FonteId", "mapa.ColunaFilhaRecursoBancoId")
        referenciada, pr = predicado_banco(usuario, "catalogo.ler", "cd.FonteId", "cd.ColunaRecursoBancoId")
        sql_mapa = (f"({sql_mapa}) AND ({filha}) AND ({1 if fonte_ampla else 0}=1 OR EXISTS ("
                    "SELECT 1 FROM pub.vCatalogoDados cd WHERE cd.ColunaId=mapa.ColunaReferenciadaId "
                    f"AND ({referenciada}) AND cd.ColunaRecursoBancoId=mapa.RecursoBancoDestinoId))")
        p_mapa.extend([*pf, *pr])
        sql_destino, p_destino = _predicado_restricao(usuario)
        filtro_destino = f" AND ({sql_destino})"
        cur.execute(f"""
            WITH Cabecalho AS (
                SELECT FonteId, NomeBanco, ObjetoId, NomeObjeto
                FROM pub.vAtivoCabecalho
                WHERE ObjetoId = ? AND EstaNoCatalogo = 1
            )
            SELECT
                cab.ObjetoId,
                cab.NomeObjeto,
                cab.FonteId,
                EstadoBanco = CONVERT(VARCHAR(13), CASE
                    WHEN fonte.FonteId IS NULL OR banco.FonteId IS NULL
                        THEN 'SEM_MANIFESTO'
                    WHEN fonte.VersaoCatalogo = banco.VersaoCatalogo THEN 'ATUAL'
                    ELSE 'DEFASADO'
                END),
                FonteAtualJson = (
                    SELECT p.VersaoCatalogo, p.CatalogoExecucaoId,
                           p.StatusPublicacao, p.PublicadoEm
                    FROM ctrl.CatalogoPublicado AS p
                    WHERE p.FonteId = cab.FonteId AND {1 if fonte_ampla else 0}=1
                    FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER
                ),
                BancoJson = (
                    SELECT p.NomeBanco, p.VersaoCatalogo,
                           p.CatalogoExecucaoId, p.PublicadoEm
                    FROM ctrl.CatalogoBancoPublicado AS p
                    WHERE p.FonteId = cab.FonteId AND p.NomeBanco = cab.NomeBanco
                    FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER
                ),
                IndicesJson = (
                    SELECT indice.IndiceId, indice.ObjetoId, indice.NomeIndice,
                           indice.DescricaoTipoIndice, indice.EhUnico,
                           indice.EhChavePrimaria, indice.EhRestricaoUnica,
                           indice.DefinicaoFiltro, indice.EstaDesabilitado,
                           Colunas = JSON_QUERY(COALESCE((
                               SELECT coluna.ColunaId, coluna.NomeColuna,
                                      coluna.OrdemChave, coluna.EhIncluida,
                                      coluna.EhDescendente
                               FROM pub.vIndiceColuna AS coluna
                               WHERE coluna.IndiceId = indice.IndiceId AND ({sql_coluna})
                               ORDER BY
                                   CASE coluna.EhIncluida
                                       WHEN 0 THEN 0 WHEN 1 THEN 1 ELSE 2 END,
                                   CASE WHEN coluna.OrdemChave IS NULL THEN 1 ELSE 0 END,
                                   coluna.OrdemChave,
                                   coluna.NomeColuna COLLATE Latin1_General_100_BIN2,
                                   coluna.ColunaId
                               FOR JSON PATH, INCLUDE_NULL_VALUES
                           ), N'[]'))
                    FROM pub.vIndice AS indice
                    WHERE indice.ObjetoId = cab.ObjetoId AND ({sql_indice})
                    ORDER BY CASE WHEN indice.NomeIndice IS NULL THEN 0 ELSE 1 END,
                             indice.NomeIndice COLLATE Latin1_General_100_BIN2,
                             indice.IndiceId
                    FOR JSON PATH, INCLUDE_NULL_VALUES
                ),
                RestricoesJson = (
                    SELECT restricao.RestricaoId, restricao.ObjetoId,
                           restricao.NomeRestricao, restricao.TipoRestricao,
                           restricao.Definicao, restricao.ObjetoReferenciadoId,
                           restricao.ObjetoReferenciado, restricao.AcaoExclusao,
                           restricao.AcaoAtualizacao, restricao.EstaDesabilitado,
                           MapeamentosColunas = JSON_QUERY(COALESCE((
                               SELECT mapa.PosicaoOrdinal, mapa.ColunaFilhaId,
                                      mapa.ColunaFilha, mapa.ColunaReferenciadaId,
                                      mapa.ColunaReferenciada
                               FROM pub.vChaveEstrangeiraColuna AS mapa
                               WHERE mapa.RestricaoId = restricao.RestricaoId AND ({sql_mapa})
                               ORDER BY
                                   CASE WHEN mapa.PosicaoOrdinal IS NULL THEN 1 ELSE 0 END,
                                   mapa.PosicaoOrdinal,
                                   mapa.ColunaFilha COLLATE Latin1_General_100_BIN2,
                                   mapa.ColunaFilhaId,
                                   mapa.ColunaReferenciadaId
                               FOR JSON PATH, INCLUDE_NULL_VALUES
                           ), N'[]'))
                    FROM pub.vRestricao AS restricao
                    WHERE restricao.ObjetoId = cab.ObjetoId{filtro_destino}
                    ORDER BY restricao.TipoRestricao COLLATE Latin1_General_100_BIN2,
                             restricao.NomeRestricao COLLATE Latin1_General_100_BIN2,
                             restricao.RestricaoId
                    FOR JSON PATH, INCLUDE_NULL_VALUES
                )
            FROM Cabecalho AS cab
            LEFT JOIN ctrl.CatalogoPublicado AS fonte
              ON fonte.FonteId = cab.FonteId
            LEFT JOIN ctrl.CatalogoBancoPublicado AS banco
              ON banco.FonteId = cab.FonteId AND banco.NomeBanco = cab.NomeBanco;
        """, objeto_id, *p_coluna, *p_indice, *p_mapa, *p_destino)
        linhas = linhas_como_dict(cur)

    if not linhas:
        raise HTTPException(404, "Ativo nao encontrado")

    linha = linhas[0]
    return {
        "versao_contrato": 2,
        "objeto": {
            "ObjetoId": int(linha["ObjetoId"]),
            "NomeObjeto": linha["NomeObjeto"],
        },
        "publicacao": {
            "FonteId": int(linha["FonteId"]),
            "EstadoBanco": linha["EstadoBanco"],
            "FonteAtual": (
                json.loads(linha["FonteAtualJson"])
                if linha["FonteAtualJson"] else None
            ),
            "Banco": (
                json.loads(linha["BancoJson"])
                if linha["BancoJson"] else None
            ),
        },
        "indices": json.loads(linha["IndicesJson"] or "[]"),
        "restricoes": json.loads(linha["RestricoesJson"] or "[]"),
    }


@router.get("/catalogo/ativos/{objeto_id}/classificacao", tags=["Catalogo"])
def ativo_classificacao(
    objeto_id: int, pag: dict = Depends(parametros_pagina), usuario=Depends(obter_usuario_atual)) -> dict:
    """Classificacao do ativo e pagina de colunas com sinais PII ativos.

    O recorte da pagina acontece antes do fan-out dos candidatos: uma coluna
    ocupa exatamente um item mesmo quando possui mais de um sinal.
    """
    with leitura_snapshot() as cur:
        _autorizar_ativo(cur, usuario, objeto_id, "privacidade.ler", granular=True)
        _cabecalho_ativo(cur, objeto_id)
        marc_acl, p_marc = predicado_banco(usuario, "privacidade.ler", "cab.FonteId", "m.RecursoBancoId")
        col_acl, p_col = predicado_banco(usuario, "privacidade.ler", "v.FonteId", "v.ColunaRecursoBancoId")
        sinal_acl, p_sinal = predicado_banco(usuario, "privacidade.ler", "v.FonteId", "v.RecursoBancoId")
        cur.execute(f"""
            SELECT m.ObjetoId, m.RecursoBancoId,
                   DominioDado = NULLIF(LTRIM(RTRIM(DominioDado)), ''),
                   CategoriaLgpd = NULLIF(LTRIM(RTRIM(CategoriaLgpd)), ''),
                   BaseLegal = NULLIF(LTRIM(RTRIM(BaseLegal)), ''),
                   ResponsavelDado = NULLIF(LTRIM(RTRIM(ResponsavelDado)), ''),
                   PoliticaRetencao = NULLIF(LTRIM(RTRIM(PoliticaRetencao)), ''),
                   Observacoes = NULLIF(LTRIM(RTRIM(Observacoes)), ''),
                   AtualizadoPor = NULLIF(LTRIM(RTRIM(AtualizadoPor)), ''),
                   AtualizadoEm
            FROM clsf.MarcacaoCatalogo m
            JOIN pub.vAtivoCabecalho cab ON cab.ObjetoId=m.ObjetoId
            WHERE m.ObjetoId = ? AND ({marc_acl})
              AND (NULLIF(LTRIM(RTRIM(DominioDado)), '') IS NOT NULL
                OR NULLIF(LTRIM(RTRIM(CategoriaLgpd)), '') IS NOT NULL
                OR NULLIF(LTRIM(RTRIM(BaseLegal)), '') IS NOT NULL
                OR NULLIF(LTRIM(RTRIM(ResponsavelDado)), '') IS NOT NULL
                OR NULLIF(LTRIM(RTRIM(PoliticaRetencao)), '') IS NOT NULL
                OR NULLIF(LTRIM(RTRIM(Observacoes)), '') IS NOT NULL)
        """, objeto_id, *p_marc)
        marcacoes_objeto = linhas_como_dict(cur)
        sql_colunas = f"""
            SELECT ObjetoId, NomeColuna, TipoCompleto, EstaMascarada,
                   EstaCriptografada, ColunaId, RecursoBancoId=ColunaRecursoBancoId
            FROM pub.vCatalogoDados v
            WHERE ObjetoId = ? AND ColunaId IS NOT NULL AND ({col_acl})
        """
        itens, total = _paginado(
            cur, sql_colunas, [objeto_id, *p_col],
            "NomeColuna COLLATE Latin1_General_CI_AI, NomeColuna, ColunaId", pag,
        )
        campos_classificacao = (
            "NomeRotulo", "TipoInformacao", "NivelSensibilidade",
            "CategoriaLgpd", "DominioDado", "BaseLegal",
            "ResponsavelDado", "PoliticaRetencao", "Observacoes",
        )
        campos_sinal = ("PadraoPii", "ConfiancaPii", "StatusRevisaoPii")
        itens_por_coluna = {int(item["ColunaId"]): item for item in itens}
        for item in itens:
            item.update({campo: None for campo in campos_classificacao})
            item["SinaisPii"] = []

        if itens_por_coluna:
            marcadores = ", ".join("?" for _ in itens_por_coluna)
            cur.execute(f"""
                SELECT NomeRotulo, TipoInformacao, NivelSensibilidade,
                       CategoriaLgpd, DominioDado, BaseLegal,
                       ResponsavelDado, PoliticaRetencao, Observacoes,
                       PadraoPii, ConfiancaPii, StatusRevisaoPii, ColunaId
                FROM pub.vColunasSensiveis v
                WHERE ColunaId IN ({marcadores}) AND ({sinal_acl})
                ORDER BY ColunaId, PadraoPii COLLATE Latin1_General_CI_AI,
                         PadraoPii COLLATE Latin1_General_100_BIN2
            """, *itens_por_coluna, *p_sinal)
            for linha in linhas_como_dict(cur):
                item = itens_por_coluna[int(linha["ColunaId"])]
                item.update({campo: linha[campo] for campo in campos_classificacao})
                sinal = {campo: linha[campo] for campo in campos_sinal}
                if sinal["ConfiancaPii"] is not None:
                    sinal["ConfiancaPii"] = float(sinal["ConfiancaPii"])
                if any(valor is not None for valor in sinal.values()):
                    item["SinaisPii"].append(sinal)

        resposta = envelope(itens, total, pag)
        resposta["objeto"] = marcacoes_objeto[0] if marcacoes_objeto else None
        return resposta


_LIMITE_LINHAGEM_DIRETA = 500
_CAMPOS_LINHAGEM = """
    NomeFonte, ServidorOrigem, BancoOrigem, EsquemaOrigem,
    ObjetoOrigem, ObjetoOrigemId, ServidorDestino, BancoDestino,
    EsquemaDestino, ObjetoDestino, ObjetoDestinoId,
    EstaResolvida, EhCrossDatabase, EhCrossServer, EhAmbigua,
    ClasseDependencia, EstaNoCatalogo
"""


def _relacoes_diretas(cur, coluna: str, objeto_id: int, ordem: str, *, usuario) -> tuple[list[dict], int]:
    """Carrega relacoes distintas e total no mesmo snapshot da statement."""
    sql_acl, p_acl = _predicado_linhagem(usuario)
    base = f"SELECT DISTINCT {_CAMPOS_LINHAGEM} FROM pub.vLinhagem l WHERE {coluna} = ? AND ({sql_acl})"
    cur.execute(
        f"""
            SELECT TOP ({_LIMITE_LINHAGEM_DIRETA}) relacoes.*,
                   COUNT_BIG(*) OVER() AS TotalRelacoes
            FROM ({base}) AS relacoes
            ORDER BY {ordem}
        """,
        objeto_id, *p_acl,
    )
    itens = linhas_como_dict(cur)
    total = int(itens[0]["TotalRelacoes"]) if itens else 0
    for item in itens:
        item.pop("TotalRelacoes")
    return itens, total


@router.get("/catalogo/ativos/{objeto_id}/linhagem", tags=["Catalogo"])
def ativo_linhagem(objeto_id: int, usuario=Depends(obter_usuario_atual)) -> dict:
    with leitura_snapshot() as cur:
        _autorizar_ativo(cur, usuario, objeto_id, "catalogo.ler", granular=True)
        objeto = _cabecalho_ativo(cur, objeto_id)
        saidas, total_saidas = _relacoes_diretas(
            cur,
            "ObjetoOrigemId",
            objeto_id,
            "ServidorDestino, BancoDestino, EsquemaDestino, ObjetoDestino, ObjetoDestinoId", usuario=usuario,
        )
        entradas, total_entradas = _relacoes_diretas(
            cur,
            "ObjetoDestinoId",
            objeto_id,
            "ServidorOrigem, BancoOrigem, EsquemaOrigem, ObjetoOrigem, ObjetoOrigemId", usuario=usuario,
        )
        return {
            "objeto": objeto,
            "depende_de": saidas,
            "usado_por": entradas,
            "total_depende_de": total_saidas,
            "total_usado_por": total_entradas,
            "limite": _LIMITE_LINHAGEM_DIRETA,
            "truncado_depende_de": total_saidas > len(saidas),
            "truncado_usado_por": total_entradas > len(entradas),
        }


# aresta em pub.vLinhagem: Origem REFERENCIA Destino (Origem depende de Destino).
#   downstream (impacto: "para onde o dado se propaga") = quem me consome,
#     recursivo -> parte de mim como Destino, coleta Origens.
#   upstream (linhagem: "de onde vem") = do que dependo -> parte de mim como
#     Origem, coleta Destinos (podem ser externos/nao resolvidos = folha).
_LIMITE_IMPACTO = 2000


def _fechamento_impacto(cur, objeto_id: int, direcao: str, profundidade: int, *, usuario, exportacao=False) -> tuple[list[dict], bool]:
    """BFS por nivel (trata ciclos via visitados; sem CTE recursiva) devolvendo o
    fechamento transitivo com o MENOR nivel de cada ativo e um flag truncado."""
    if direcao == "upstream":
        col_frente = "ObjetoOrigemId"
        campos = ("ObjetoDestinoId AS ObjetoId, ObjetoDestino AS NomeObjeto, "
                  "ServidorDestino AS NomeServidor, BancoDestino AS NomeBanco, "
                  "EsquemaDestino AS NomeEsquema, "
                  "EstaResolvida, EstaNoCatalogo, EhCrossDatabase, EhCrossServer, "
                  "EhAmbigua, ClasseDependencia")
    else:
        col_frente = "ObjetoDestinoId"
        campos = ("ObjetoOrigemId AS ObjetoId, ObjetoOrigem AS NomeObjeto, "
                  "ServidorOrigem AS NomeServidor, BancoOrigem AS NomeBanco, "
                  "EsquemaOrigem AS NomeEsquema, "
                  "EstaResolvida, EstaNoCatalogo, EhCrossDatabase, EhCrossServer, "
                  "EhAmbigua, ClasseDependencia")

    sql_acl, p_acl = _predicado_linhagem(usuario, exportacao=exportacao)
    vistos_ids: set[int] = set()
    vistos_ext: set[tuple] = set()
    itens: list[dict] = []
    fronteira = {objeto_id}
    truncado = False
    for nivel in range(1, profundidade + 1):
        if not fronteira:
            break
        marcadores = ",".join("?" * len(fronteira))
        cur.execute(
            f"""SELECT DISTINCT TOP ({_LIMITE_IMPACTO + 1}) {campos}
                FROM pub.vLinhagem l
                WHERE {col_frente} IN ({marcadores}) AND ({sql_acl})
                ORDER BY NomeServidor, NomeBanco, NomeEsquema, NomeObjeto, ObjetoId""",
            *sorted(fronteira), *p_acl,
        )
        linhas_nivel = linhas_como_dict(cur)
        consulta_limitada = len(linhas_nivel) >= _LIMITE_IMPACTO + 1
        candidatos: dict[tuple, dict] = {}
        for d in linhas_nivel:
            oid = d["ObjetoId"]
            if oid is not None:
                if oid == objeto_id or oid in vistos_ids:
                    continue
                chave = ("id", int(oid))
            else:
                # externo/nao resolvido (so aparece no upstream): folha. A
                # identidade completa evita fundir homonimos de origens distintas.
                chave = ("externo",
                    d.get("NomeServidor"), d.get("NomeBanco"),
                    d.get("NomeEsquema"), d.get("NomeObjeto"),
                )
                if chave in vistos_ext:
                    continue

            classe = d.get("ClasseDependencia")
            if chave not in candidatos:
                candidatos[chave] = {
                    **d,
                    "ClassesDependencia": [classe] if classe else [],
                }
                continue

            atual = candidatos[chave]
            for campo in (
                "EstaResolvida", "EstaNoCatalogo", "EhCrossDatabase",
                "EhCrossServer", "EhAmbigua",
            ):
                anterior = atual.get(campo)
                novo = d.get(campo)
                if anterior is True or anterior == 1 or novo is True or novo == 1:
                    atual[campo] = True
                elif anterior is None or novo is None:
                    atual[campo] = None
                else:
                    atual[campo] = False
            if classe and classe not in atual["ClassesDependencia"]:
                atual["ClassesDependencia"].append(classe)

        proxima: set[int] = set()
        for chave, d in candidatos.items():
            if len(itens) >= _LIMITE_IMPACTO:
                truncado = True
                break
            d["ClassesDependencia"].sort()
            if len(d["ClassesDependencia"]) > 1:
                d["ClasseDependencia"] = "MISTA"
            elif d["ClassesDependencia"]:
                d["ClasseDependencia"] = d["ClassesDependencia"][0]
            else:
                d["ClasseDependencia"] = None

            oid = d["ObjetoId"]
            if oid is not None:
                vistos_ids.add(int(oid))
                proxima.add(int(oid))
            else:
                vistos_ext.add(chave)
            itens.append({**d, "Nivel": nivel})
        if consulta_limitada:
            truncado = True
        if truncado:
            break
        fronteira = proxima
    itens.sort(key=lambda x: (
        x["Nivel"], x.get("NomeServidor") or "", x.get("NomeBanco") or "",
        x.get("NomeEsquema") or "", x.get("NomeObjeto") or "",
    ))
    return itens, truncado


@router.get("/catalogo/ativos/{objeto_id}/impacto", tags=["Catalogo"])
def ativo_impacto(objeto_id: int, direcao: Literal["downstream", "upstream"] = "downstream",
                  profundidade: int = Query(5, ge=1, le=20), usuario=Depends(obter_usuario_atual)) -> dict:
    """Analise de impacto (docs/13, DataHub Impact Analysis): fechamento
    transitivo da linhagem em uma direcao, ate N niveis - 'para onde o dado
    pessoal se propaga' (downstream) ou 'de onde vem' (upstream)."""
    with leitura_snapshot() as cur:
        _autorizar_ativo(cur, usuario, objeto_id, "catalogo.ler", granular=True)
        raiz = _cabecalho_ativo(cur, objeto_id)   # 404 se nao existe
        itens, truncado = _fechamento_impacto(cur, objeto_id, direcao, profundidade, usuario=usuario)
    return {"raiz": raiz, "direcao": direcao, "profundidade": profundidade,
            "itens": itens, "total": len(itens), "limite": _LIMITE_IMPACTO,
            "truncado": truncado}


@router.get("/catalogo/ativos/{objeto_id}/impacto/csv", tags=["Catalogo"],
            summary="Analise de impacto em CSV",
            response_class=StreamingResponse, responses=RESPOSTA_CSV)
def ativo_impacto_csv(objeto_id: int, direcao: Literal["downstream", "upstream"] = "downstream",
                      profundidade: int = Query(5, ge=1, le=20), usuario=Depends(obter_usuario_atual)):
    """CSV do fechamento transitivo (o auditor leva a evidencia de propagacao)."""
    with leitura_snapshot() as cur:
        recurso = _autorizar_ativo(cur, usuario, objeto_id, "catalogo.ler", granular=True)
        exigir_recurso(usuario, "dados.exportar", recurso)
        raiz = _cabecalho_ativo(cur, objeto_id)
        # AP27: o flag de truncamento era DESCARTADO justo no CSV - "a evidencia
        # que o auditor leva" saia incompleta sem nenhuma marca. Evidencia
        # truncada sem marca e evidencia que mente.
        itens, truncado = _fechamento_impacto(cur, objeto_id, direcao, profundidade, usuario=usuario, exportacao=True)
    colunas = ["Nivel", "NomeObjeto", "NomeServidor", "NomeBanco", "NomeEsquema",
               "ClasseDependencia", "ClassesDependencia", "EstaResolvida", "EstaNoCatalogo",
               "EhCrossDatabase", "EhCrossServer", "EhAmbigua", "ObjetoId"]
    for item in itens:
        item["ClassesDependencia"] = "; ".join(item.get("ClassesDependencia") or [])
    if truncado:
        itens.append({"NomeObjeto": "RESULTADO TRUNCADO: o fechamento passou do teto - "
                                    "reduza a profundidade ou restrinja a direcao; "
                                    "o total real e maior que as linhas acima"})
    return _csv_resposta(f"impacto-{direcao}-{raiz['NomeObjeto']}.csv", colunas, itens)


@router.get("/catalogo/ativos/{objeto_id}/acessos", tags=["Catalogo"])
def ativo_acessos(objeto_id: int, usuario=Depends(obter_usuario_atual)) -> dict:
    with leitura_snapshot() as cur:
        _autorizar_ativo(cur, usuario, objeto_id, "acessos.ler", granular=True)
        _cabecalho_ativo(cur, objeto_id)
        acl, params = predicado_banco(usuario, "acessos.ler", "v.FonteId", "v.RecursoBancoId")
        cur.execute(f"""
            SELECT ObjetoId, NomeConcedido, NomePermissao, EstadoPermissao,
                   DescricaoClasse, NomeSecuravel, NomeConcedente,
                   ConcedidoDesde
            FROM pub.vMatrizAcesso v
            WHERE ObjetoId = ? AND ({acl})
            ORDER BY NomeConcedido, NomePermissao, DescricaoClasse,
                     NomeSecuravel
        """, objeto_id, *params)
        return {"itens": linhas_como_dict(cur)}


_ROTULOS_HISTORICO = {
    "ObjetoIdOrigem": "Identificador na origem",
    "NomeObjeto": "Nome do ativo",
    "DescricaoTipoObjeto": "Descrição do tipo",
    "DataCriacao": "Criado na origem em",
    "DataModificacao": "Alterado na origem em",
    "EhSistema": "Objeto do sistema",
    "Descricao": "Descrição",
    "EstaPresente": "Disponível no catálogo",
    "DefinicaoModulo": "Definição do objeto",
    "NomeColuna": "Nome da coluna",
    "PosicaoOrdinal": "Posição",
    "TipoCompleto": "Tipo da coluna",
    "PermiteNulo": "Aceita nulos",
    "EhIdentidade": "Coluna identidade",
    "EhCalculada": "Coluna calculada",
    "DefinicaoCalculada": "Definição calculada",
    "DefinicaoPadrao": "Valor padrão",
    "NomeCollation": "Collation",
    "EstaMascarada": "Mascaramento",
    "TipoCriptografia": "Criptografia",
    "DominioDado": "Domínio de dados",
    "CategoriaLgpd": "Categoria LGPD",
    "BaseLegal": "Base legal",
    "ResponsavelDado": "Responsável pelo dado",
    "PoliticaRetencao": "Política de retenção",
    "Observacoes": "Observações",
}


def _alteracoes_historico(linha: dict) -> list[dict]:
    """Converte os dois snapshots internos no diff pequeno do contrato HTTP."""
    evento_base = (
        linha["Origem"] == "CATALOGO"
        and linha["TipoAlvo"] == "ATIVO"
        and linha["TipoEvento"] == "CRIACAO"
    )
    if evento_base:
        return []
    # A primeira versao ainda retida pode nao ser a criacao real. Nesse caso o
    # SQL a classifica como ALTERACAO, mas nao existe um estado anterior honesto
    # para publicar como se todos os campos tivessem mudado de NULL.
    if linha["EstadoAntes"] is None and linha["TipoEvento"] != "CRIACAO":
        return []
    antes = json.loads(linha["EstadoAntes"]) if linha["EstadoAntes"] is not None else {}
    depois = json.loads(linha["EstadoDepois"])
    alteracoes = [
        {
            "Campo": campo,
            "Rotulo": _ROTULOS_HISTORICO[campo],
            "Antes": antes.get(campo),
            "Depois": depois.get(campo),
        }
        for campo in depois
        if campo in _ROTULOS_HISTORICO and antes.get(campo) != depois.get(campo)
    ]
    if linha["DefinicaoAlterada"]:
        alteracoes.append({
            "Campo": "DefinicaoModulo",
            "Rotulo": _ROTULOS_HISTORICO["DefinicaoModulo"],
            "Antes": "Versão anterior",
            "Depois": "Versão atualizada",
        })
    return alteracoes


@router.get("/catalogo/ativos/{objeto_id}/historico", tags=["Catalogo"])
def ativo_historico(
    objeto_id: int,
    tipo: Literal["todas", "catalogo", "lgpd"] = "todas",
    pag: dict = Depends(parametros_pagina), usuario=Depends(obter_usuario_atual)) -> dict:
    """Linha do tempo unica do catalogo tecnico e da curadoria LGPD.

    A pagina, o total, o cabecalho e os estados anterior/atual saem da mesma
    statement. Sob READ_COMMITTED_SNAPSHOT isso evita combinar tres instantes
    diferentes quando coleta e curadoria acontecem durante a requisicao.

    EstaNoCatalogo resume a disponibilidade efetiva da cadeia atual; os eventos
    CATALOGO descrevem somente versoes do proprio ativo e de suas colunas. A
    indisponibilidade isolada de um ancestral nao fabrica uma remocao do ativo.
    """
    with leitura_snapshot() as cur:
        # A concessao historica acompanha a geracao da versao, nunca o pai atual.
        # O fallback de FonteId existe apenas para registros legados sem identidade.
        cat_acl, p_cat = predicado_banco(usuario, "catalogo.ler", "hf.FonteId", "hist.RecursoBancoId", historico=True)
        pii_acl, p_pii = predicado_banco(usuario, "privacidade.ler", "hf.FonteId", "hist.RecursoBancoId", historico=True)
        origem_hist = ("LEFT JOIN pub.vRecursoBancoGeracao rg ON rg.RecursoBancoId=hist.RecursoBancoId "
                       "CROSS APPLY (SELECT FonteId=CASE WHEN hist.RecursoBancoId IS NULL "
                       "THEN cab.FonteId ELSE rg.FonteId END) hf")
        cur.execute(f"""
            SELECT TOP(1) hist.NomeObjeto, hist.ObjetoId,
                EstaNoCatalogo=CONVERT(bit,CASE WHEN hist.EhVersaoAtual=1 THEN cab.EstaNoCatalogo ELSE 0 END),
                Catalogo=CONVERT(bit,MAX(CASE WHEN ({cat_acl}) THEN 1 ELSE 0 END) OVER()),
                Privacidade=CONVERT(bit,MAX(CASE WHEN ({pii_acl}) THEN 1 ELSE 0 END) OVER())
            FROM pub.vHistoricoObjeto hist
            JOIN pub.vAtivoCabecalho cab ON cab.ObjetoId=hist.ObjetoId
            {origem_hist}
            WHERE hist.ObjetoId=? AND (({cat_acl}) OR ({pii_acl}))
            ORDER BY hist.ValidoDe DESC, hist.ValidoAte DESC
        """, *p_cat, *p_pii, objeto_id, *p_cat, *p_pii)
        autorizados = linhas_como_dict(cur)
        if not autorizados:
            raise HTTPException(404, "Recurso nao encontrado")
        cabecalho_autorizado = autorizados[0]
        catalogo = bool(cabecalho_autorizado["Catalogo"])
        privacidade = bool(cabecalho_autorizado["Privacidade"])
        if (tipo == "catalogo" and not catalogo) or (tipo == "lgpd" and not privacidade):
            raise HTTPException(403, "Leitura da area exigida")
        if not (catalogo or privacidade):
            raise HTTPException(403, "Leitura da area exigida")
        tipo_efetivo = tipo if catalogo and privacidade else ("catalogo" if catalogo else "lgpd")
        # Private-only changes disappear before comparison, hash, count and paging.
        mascara_antes = "CASE WHEN anterior.__privacidade=1 THEN anterior.EstaMascarada END"
        mascara_depois = "CASE WHEN atual.__privacidade=1 THEN atual.EstaMascarada END"
        cripto_antes = "CASE WHEN anterior.__privacidade=1 THEN anterior.TipoCriptografia END"
        cripto_depois = "CASE WHEN atual.__privacidade=1 THEN atual.TipoCriptografia END"
        atual_visivel = ("EhAtual" if privacidade else
                         "CONVERT(BIT, CASE WHEN ROW_NUMBER() OVER ("
                         "PARTITION BY Origem, TipoAlvo, EntidadeId "
                         "ORDER BY RegistradoEm DESC, EventoPrefixo DESC) = 1 "
                         "THEN 1 ELSE 0 END) AS EhAtual")
        cur.execute(f"""
            WITH Filtro AS (
                SELECT Tipo = CONVERT(VARCHAR(8), ?)
            ),
            Cabecalho AS (
                SELECT ObjetoId, FonteId, NomeObjeto=CONVERT(nvarchar(128),?),
                       EstaNoCatalogo=CONVERT(bit,?)
                FROM pub.vAtivoCabecalho WHERE ObjetoId=?
            ),
            ObjetoSequencia AS (
                SELECT hist.*,
                       Sequencia = ROW_NUMBER() OVER (
                           PARTITION BY hist.ObjetoId, hist.RecursoBancoId
                           ORDER BY hist.ValidoDe, hist.ValidoAte, hist.EhVersaoAtual
                       )
                FROM pub.vHistoricoObjeto AS hist
                JOIN Cabecalho AS cab ON cab.ObjetoId = hist.ObjetoId
                {origem_hist} WHERE ({cat_acl})
            ),
            ObjetoInicial AS (
                SELECT TOP (1) PrimeiraExecucaoId
                FROM ObjetoSequencia
                ORDER BY Sequencia
            ),
            ColunaSequencia AS (
                SELECT hist.*, __privacidade=CONVERT(bit,CASE WHEN ({pii_acl}) THEN 1 ELSE 0 END),
                       Sequencia = ROW_NUMBER() OVER (
                           PARTITION BY hist.ColunaId, hist.RecursoBancoId
                           ORDER BY hist.ValidoDe, hist.ValidoAte, hist.EhVersaoAtual
                       )
                FROM pub.vHistoricoColuna AS hist
                JOIN Cabecalho AS cab ON cab.ObjetoId = hist.ObjetoId
                {origem_hist} WHERE ({cat_acl})
            ),
            MarcacaoSequencia AS (
                SELECT hist.*,
                       Sequencia = ROW_NUMBER() OVER (
                           PARTITION BY hist.MarcacaoId, hist.RecursoBancoId
                           ORDER BY hist.ValidoDe, hist.ValidoAte, hist.EhVersaoAtual
                       ),
                       SignificativasAnteriores = COALESCE(SUM(CONVERT(INT, hist.EhSignificativa)) OVER (
                           PARTITION BY hist.MarcacaoId, hist.RecursoBancoId
                           ORDER BY hist.ValidoDe, hist.ValidoAte, hist.EhVersaoAtual
                           ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                       ), 0)
                FROM pub.vHistoricoMarcacaoCatalogo AS hist
                JOIN Cabecalho AS cab ON cab.ObjetoId = hist.ObjetoAlvoId
                {origem_hist} WHERE ({pii_acl})
            ),
            EventosBrutos AS (
                SELECT
                    EventoPrefixo = CONCAT('catalogo:ativo:', atual.ObjetoId),
                    Origem = CONVERT(VARCHAR(8), 'CATALOGO'),
                    TipoAlvo = CONVERT(VARCHAR(6), 'ATIVO'),
                    EntidadeId = atual.ObjetoId,
                    NomeAlvo = atual.NomeObjeto,
                    TipoEvento = CONVERT(VARCHAR(24), CASE
                        WHEN anterior.ObjetoId IS NULL
                             AND atual.PrimeiraExecucaoId = atual.UltimaExecucaoId
                            THEN 'CRIACAO'
                        WHEN anterior.ObjetoId IS NULL THEN 'ALTERACAO'
                        WHEN anterior.EstaPresente = 1 AND atual.EstaPresente = 0
                            THEN 'REMOCAO'
                        WHEN anterior.EstaPresente = 0 AND atual.EstaPresente = 1
                            THEN 'RESTAURACAO'
                        ELSE 'ALTERACAO' END),
                    RegistradoEm = atual.ValidoDe,
                    EhAtual = atual.EhVersaoAtual,
                    ExecucaoId = atual.UltimaExecucaoId,
                    Autor = CONVERT(NVARCHAR(256), NULL),
                    ColunasIniciais = CONVERT(INT, CASE
                        WHEN anterior.ObjetoId IS NULL
                         AND atual.PrimeiraExecucaoId = atual.UltimaExecucaoId
                        THEN (SELECT COUNT_BIG(*) FROM ColunaSequencia AS primeira
                              WHERE primeira.Sequencia = 1
                                AND primeira.PrimeiraExecucaoId = atual.PrimeiraExecucaoId
                                AND primeira.PrimeiraExecucaoId = primeira.UltimaExecucaoId)
                        ELSE NULL END),
                    EstadoAntes = CASE WHEN anterior.ObjetoId IS NULL THEN NULL ELSE (
                        SELECT anterior.ObjetoIdOrigem AS ObjetoIdOrigem,
                               RTRIM(anterior.NomeObjeto) AS NomeObjeto,
                               anterior.DescricaoTipoObjeto AS DescricaoTipoObjeto,
                               anterior.DataCriacao AS DataCriacao,
                               anterior.DataModificacao AS DataModificacao,
                               anterior.EhSistema AS EhSistema,
                               anterior.Descricao AS Descricao,
                               anterior.EstaPresente AS EstaPresente
                        FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES
                    ) END,
                    EstadoDepois = (
                        SELECT atual.ObjetoIdOrigem AS ObjetoIdOrigem,
                               RTRIM(atual.NomeObjeto) AS NomeObjeto,
                               atual.DescricaoTipoObjeto AS DescricaoTipoObjeto,
                               atual.DataCriacao AS DataCriacao,
                               atual.DataModificacao AS DataModificacao,
                               atual.EhSistema AS EhSistema,
                               atual.Descricao AS Descricao,
                               atual.EstaPresente AS EstaPresente
                        FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES
                    ),
                    DefinicaoAlterada = atual.DefinicaoModuloAlterada,
                    Publicar = CONVERT(BIT, 1)
                FROM ObjetoSequencia AS atual
                LEFT JOIN ObjetoSequencia AS anterior
                  ON anterior.ObjetoId = atual.ObjetoId
                 AND anterior.RecursoBancoId IS NOT DISTINCT FROM atual.RecursoBancoId
                 AND anterior.Sequencia = atual.Sequencia - 1

                UNION ALL

                SELECT
                    CONCAT('catalogo:coluna:', atual.ColunaId),
                    CONVERT(VARCHAR(8), 'CATALOGO'),
                    CONVERT(VARCHAR(6), 'COLUNA'),
                    atual.ColunaId,
                    atual.NomeColuna,
                    CONVERT(VARCHAR(24), CASE
                        WHEN anterior.ColunaId IS NULL
                         AND atual.PrimeiraExecucaoId = atual.UltimaExecucaoId
                            THEN 'CRIACAO'
                        WHEN anterior.ColunaId IS NULL THEN 'ALTERACAO'
                        WHEN anterior.EstaPresente = 1 AND atual.EstaPresente = 0
                            THEN 'REMOCAO'
                        WHEN anterior.EstaPresente = 0 AND atual.EstaPresente = 1
                            THEN 'RESTAURACAO'
                        ELSE 'ALTERACAO' END),
                    atual.ValidoDe,
                    atual.EhVersaoAtual,
                    atual.UltimaExecucaoId,
                    CONVERT(NVARCHAR(256), NULL),
                    CONVERT(INT, NULL),
                    CASE WHEN anterior.ColunaId IS NULL THEN NULL ELSE (
                        SELECT anterior.NomeColuna AS NomeColuna,
                               anterior.PosicaoOrdinal AS PosicaoOrdinal,
                               anterior.TipoCompleto AS TipoCompleto,
                               anterior.PermiteNulo AS PermiteNulo,
                               anterior.EhIdentidade AS EhIdentidade,
                               anterior.EhCalculada AS EhCalculada,
                               anterior.DefinicaoCalculada AS DefinicaoCalculada,
                               anterior.DefinicaoPadrao AS DefinicaoPadrao,
                               anterior.NomeCollation AS NomeCollation,
                               {mascara_antes} AS EstaMascarada,
                               {cripto_antes} AS TipoCriptografia,
                               anterior.Descricao AS Descricao,
                               anterior.EstaPresente AS EstaPresente
                        FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES
                    ) END,
                    (
                        SELECT atual.NomeColuna AS NomeColuna,
                               atual.PosicaoOrdinal AS PosicaoOrdinal,
                               atual.TipoCompleto AS TipoCompleto,
                               atual.PermiteNulo AS PermiteNulo,
                               atual.EhIdentidade AS EhIdentidade,
                               atual.EhCalculada AS EhCalculada,
                               atual.DefinicaoCalculada AS DefinicaoCalculada,
                               atual.DefinicaoPadrao AS DefinicaoPadrao,
                               atual.NomeCollation AS NomeCollation,
                               {mascara_depois} AS EstaMascarada,
                               {cripto_depois} AS TipoCriptografia,
                               atual.Descricao AS Descricao,
                               atual.EstaPresente AS EstaPresente
                        FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES
                    ),
                    CONVERT(BIT, 0),
                    CONVERT(BIT, 1)
                FROM ColunaSequencia AS atual
                LEFT JOIN ColunaSequencia AS anterior
                  ON anterior.ColunaId = atual.ColunaId
                 AND anterior.RecursoBancoId IS NOT DISTINCT FROM atual.RecursoBancoId
                 AND anterior.Sequencia = atual.Sequencia - 1
                WHERE NOT (
                    anterior.ColunaId IS NULL
                    AND atual.PrimeiraExecucaoId = atual.UltimaExecucaoId
                    AND atual.PrimeiraExecucaoId = (SELECT PrimeiraExecucaoId FROM ObjetoInicial)
                )

                UNION ALL

                SELECT
                    CONCAT('lgpd:', LOWER(atual.TipoAlvo), ':',
                           COALESCE(atual.ObjetoId, atual.ColunaId)),
                    CONVERT(VARCHAR(8), 'LGPD'),
                    atual.TipoAlvo,
                    COALESCE(atual.ObjetoId, atual.ColunaId),
                    atual.NomeAlvo,
                    CONVERT(VARCHAR(24), CASE
                        WHEN atual.EhSignificativa = 0 AND anterior.EhSignificativa = 1
                            THEN 'REMOCAO'
                        WHEN atual.EhSignificativa = 1
                         AND atual.SignificativasAnteriores = 0 THEN 'CRIACAO'
                        WHEN atual.EhSignificativa = 1 AND anterior.EhSignificativa = 0
                            THEN 'RESTAURACAO'
                        ELSE 'ALTERACAO' END),
                    atual.ValidoDe,
                    atual.EhVersaoAtual,
                    CONVERT(BIGINT, NULL),
                    atual.AtualizadoPor,
                    CONVERT(INT, NULL),
                    CASE WHEN anterior.MarcacaoId IS NULL THEN NULL ELSE (
                        SELECT anterior.DominioDado AS DominioDado,
                               anterior.CategoriaLgpd AS CategoriaLgpd,
                               anterior.BaseLegal AS BaseLegal,
                               anterior.ResponsavelDado AS ResponsavelDado,
                               anterior.PoliticaRetencao AS PoliticaRetencao,
                               anterior.Observacoes AS Observacoes
                        FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES
                    ) END,
                    (
                        SELECT atual.DominioDado AS DominioDado,
                               atual.CategoriaLgpd AS CategoriaLgpd,
                               atual.BaseLegal AS BaseLegal,
                               atual.ResponsavelDado AS ResponsavelDado,
                               atual.PoliticaRetencao AS PoliticaRetencao,
                               atual.Observacoes AS Observacoes
                        FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES
                    ),
                    CONVERT(BIT, 0),
                    CONVERT(BIT, CASE WHEN atual.EhSignificativa = 1
                                           OR anterior.EhSignificativa = 1
                                      THEN 1 ELSE 0 END)
                FROM MarcacaoSequencia AS atual
                LEFT JOIN MarcacaoSequencia AS anterior
                  ON anterior.MarcacaoId = atual.MarcacaoId
                 AND anterior.RecursoBancoId IS NOT DISTINCT FROM atual.RecursoBancoId
                 AND anterior.Sequencia = atual.Sequencia - 1
            ),
            EventosAlterados AS (
                SELECT *
                FROM EventosBrutos
                WHERE Publicar = 1
                  AND (EstadoAntes IS NULL
                    OR EstadoAntes COLLATE Latin1_General_100_BIN2
                       <> EstadoDepois COLLATE Latin1_General_100_BIN2
                    OR DefinicaoAlterada = 1)
            ),
            Eventos AS (
                SELECT
                    EventoId = CONCAT(
                        EventoPrefixo, ':',
                        CONVERT(VARCHAR(27), RegistradoEm, 126), ':',
                        LOWER(CONVERT(VARCHAR(64), HASHBYTES(
                            'SHA2_256', CONVERT(VARBINARY(MAX), EstadoDepois)
                        ), 2))
                    ),
                    Origem, TipoAlvo, EntidadeId, NomeAlvo, TipoEvento,
                    RegistradoEm, {atual_visivel}, ExecucaoId, Autor, ColunasIniciais,
                    EstadoAntes, EstadoDepois, DefinicaoAlterada
                FROM EventosAlterados
            ),
            EventosFiltrados AS (
                SELECT eventos.*
                FROM Eventos AS eventos
                CROSS JOIN Filtro AS filtro
                WHERE filtro.Tipo = 'todas' OR LOWER(eventos.Origem) = filtro.Tipo
            ),
            Total AS (
                SELECT TotalEventos = COUNT_BIG(*) FROM EventosFiltrados
            ),
            Pagina AS (
                SELECT *
                FROM EventosFiltrados
                ORDER BY RegistradoEm DESC, EventoId DESC
                OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
            )
            SELECT cab.ObjetoId, cab.NomeObjeto, cab.EstaNoCatalogo,
                   total.TotalEventos, RetencaoTecnicaDias = ret.DiasDetalhe,
                   pagina.EventoId, pagina.Origem, pagina.TipoAlvo,
                   pagina.EntidadeId, pagina.NomeAlvo, pagina.TipoEvento,
                   pagina.RegistradoEm, pagina.EhAtual, pagina.ExecucaoId,
                   pagina.Autor, pagina.ColunasIniciais, pagina.EstadoAntes,
                   pagina.EstadoDepois, pagina.DefinicaoAlterada
            FROM Cabecalho AS cab
            CROSS JOIN Total AS total
            OUTER APPLY (
                SELECT DiasDetalhe
                FROM ctrl.ParametroRetencao
                WHERE Alvo = 'HISTORICO_TEMPORAL' AND EstaAtivo = 1
            ) AS ret
            LEFT JOIN Pagina AS pagina ON 1 = 1
            ORDER BY pagina.RegistradoEm DESC, pagina.EventoId DESC;
        """, tipo_efetivo, cabecalho_autorizado["NomeObjeto"], cabecalho_autorizado["EstaNoCatalogo"],
                    objeto_id, *p_cat, *p_pii, *p_cat, *p_pii, pag["offset"], pag["tamanho"])
        linhas = linhas_como_dict(cur)

    if not linhas:
        raise HTTPException(404, "Ativo nao encontrado")

    cabecalho = linhas[0]
    itens = []
    for linha in linhas:
        if linha["EventoId"] is None:
            continue
        itens.append({
            "EventoId": linha["EventoId"],
            "Origem": linha["Origem"],
            "TipoAlvo": linha["TipoAlvo"],
            "EntidadeId": int(linha["EntidadeId"]),
            "NomeAlvo": linha["NomeAlvo"],
            "TipoEvento": linha["TipoEvento"],
            "RegistradoEm": linha["RegistradoEm"],
            "EhAtual": bool(linha["EhAtual"]),
            "ExecucaoId": int(linha["ExecucaoId"]) if linha["ExecucaoId"] is not None else None,
            "Autor": linha["Autor"],
            "ColunasIniciais": linha["ColunasIniciais"],
            "Alteracoes": _alteracoes_historico(linha),
        })

    return {
        "versao_contrato": 2,
        "objeto": {
            "ObjetoId": int(cabecalho["ObjetoId"]),
            "NomeObjeto": cabecalho["NomeObjeto"],
            "EstaNoCatalogo": bool(cabecalho["EstaNoCatalogo"]),
        },
        "itens": itens,
        "total": int(cabecalho["TotalEventos"]),
        "pagina": pag["pagina"],
        "tamanho": pag["tamanho"],
        "filtro": tipo,
        "filtro_efetivo": tipo_efetivo,
        "areas_disponiveis": {"catalogo": catalogo, "privacidade": privacidade},
        "retencao_tecnica_dias": (
            int(cabecalho["RetencaoTecnicaDias"])
            if cabecalho["RetencaoTecnicaDias"] is not None else None
        ),
    }


# ================================= LGPD (F1: leitura) ==========================
@router.get("/lgpd/colunas-sensiveis", tags=["LGPD"])
def colunas_sensiveis(pag: dict = Depends(parametros_pagina),
                      fonte_id: int | None = Query(default=None, ge=1),
                      fonte: str | None = None, banco: str | None = None,
                      status_pii: str | None = None,
                      ambiente: FiltroAmbienteLeitura | None = None, usuario=Depends(obter_usuario_atual)) -> dict:
    exigir_em_algum_escopo(usuario, "privacidade.ler")
    sql_acl, params = predicado_banco(usuario, "privacidade.ler", "v.FonteId", "v.RecursoBancoId")
    filtros = [f"({sql_acl})"]
    if banco:
        filtros.append("NomeBanco = ?"); params.append(banco)
    if status_pii:
        filtros.append("StatusRevisaoPii = ?"); params.append(status_pii.upper())
    with cursor() as cur:
        ambiente_resolvido = resolver_ambiente_filtrado(cur, usuario, ambiente)
        if ambiente_resolvido is not None:
            filtros.append("Ambiente = ?"); params.append(ambiente_resolvido)
        # `fonte` vazio sempre significou "sem filtro" nesta API; preserve-o.
        # Qualquer nome nao vazio passa pelo adaptador seguro do ADR-0028.
        if fonte_id is not None or fonte:
            filtros.append("FonteId = ?")
            params.append(_resolver_nome_fonte(
                cur, usuario, fonte_id, fonte, origem="colunas_sensiveis", acao="privacidade.ler",
            ))
        where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
        sql = f"SELECT * FROM pub.vColunasSensiveis v {where}"
        itens, total = _paginado(cur, sql, params,   # ADR-0020: ordem humana, nao binaria
                                 "NomeFonte COLLATE Latin1_General_CI_AI, FonteId, "
                                 "NomeBanco COLLATE Latin1_General_CI_AI, "
                                 "NomeObjeto COLLATE Latin1_General_CI_AI, "
                                 "NomeColuna COLLATE Latin1_General_CI_AI, ColunaId, "
                                 "PadraoPii COLLATE Latin1_General_100_BIN2", pag)
        return {**envelope(itens, total, pag),
                **({"ambiente_aplicado": ambiente_resolvido} if ambiente is not None else {})}


# ==================================== SEGURANCA ================================
def _escapar_like(valor: str) -> str:
    """LIKE parametrizado ainda interpreta % _ [ do usuario - escapa (docs/13)."""
    return valor.replace("[", "[[]").replace("%", "[%]").replace("_", "[_]")


def _exigir_acessos_servidor(cur, usuario):
    acl, params = predicado_fonte(usuario, "acessos.ler", "f.FonteId")
    if not cur.execute(f"SELECT TOP(1) 1 FROM ctrl.Fonte f WHERE ({acl})", *params).fetchone():
        raise HTTPException(409, {"codigo": "ESCOPO_FONTE_NECESSARIO",
                                 "mensagem": "Permissoes de servidor exigem acesso a fonte inteira."})


def _filtros_contexto_seguranca(
    cur, fonte_id: int | None, fonte: str | None, ambiente: str | None,
    *, usuario, exportacao=False, origem: OrigemIdentidadeFonte,
) -> tuple[list[str], list]:
    if origem == "permissoes_servidor":
        pred = predicado_exportacao if exportacao else predicado_fonte
        sql_acl, params = pred(usuario, "acessos.ler", "v.FonteId")
    else:
        pred = predicado_exportacao_banco if exportacao else predicado_banco
        sql_acl, params = pred(usuario, "acessos.ler", "v.FonteId", "v.RecursoBancoId")
    filtros = [f"({sql_acl})"]
    ambiente_resolvido = resolver_ambiente_filtrado(cur, usuario, ambiente)
    # Nome vazio mantem a compatibilidade de "sem filtro". Nomes nao vazios
    # nunca escolhem silenciosamente entre fontes homonimas, mesmo com ambiente.
    if fonte_id is not None or fonte:
        filtros.append("FonteId = ?")
        params.append(_resolver_nome_fonte(cur, usuario, fonte_id, fonte, origem=origem, acao="acessos.ler"))
    if ambiente_resolvido is not None:
        filtros.append("Ambiente = ?")
        params.append(ambiente_resolvido)
    return filtros, params


def _filtros_matriz(cur, fonte_id, fonte, banco, principal, permissao, estado, ambiente, *, usuario, exportacao=False):
    filtros, params = _filtros_contexto_seguranca(
        cur, fonte_id, fonte, ambiente, usuario=usuario, exportacao=exportacao, origem="matriz_acesso",
    )
    if banco:
        filtros.append("NomeBanco = ?"); params.append(banco)
    if principal:
        # ADR-0020: LIKE vai na coluna irma de BUSCA (a identidade em pub.* e binaria)
        filtros.append("NomeConcedidoBusca LIKE ?")
        params.append(f"%{_escapar_like(principal)}%")
    if permissao:
        filtros.append("NomePermissao = ?"); params.append(permissao.upper())
    if estado:
        filtros.append("EstadoPermissao = ?"); params.append(estado.upper())
    return filtros, params


@router.get("/seguranca/matriz", tags=["Seguranca"],
            summary="Permissoes publicadas (paginado, com membros diretos de papeis SQL)")
def seguranca_matriz(pag: dict = Depends(parametros_pagina),
                     fonte: str | None = None, banco: str | None = None,
                     principal: str | None = None, permissao: str | None = None,
                     estado: str | None = None, ambiente: FiltroAmbienteLeitura | None = None,
                     fonte_id: int | None = Query(default=None, ge=1), usuario=Depends(obter_usuario_atual)) -> dict:
    exigir_em_algum_escopo(usuario, "acessos.ler")
    with leitura_snapshot() as cur:
        filtros, params = _filtros_matriz(
            cur, fonte_id, fonte, banco, principal, permissao, estado, ambiente, usuario=usuario,
        )
        where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
        sql = f"SELECT * FROM pub.vMatrizAcesso v {where}"
        itens, total = _paginado(cur, sql, params,
                                 "NomeBanco, NomeConcedido, NomeSecuravel, NomePermissao, "
                                 "ObjetoId, FonteId, DescricaoClasse", pag)
        return envelope(itens, total, pag)

def _csv_celula(valor) -> str:
    """Serializa celula e neutraliza formulas sem alterar valores numericos."""
    texto = "" if valor is None else str(valor)
    if isinstance(valor, str) and texto.lstrip(" ").startswith(("=", "+", "-", "@", "\t", "\r", "\n")):
        texto = "'" + texto
    return '"' + texto.replace('"', '""') + '"'


def _csv_resposta(nome_arquivo: str, colunas: list[str], linhas: list[dict]):
    """Export CSV server-side (docs/13: auditor precisa levar evidencia).
    Sem lib: join com aspas duplas escapadas, BOM p/ Excel abrir com acentos."""
    import io
    import re
    # nome de OBJETO do alvo pode conter aspas/;/quebra de linha (identificador
    # delimitado) - cru no Content-Disposition malforma o header ou derruba o
    # response (auditoria 2026-08-11). So caracteres seguros no filename.
    nome_arquivo = re.sub(r"[^A-Za-z0-9._-]", "_", nome_arquivo)
    buf = io.StringIO()
    buf.write("﻿")  # BOM: Excel abre acentos com encoding certo
    buf.write(";".join(_csv_celula(c) for c in colunas) + "\r\n")
    for linha in linhas:
        buf.write(";".join(_csv_celula(linha.get(c)) for c in colunas) + "\r\n")
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{nome_arquivo}"'},
    )


@router.get("/seguranca/matriz/csv", tags=["Seguranca"],
            summary="Matriz de acesso em CSV",
            response_class=StreamingResponse, responses=RESPOSTA_CSV)
def seguranca_matriz_csv(fonte: str | None = None, banco: str | None = None,
                         principal: str | None = None, permissao: str | None = None,
                         estado: str | None = None, ambiente: FiltroAmbienteLeitura | None = None,
                         fonte_id: int | None = Query(default=None, ge=1), usuario=Depends(obter_usuario_atual)):
    exigir_em_algum_escopo(usuario, "acessos.ler")
    exigir_em_algum_escopo(usuario, "dados.exportar")
    with leitura_snapshot() as cur:
        filtros, params = _filtros_matriz(
            cur, fonte_id, fonte, banco, principal, permissao, estado, ambiente, usuario=usuario, exportacao=True,
        )
        where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
        # AP27: TOP fixo sem marca fazia o CSV "completo" mentir por omissao -
        # o teto continua (protege a API), mas o corte agora e declarado no rodape
        cur.execute(f"SELECT TOP 50001 * FROM pub.vMatrizAcesso v {where} "
                    "ORDER BY NomeBanco, NomeConcedido, NomeSecuravel, NomePermissao, "
                    "ObjetoId, FonteId, DescricaoClasse", *params)
        linhas = linhas_como_dict(cur)
    colunas = ["NomeFonte", "Ambiente", "NomeServidor", "NomeBanco", "NomeConcedido",
               "NomePermissao", "EstadoPermissao", "DescricaoClasse", "NomeSecuravel",
               "NomeConcedente", "ConcedidoDesde", "FonteId", "TipoConcedido"]
    if len(linhas) > 50000:
        linhas = linhas[:50000]
        linhas.append({"NomeFonte": "RESULTADO TRUNCADO em 50000 linhas: refine os "
                                    "filtros (fonte/banco/principal) para levar o recorte completo"})
    return _csv_resposta("matriz-acesso.csv", colunas, linhas)

@router.get("/seguranca/alto-privilegio", tags=["Seguranca"])
def seguranca_alto_privilegio(fonte: str | None = None, escopo: str | None = None,
                              ambiente: FiltroAmbienteLeitura | None = None,
                              fonte_id: int | None = Query(default=None, ge=1), usuario=Depends(obter_usuario_atual)) -> dict:
    exigir_em_algum_escopo(usuario, "acessos.ler")
    with leitura_snapshot() as cur:
        if escopo == "SERVIDOR":
            _exigir_acessos_servidor(cur, usuario)
        filtros, params = _filtros_contexto_seguranca(
            cur, fonte_id, fonte, ambiente, usuario=usuario, origem="alto_privilegio",
        )
        if escopo:
            filtros.append("Escopo = ?"); params.append(escopo.upper())
        where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
        # SERVIDOR primeiro: as linhas mais criticas no topo (docs/13)
        cur.execute(f"SELECT * FROM pub.vAltoPrivilegio v {where} "
                    "ORDER BY CASE Escopo WHEN 'SERVIDOR' THEN 0 ELSE 1 END, "
                    "NomeRole, NomeMembro, NomeFonte, NomeBanco, FonteId", *params)
        return {"itens": linhas_como_dict(cur)}


@router.get("/seguranca/permissoes-servidor", tags=["Seguranca"])
def seguranca_permissoes_servidor(fonte: str | None = None, permissao: str | None = None,
                                  estado: str | None = None,
                                  ambiente: FiltroAmbienteLeitura | None = None,
                                  fonte_id: int | None = Query(default=None, ge=1), usuario=Depends(obter_usuario_atual)) -> dict:
    """Permissoes de NIVEL SERVIDOR (docs/13): CONTROL SERVER, IMPERSONATE ANY
    LOGIN, ALTER ANY LOGIN... o ponto cego que a matriz de banco nao mostrava."""
    exigir_em_algum_escopo(usuario, "acessos.ler")
    with leitura_snapshot() as cur:
        _exigir_acessos_servidor(cur, usuario)
        filtros, params = _filtros_contexto_seguranca(
            cur, fonte_id, fonte, ambiente, usuario=usuario, origem="permissoes_servidor",
        )
        if permissao:
            filtros.append("NomePermissao = ?"); params.append(permissao.upper())
        if estado:
            filtros.append("EstadoPermissao = ?"); params.append(estado.upper())
        where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
        # DENY primeiro (bloqueio explicito), depois permissoes mais perigosas
        cur.execute(f"SELECT * FROM pub.vPermissaoServidor v {where} "
                    "ORDER BY CASE WHEN EstadoPermissao LIKE 'DENY%' THEN 0 ELSE 1 END, "
                    "NomeServidor, NomeConcedido, NomePermissao, NomeSecuravel, FonteId", *params)
        return {"itens": linhas_como_dict(cur)}


@router.get("/seguranca/membros-role", tags=["Seguranca"])
def seguranca_membros_role(fonte: str | None = None, role: str | None = None,
                           banco: str | None = None,
                           escopo: Literal["BANCO", "SERVIDOR"] | None = None,
                           ambiente: FiltroAmbienteLeitura | None = None,
                           fonte_id: int | None = Query(default=None, ge=1), usuario=Depends(obter_usuario_atual)) -> dict:
    """Vinculos diretos publicados de uma role, com corte explicitamente declarado."""
    exigir_em_algum_escopo(usuario, "acessos.ler")
    limite = 2000
    with leitura_snapshot() as cur:
        if escopo == "SERVIDOR":
            _exigir_acessos_servidor(cur, usuario)
        filtros, params = _filtros_contexto_seguranca(
            cur, fonte_id, fonte, ambiente, usuario=usuario, origem="membros_role",
        )
        if escopo:
            filtros.append("Escopo = ?"); params.append(escopo)
        if role:
            filtros.append("NomeRole = ?"); params.append(role)
        if banco:
            filtros.append("NomeBanco = ?"); params.append(banco)
        where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
        cur.execute(f"SELECT TOP {limite + 1} * FROM pub.vMembroRole v {where} "
                    "ORDER BY Escopo, NomeRole, NomeMembro, NomeFonte, NomeServidor, "
                    "NomeBanco, Ambiente, FonteId", *params)
        itens = linhas_como_dict(cur)
        return {"itens": itens[:limite], "limite": limite, "truncado": len(itens) > limite}


@router.get("/seguranca/principais-risco", tags=["Seguranca"])
def seguranca_principais_risco(fonte: str | None = None, tipo: str | None = None,
                               ambiente: FiltroAmbienteLeitura | None = None,
                               fonte_id: int | None = Query(default=None, ge=1), usuario=Depends(obter_usuario_atual)) -> dict:
    """Higiene de principals (docs/13): users orfaos + logins desabilitados."""
    exigir_em_algum_escopo(usuario, "acessos.ler")
    with leitura_snapshot() as cur:
        filtros, params = _filtros_contexto_seguranca(
            cur, fonte_id, fonte, ambiente, usuario=usuario, origem="principais_risco",
        )
        if tipo:
            filtros.append("Tipo = ?"); params.append(tipo.upper())
        where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
        cur.execute(f"SELECT * FROM pub.vPrincipalRisco v {where} "
                    "ORDER BY Tipo, NomeFonte, NomeBanco, NomePrincipal, FonteId", *params)
        return {"itens": linhas_como_dict(cur)}

# ==================================== OPERACAO =================================
class LinhaSaudeColeta(BaseModel):
    """Estado observavel de um escopo real de coleta para uma fonte ativa."""

    diagnostico_disponivel: bool = True

    FonteId: int
    TipoFonte: str
    NomeFonte: str
    NomeServidor: str
    Ambiente: str | None
    Dominio: str = Field(description="Codigo legado do escopo de metadados.")
    UltimoStatus: str | None
    UltimoInicioEm: datetime | None
    UltimaDuracaoSeg: int | None
    UltimasLinhas: int | None
    UltimoErro: str | None
    Total7d: int
    Sucesso7d: int


class RespostaSaudeColeta(BaseModel):
    versao_contrato: Literal[2]
    itens: list[LinhaSaudeColeta]


@router.get(
    "/operacao/saude",
    tags=["Operacao"],
    response_model=RespostaSaudeColeta,
    summary="Saude dos seis escopos de coleta por fonte ativa",
)
def operacao_saude( usuario=Depends(obter_usuario_atual)) -> RespostaSaudeColeta:
    """Matriz fonte ativa x escopo, inclusive quando nunca houve execucao.

    Rotinas derivadas e internas nao sao escopos de metadados. A identidade da
    fonte e o FonteId; nome, ambiente, servidor e tecnologia sao apenas contexto.
    """
    exigir_em_algum_escopo(usuario, "operacao.ler")
    with cursor() as cur:
        acl, params = predicado_fonte(usuario, "operacao.ler", "v.FonteId")
        erro = "UltimoErro" if not _moderno(usuario) else "CAST(NULL AS NVARCHAR(4000)) AS UltimoErro"
        cur.execute(f"""
            SELECT FonteId, TipoFonte, NomeFonte, NomeServidor, Ambiente, Dominio,
                   UltimoStatus, UltimoInicioEm, UltimaDuracaoSeg, UltimasLinhas,
                   {erro}, Total7d, Sucesso7d
            FROM pub.vSaudeMatrizV2 v WHERE ({acl})
            ORDER BY NomeFonte, FonteId, OrdemEscopo
        """, *params)
        return RespostaSaudeColeta(versao_contrato=2, itens=[
            {**item, "diagnostico_disponivel": not _moderno(usuario)} for item in linhas_como_dict(cur)])


@router.get("/operacao/backup", tags=["Operacao"])
def operacao_backup( usuario=Depends(obter_usuario_atual)) -> dict:
    """A16: por banco presente, o ultimo full/diff/log e a bandeira "nunca visto
    backup" - lidos do proprio msdb da fonte (F.2), sem tocar em dado do cliente.
    O backup e do DBA do cliente (ADR-0019); MOSTRAR que ele nao existe e papel
    do produto de governanca."""
    exigir_em_algum_escopo(usuario, "operacao.ler")
    with cursor() as cur:
        acl, params = predicado_fonte(usuario, "operacao.ler", "v.FonteId")
        cur.execute(f"SELECT * FROM pub.vSaudeBackup v WHERE ({acl}) "
                    "ORDER BY SemBackup DESC, DiasSemFull DESC, NomeFonte, NomeBanco", *params)
        return {"itens": linhas_como_dict(cur)}


@router.get("/operacao/alertas", tags=["Operacao"])
def operacao_alertas(limite: int = Query(100, ge=1, le=500), usuario=Depends(obter_usuario_atual)) -> dict:
    """Alertas persistidos do coletor (sql/18) - o webhook pode falhar, o
    metastore nao esquece."""
    exigir_recurso(usuario, "operacao.ler", Recurso(TipoEscopo.GLOBAL))
    with cursor() as cur:
        disponivel = not _moderno(usuario) or _global(usuario, "admin.auditoria")
        campos = ("Titulo, Texto" if disponivel
                  else "CAST(NULL AS NVARCHAR(256)) AS Titulo, CAST(NULL AS NVARCHAR(MAX)) AS Texto")
        cur.execute(f"SELECT TOP (?) AlertaId, Origem, {campos}, CriadoEm "
                    "FROM pub.vAlerta ORDER BY AlertaId DESC", limite)
        return {"diagnostico_disponivel": disponivel,
                "itens": [{**item, "diagnostico_disponivel": disponivel} for item in linhas_como_dict(cur)]}
