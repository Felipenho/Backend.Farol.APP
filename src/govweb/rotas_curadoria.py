"""Curadoria de PII e marcacao de negocio (F2) - o fluxo humano da LGPD.

Leitura: pub.vFilaCuradoriaPii (qualquer papel). Escrita: CURADOR+ -
revisao em lote SO via clsf.sp_RevisarCandidatosPii (ownership chaining;
usr_farol_web nao tem UPDATE direto em CandidatoPii) e upsert direto em
clsf.MarcacaoCatalogo (grant proprio). Toda escrita audita em web.AuditoriaAcao.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Annotated

import pyodbc
import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from . import auditoria
from .acesso_http import (
    exigir_em_algum_escopo,
    exigir_recurso,
    predicado_banco,
    resolver_ambiente_filtrado,
    resolver_banco,
    resolver_fonte,
    travar_politica_escrita,
)
from .autorizacao import Acao, Recurso, TipoEscopo
from .contexto_ambiente import FiltroAmbienteLeitura
from .db import leitura_snapshot, linhas_como_dict, transacao
from .esquemas import RESPOSTA_SERVICO_INDISPONIVEL, RESPOSTAS_ESCRITA
from .identidade_fonte import resolver_fonte_id
from .paginacao import envelope, parametros_pagina
from .seguranca import Usuario, obter_usuario_atual

router = APIRouter(prefix="/lgpd", tags=["LGPD"],
                   dependencies=[Depends(obter_usuario_atual)],
                   responses=RESPOSTAS_ESCRITA)

log = structlog.get_logger()

DECISOES = {"CONFIRMADO", "REJEITADO"}
_SQL_BIGINT_MAX = 9_223_372_036_854_775_807
IdPositivo = Annotated[int, Field(gt=0, le=_SQL_BIGINT_MAX)]
IdRecursoBanco = Annotated[int, Field(gt=0, le=9_007_199_254_740_991)]


class RevisaoLote(BaseModel):
    candidato_ids: list[int] = Field(min_length=1, max_length=500)
    decisao: str
    observacao: str | None = Field(default=None, max_length=1000)
    recursos_banco_esperados: dict[IdPositivo, IdRecursoBanco | None] | None = Field(default=None, max_length=500)


class CamposMarcacao(BaseModel):
    categoria_lgpd: str | None = Field(default=None, max_length=20)
    dominio_dado: str | None = Field(default=None, max_length=100)
    base_legal: str | None = Field(default=None, max_length=120)
    responsavel_dado: str | None = Field(default=None, max_length=256)
    politica_retencao: str | None = Field(default=None, max_length=120)
    observacoes: str | None = Field(default=None, max_length=1000)


class MarcacaoColuna(CamposMarcacao):
    # Obrigatorio, embora nullable: null significa "li que ainda nao havia
    # marcacao". Omissao nao pode degradar silenciosamente para last-write-wins.
    versao_esperada: str | None = Field(max_length=64)
    recurso_banco_id_esperado: IdRecursoBanco | None = None


class EstadoMarcacaoLote(BaseModel):
    coluna_ids: list[IdPositivo] = Field(min_length=1, max_length=500)


_ORDEM_FILA = "Confianca DESC, NomeBanco, NomeObjeto, NomeColuna, CandidatoPiiId"


def _fonte_fila(cur, usuario, fonte_id, fonte):
    if getattr(usuario, "politica", None) is None or fonte_id is not None:
        return resolver_fonte_id(cur, fonte_id, fonte, origem="fila_curadoria")
    predicado, params = predicado_banco(usuario, Acao.PRIVACIDADE_LER, "f.FonteId", "f.RecursoBancoId")
    cur.execute(
        "SELECT DISTINCT TOP(2) f.FonteId FROM pub.vFilaCuradoriaPii AS f "
        f"WHERE ({predicado}) AND f.NomeFonte=? ORDER BY f.FonteId", *params, fonte,
    )
    ids = [int(row.FonteId) for row in cur.fetchall()]
    if len(ids) > 1:
        raise HTTPException(409, "Nome de fonte ambiguo; informe fonte_id para selecionar a fonte.")
    return ids[0] if ids else None


def _origem_alvo(alvo_sql):
    if alvo_sql == "CandidatoPiiId":
        return "pub.vFilaCuradoriaPii"
    if alvo_sql in {"ColunaId", "ObjetoId"}:
        return "pub.vCatalogoDados"
    raise ValueError("Tipo de alvo nao autorizado")


def _campo_geracao(alvo_sql):
    _origem_alvo(alvo_sql)
    return {"ColunaId": "ColunaRecursoBancoId", "ObjetoId": "ObjetoRecursoBancoId"}.get(
        alvo_sql, "RecursoBancoId",
    )


def _validar_geracoes_esperadas(atuais, esperadas):
    if esperadas is not None and set(esperadas) != set(atuais):
        raise HTTPException(422, "Informe a geracao esperada de todos os alvos do lote.")
    if any((esperadas or {}).get(alvo) != geracao for alvo, geracao in atuais.items()):
        raise HTTPException(409, "Identificacao do banco mudou; atualize a pagina antes de salvar.")


def _travar_publicacoes(cur, fontes):
    """Ordem global: politica -> publicacao por fonte -> CAS dos alvos."""
    if cur.connection.autocommit:
        raise ValueError("Bloqueio da publicacao exige transacao")
    for fonte_id in sorted(fontes):
        resultado = cur.execute("""
            DECLARE @resultado int;
            EXEC @resultado=sys.sp_getapplock @Resource=?, @LockMode='Shared',
                @LockOwner='Transaction', @DbPrincipal='public', @LockTimeout=10000;
            SELECT @resultado;
        """, f"govcatalogo:{fonte_id}").fetchval()
        if resultado is None or resultado < 0:
            raise HTTPException(503, "Catalogo em atualizacao; tente novamente.",
                                headers={"Retry-After": "1"})


def _autorizar_alvos(cur, usuario, acao, alvo_sql, ids, *, bloquear=False, dev_curador=False):
    origem = _origem_alvo(alvo_sql)
    legado = getattr(usuario, "politica", None) is None
    if legado:
        exigir_recurso(usuario, Acao.PRIVACIDADE_CURAR if dev_curador else acao,
                       Recurso(TipoEscopo.GLOBAL))
    if bloquear:
        travar_politica_escrita(usuario, cur)
        # A primeira leitura descobre apenas quais locks tomar; nao autoriza.
        cur.execute(
            f"SELECT DISTINCT FonteId FROM {origem} "
            f"WHERE {alvo_sql} IN ({','.join('?' for _ in ids)})", *ids,
        )
        fontes = {int(row.FonteId) for row in cur.fetchall()}
        _travar_publicacoes(cur, fontes)
    cur.execute(
        f"SELECT DISTINCT {alvo_sql} AS AlvoId, FonteId, {_campo_geracao(alvo_sql)} AS RecursoBancoId FROM {origem} "
        f"WHERE {alvo_sql} IN ({','.join('?' for _ in ids)})", *ids,
    )
    rows = cur.fetchall()
    encontrados = {int(row.AlvoId) for row in rows}
    if encontrados != set(ids) and not (legado and alvo_sql == "CandidatoPiiId"):
        raise HTTPException(404, "Alvo nao encontrado")
    if len(rows) != len(encontrados):
        raise HTTPException(409, "Identificacao do alvo mudou; atualize a pagina.")
    if bloquear and any(int(row.FonteId) not in fontes for row in rows):
        # Nao adquirir novos locks fora da ordem apos a releitura.
        raise HTTPException(409, "Identificacao do alvo mudou; atualize a pagina.")
    if not legado:
        for row in rows:
            try:
                # Permissao ampla preserva metadados observados sem inferir uma
                # geracao nova; a marca continuara na chave propria da linha.
                resolver_fonte(usuario, acao, int(row.FonteId), cur=cur, bloquear=bloquear)
            except HTTPException as exc:
                if row.RecursoBancoId is None or exc.status_code not in {403, 404}:
                    raise
                resolver_banco(usuario, acao, int(row.RecursoBancoId), cur=cur)
    return {int(row.AlvoId): row.RecursoBancoId for row in rows}


def _capacidades_candidato(usuario, item):
    politica = getattr(usuario, "politica", None)
    if politica is None:
        return item
    rid = item["RecursoBancoId"]
    recurso = Recurso(
        TipoEscopo.BANCO if rid is not None else TipoEscopo.FONTE,
        fonte_id=int(item["FonteId"]), ambiente=item["Ambiente"],
        recurso_banco_id=int(rid) if rid is not None else None,
    )
    agora = datetime.now(UTC)
    return {**item, "capacidades": [acao.value for acao in (
        Acao.PRIVACIDADE_LER, Acao.PRIVACIDADE_CURAR,
    ) if politica.avaliar(acao, recurso, agora=agora).permitido]}


def _filtros_fila(cur, status, fonte_id, fonte, banco, padrao, confianca_min, q, ambiente, usuario):
    """Um recorte para listagem, contagem, faceta e selecao do lote."""
    predicado, params = predicado_banco(usuario, Acao.PRIVACIDADE_LER, "f.FonteId", "f.RecursoBancoId")
    filtros = [f"({predicado})"]
    ambiente_resolvido = resolver_ambiente_filtrado(cur, usuario, ambiente)
    if ambiente_resolvido is not None:
        filtros.append("Ambiente = ?"); params.append(ambiente_resolvido)
    if fonte_id is not None or fonte:
        filtros.append("FonteId = ?")
        params.append(_fonte_fila(cur, usuario, fonte_id, fonte))
    if status and status.upper() != "TODOS":
        filtros.append("StatusRevisao = ?"); params.append(status.upper())
    if banco:
        filtros.append("NomeBanco = ?"); params.append(banco)
    if padrao:
        filtros.append("PadraoDetectado = ?"); params.append(padrao)
    if confianca_min is not None:
        filtros.append("Confianca >= ?"); params.append(confianca_min)
    if q and len(q) >= 2:
        # Busca na coluna humana, preservando a identidade binaria (ADR-0020).
        filtros.append("(NomeColunaBusca LIKE ? OR NomeObjetoBusca LIKE ?)")
        params.extend([f"%{q}%", f"%{q}%"])
    return ("WHERE " + " AND ".join(filtros)) if filtros else "", params, ambiente_resolvido


@router.get("/curadoria")
def fila_curadoria(pag: dict = Depends(parametros_pagina),
                   status: str = "PENDENTE",
                   fonte_id: int | None = Query(default=None, ge=1),
                   fonte: str | None = None, banco: str | None = None,
                   padrao: str | None = None, confianca_min: float | None = None,
                   q: str | None = None, ambiente: FiltroAmbienteLeitura | None = None,
                    usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Fila de candidatos a PII. status=TODOS remove o filtro."""
    with leitura_snapshot() as cur:
        where, params, ambiente_resolvido = _filtros_fila(
            cur, status, fonte_id, fonte, banco, padrao, confianca_min, q, ambiente, usuario,
        )
        sql = f"SELECT * FROM pub.vFilaCuradoriaPii AS f {where}"
        cur.execute(f"SELECT COUNT(*) FROM ({sql}) t", *params)
        total = int(cur.fetchone()[0])
        cur.execute(
            f"{sql} ORDER BY {_ORDEM_FILA} OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
            *params, pag["offset"], pag["tamanho"],
        )
        return {**envelope([_capacidades_candidato(usuario, item) for item in linhas_como_dict(cur)], total, pag),
                **({"ambiente_aplicado": ambiente_resolvido} if ambiente is not None else {})}


@router.get("/curadoria/padroes")
def padroes_da_fila(status: str = "TODOS",
                    fonte_id: int | None = Query(default=None, ge=1),
                    fonte: str | None = None, banco: str | None = None,
                    confianca_min: float | None = None, q: str | None = None,
                    ambiente: FiltroAmbienteLeitura | None = None,
                    usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Faceta do recorte atual, omitindo somente o proprio filtro de padrao."""
    with leitura_snapshot() as cur:
        where, params, ambiente_resolvido = _filtros_fila(
            cur, status, fonte_id, fonte, banco, None, confianca_min, q, ambiente, usuario,
        )
        cur.execute(f"""
            SELECT PadraoDetectado, Qtde = COUNT(*),
                   Pendentes = SUM(CASE WHEN StatusRevisao = 'PENDENTE' THEN 1 ELSE 0 END)
            FROM pub.vFilaCuradoriaPii AS f {where}
            GROUP BY PadraoDetectado ORDER BY PadraoDetectado
        """, *params)
        return {"itens": linhas_como_dict(cur),
                **({"ambiente_aplicado": ambiente_resolvido} if ambiente is not None else {})}


@router.post("/curadoria/revisar",
             responses={503: {
                 **RESPOSTA_SERVICO_INDISPONIVEL,
                 "description": "Revisao temporal concorrente; tente novamente apos Retry-After",
             }},
             summary="Confirmar ou rejeitar candidatos a PII (rejeicao e PERMANENTE)")
def revisar_lote(corpo: RevisaoLote, request: Request,
                 usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Aprova/rejeita um lote de candidatos. Concorrencia entre curadores e
    resolvida pela proc: quem chega depois recebe ignorados > 0, sem erro."""
    decisao = corpo.decisao.upper()
    if decisao not in DECISOES:
        raise HTTPException(422, f"Decisao invalida: {corpo.decisao} (use CONFIRMADO ou REJEITADO)")

    ids = sorted(set(corpo.candidato_ids))
    correlacao_id = getattr(request.state, "correlacao_id", None)
    for tentativa in range(2):
        erro_repetivel = None
        try:
            with transacao() as cur:
                geracoes = _autorizar_alvos(cur, usuario, Acao.PRIVACIDADE_CURAR, "CandidatoPiiId", ids, bloquear=True)
                _validar_geracoes_esperadas(geracoes, corpo.recursos_banco_esperados)
                try:
                    cur.execute(
                        "EXEC clsf.sp_RevisarCandidatosPii @CandidatosJson=?, @Decisao=?, "
                        "@RevisadoPor=?, @Observacao=?",
                        json.dumps(ids), decisao, usuario.email, corpo.observacao,
                    )
                    linha = cur.fetchone()
                except pyodbc.Error as exc:
                    # ADR-0036: uma coluna pode ganhar versao temporal depois
                    # do inicio deste lote, enquanto outra chave aguardava lock.
                    # Somente 13535 do EXEC autoriza repetir a unidade inteira.
                    if not re.search(r"\(13535\)", str(exc)):
                        raise
                    # transacao() faz cleanup best effort; aqui precisamos do
                    # ACK integral ANTES de permitir uma nova tentativa.
                    cur.connection.rollback()
                    erro_repetivel = exc
                    raise
                resultado = {"revisados": int(linha.Revisados), "ignorados": int(linha.Ignorados),
                             "marcadas_auto": int(getattr(linha, "MarcadasAuto", 0) or 0)}
                auditoria.registrar(
                    usuario, f"REVISAR_PII_{decisao}", "clsf.CandidatoPii", None,
                    antes=None,
                    depois={"candidato_ids": ids, "observacao": corpo.observacao, **resultado},
                    correlacao_id=correlacao_id, cur=cur,
                )
            return resultado
        except pyodbc.Error as exc:
            # Erro no rollback/close, auditoria ou COMMIT nunca e esta mesma
            # excecao marcada apos rollback confirmado: nao repetir cegamente.
            if exc is not erro_repetivel:
                raise
            if tentativa == 1:
                raise HTTPException(
                    503, "A classificacao mudou durante a revisao; tente novamente",
                    headers={"Retry-After": "1"},
                ) from exc
            log.warning(
                "revisao_temporal_repetida", tentativa=tentativa + 1,
                candidatos=len(ids), correlacao_id=correlacao_id,
            )
    raise RuntimeError("Revisao terminou sem resultado")


# campos editaveis da marcacao (corpo -> coluna SQL) - lista FIXA, nunca do request
_CAMPOS_MARCACAO = {
    "dominio_dado": "DominioDado", "categoria_lgpd": "CategoriaLgpd",
    "base_legal": "BaseLegal", "responsavel_dado": "ResponsavelDado",
    "politica_retencao": "PoliticaRetencao", "observacoes": "Observacoes",
}
_TOKEN_MARCACAO = re.compile(r"^l1:(0|[1-9][0-9]*):(0|[1-9][0-9]*)$")
_DETALHE_CONFLITO = "A marcacao foi alterada desde a leitura; recarregue antes de salvar"


def _validar_token_marcacao(token: str | None) -> tuple[int, int] | None:
    if token is None:
        return None
    # Os valores do mapa de lote nao passam pelo Field(max_length) do modelo
    # individual. Corte antes da regex/int para que uma entrada hostil enorme
    # continue sendo erro de contrato (422), nunca ValueError/500 nem trabalho
    # desnecessario de conversao de inteiro.
    if len(token) > 64:
        raise HTTPException(422, "versao_esperada invalida")
    encontrado = _TOKEN_MARCACAO.fullmatch(token)
    if encontrado is None:
        raise HTTPException(422, "versao_esperada invalida")
    partes = (int(encontrado.group(1)), int(encontrado.group(2)))
    if any(parte > _SQL_BIGINT_MAX for parte in partes):
        raise HTTPException(422, "versao_esperada invalida")
    return partes


def _partes_versao(linha: dict | None) -> tuple[int, int] | None:
    if linha is None or linha.get("MarcacaoId") is None:
        return None
    return int(linha["LedgerTransacaoId"]), int(linha["LedgerSequencia"])


def _token_marcacao(linha: dict | None) -> str | None:
    partes = _partes_versao(linha)
    return f"l1:{partes[0]}:{partes[1]}" if partes is not None else None


def _tipo_alvo(alvo_sql: str) -> str:
    if alvo_sql == "ColunaId":
        return "COLUNA"
    if alvo_sql == "ObjetoId":
        return "OBJETO"
    raise RuntimeError("Alvo de marcacao invalido")


def _valor_publico(valor):
    return (valor.strip() or None) if isinstance(valor, str) else valor


def _estado_publico(alvo_sql: str, alvo_id: int, linha: dict | None, *,
                    recurso_banco_id: int | None = None) -> dict:
    return {
        "tipo_alvo": _tipo_alvo(alvo_sql),
        "alvo_id": alvo_id,
        "marcacao": {
            campo_api: _valor_publico(linha.get(campo_sql)) if linha is not None else None
            for campo_api, campo_sql in _CAMPOS_MARCACAO.items()
        },
        "versao_marcacao": _token_marcacao(linha),
        "recurso_banco_id": recurso_banco_id,
        "atualizado_por": _valor_publico(linha.get("AtualizadoPor")) if linha is not None else None,
        "atualizado_em": linha.get("AtualizadoEm") if linha is not None else None,
    }


def _exigir_alvo_publicado(cur, alvo_sql: str, alvo_id: int) -> dict:
    _tipo_alvo(alvo_sql)
    campo = _campo_geracao(alvo_sql)
    nome = "NomeColuna" if alvo_sql == "ColunaId" else "NomeObjeto"
    cur.execute(f"""
        SELECT DISTINCT {campo} AS RecursoBancoId, {nome} AS NomeAlvoObservado,
               ObjetoId AS ObjetoAlvoIdObservado
        FROM pub.vCatalogoDados WHERE {alvo_sql}=?
    """, alvo_id)
    encontrados = linhas_como_dict(cur)
    if not encontrados:
        raise HTTPException(404, "Alvo nao encontrado no catalogo atual")
    if len(encontrados) != 1:
        raise HTTPException(409, "Identificacao do alvo mudou; atualize a pagina.")
    return encontrados[0]


def _buscar_marcacao(cur, alvo_sql: str, alvo_id: int, *, bloquear: bool = False) -> dict | None:
    alvo = _exigir_alvo_publicado(cur, alvo_sql, alvo_id)
    # ADR-0036: revisao/reabertura de candidatos usam a mesma chave/intervalo.
    # O indice evita depender da escolha de plano para proteger a ausencia.
    indice = "UX_clsf_Marcacao_Coluna" if alvo_sql == "ColunaId" else "UX_clsf_Marcacao_Objeto"
    hint = f" WITH (UPDLOCK, HOLDLOCK, INDEX({indice}))" if bloquear else ""
    cur.execute(f"""
        SELECT MarcacaoId, RecursoBancoId, DominioDado, CategoriaLgpd, BaseLegal, ResponsavelDado,
               PoliticaRetencao, Observacoes, AtualizadoPor, AtualizadoEm,
               LedgerTransacaoId = ledger_start_transaction_id,
               LedgerSequencia = ledger_start_sequence_number
        FROM clsf.MarcacaoCatalogo{hint}
        WHERE {alvo_sql} = ? AND {alvo_sql} IS NOT NULL
          AND (RecursoBancoId=? OR (RecursoBancoId IS NULL AND ? IS NULL))
    """, alvo_id, alvo["RecursoBancoId"], alvo["RecursoBancoId"])
    existentes = linhas_como_dict(cur)
    return existentes[0] if existentes else None


def _ler_estado_marcacao(cur, alvo_sql: str, alvo_id: int) -> dict:
    alvo = _exigir_alvo_publicado(cur, alvo_sql, alvo_id)
    return _estado_publico(alvo_sql, alvo_id, _buscar_marcacao(cur, alvo_sql, alvo_id),
                          recurso_banco_id=alvo["RecursoBancoId"])


def _ler_estados_colunas(cur, ids: list[int]) -> list[dict]:
    marcadores = ", ".join("?" for _ in ids)
    cur.execute(f"""
        WITH Alvos AS (
            SELECT DISTINCT ColunaId, ColunaRecursoBancoId AS RecursoBancoId
            FROM pub.vCatalogoDados
            WHERE ColunaId IN ({marcadores})
        )
        SELECT a.ColunaId, a.RecursoBancoId, m.MarcacaoId, m.DominioDado, m.CategoriaLgpd,
               m.BaseLegal, m.ResponsavelDado, m.PoliticaRetencao, m.Observacoes,
               m.AtualizadoPor, m.AtualizadoEm,
               LedgerTransacaoId = m.ledger_start_transaction_id,
               LedgerSequencia = m.ledger_start_sequence_number
        FROM Alvos AS a
        LEFT JOIN clsf.MarcacaoCatalogo AS m ON m.ColunaId = a.ColunaId
          AND (m.RecursoBancoId=a.RecursoBancoId OR (m.RecursoBancoId IS NULL AND a.RecursoBancoId IS NULL))
        ORDER BY a.ColunaId
    """, *ids)
    linhas = linhas_como_dict(cur)
    encontrados = {int(linha["ColunaId"]) for linha in linhas}
    ausentes = sorted(set(ids) - encontrados)
    if ausentes:
        raise HTTPException(404, f"Coluna nao encontrada no catalogo atual: {ausentes[0]}")
    return [_estado_publico("ColunaId", int(linha["ColunaId"]), linha,
                            recurso_banco_id=linha["RecursoBancoId"]) for linha in linhas]


def _conflito_marcacao(
    alvo_sql: str, alvo_id: int, email: str, correlacao_id: str | None,
) -> None:
    # Nao registre campos, versoes nem valores: o evento operacional precisa
    # apontar a disputa, sem duplicar dados de governanca no log.
    log.info(
        "conflito_marcacao",
        tipo_alvo=_tipo_alvo(alvo_sql),
        alvo_id=alvo_id,
        usuario=email,
        correlacao_id=correlacao_id,
    )
    raise HTTPException(409, _DETALHE_CONFLITO)


def _upsert_marcacao(
    cur, alvo_sql: str, alvo_id: int, dados: dict, email: str,
    versao_esperada: tuple[int, int] | None, correlacao_id: str | None,
) -> tuple[dict, dict, bool]:
    """UPSERT PARCIAL (auditoria 2026-07-22): so os campos PRESENTES no corpo
    mudam - campo omitido preserva o valor (o PUT total apagava retencao e
    observacoes silenciosamente). A versao ledger impede lost update."""
    if not dados:
        raise HTTPException(422, "Informe ao menos um campo de classificacao")

    alvo = _exigir_alvo_publicado(cur, alvo_sql, alvo_id)
    atual = _buscar_marcacao(cur, alvo_sql, alvo_id, bloquear=True)
    antes = _estado_publico(alvo_sql, alvo_id, atual, recurso_banco_id=alvo["RecursoBancoId"])

    # Uma linha de marcacao totalmente vazia continuaria contando como
    # classificacao oficial nas views de cobertura. Permitir limpar um campo e
    # preservar os demais, mas nunca criar/deixar uma marcacao sem significado.
    valores_resultantes = {
        campo_api: dados.get(campo_api, atual.get(campo_sql) if atual else None)
        for campo_api, campo_sql in _CAMPOS_MARCACAO.items()
    }
    if not any(
        valor is not None and (not isinstance(valor, str) or bool(valor.strip()))
        for valor in valores_resultantes.values()
    ):
        raise HTTPException(422, "A classificacao precisa manter ao menos um campo preenchido")

    base_nova = dados.get("base_legal") if "base_legal" in dados else None
    base_anterior = atual.get("BaseLegal") if atual else None
    if base_nova is not None and base_nova != base_anterior:
        cur.execute(
            "SELECT TOP (1) Nome FROM clsf.ReferenciaBaseLegal WITH (HOLDLOCK) "
            "WHERE Nome = ? AND EstaAtivo = 1", base_nova,
        )
        referencia = cur.fetchone()
        if referencia is None:
            raise HTTPException(422, "base_legal deve usar uma referencia ativa")
        # A collation do SQL Server pode considerar caixa e acentos equivalentes.
        # Grave sempre a grafia oficial do vocabulario para nao fragmentar a
        # taxonomia; o bypass acima preserva valores legados exatamente iguais.
        dados["base_legal"] = referencia.Nome

    # Retry seguro: se a intencao parcial ja esta satisfeita, nao ha escrita a
    # proteger. Responder 200 mesmo com token antigo preserva idempotencia.
    if atual and all(
        atual.get(_CAMPOS_MARCACAO[campo]) == valor
        for campo, valor in dados.items()
    ):
        return antes, antes, False

    if versao_esperada != _partes_versao(atual):
        _conflito_marcacao(alvo_sql, alvo_id, email, correlacao_id)

    if atual:
        sets = ", ".join(f"{_CAMPOS_MARCACAO[c]} = ?" for c in dados)
        cur.execute(
            f"UPDATE clsf.MarcacaoCatalogo SET {sets}, AtualizadoPor = ?, "
            f"AtualizadoEm = SYSUTCDATETIME() OUTPUT INSERTED.MarcacaoId "
            f"WHERE {alvo_sql} = ? AND (RecursoBancoId=? OR (RecursoBancoId IS NULL AND ? IS NULL)) "
            "AND ledger_start_transaction_id = ? "
            "AND ledger_start_sequence_number = ?",
            *dados.values(), email, alvo_id, alvo["RecursoBancoId"], alvo["RecursoBancoId"], *versao_esperada,
        )
        if cur.fetchone() is None:
            _conflito_marcacao(alvo_sql, alvo_id, email, correlacao_id)
    else:
        colunas = ", ".join(_CAMPOS_MARCACAO[c] for c in dados)
        marcadores = ", ".join("?" for _ in dados)
        try:
            cur.execute(
                f"INSERT INTO clsf.MarcacaoCatalogo ({alvo_sql}{', ' + colunas if dados else ''}, "
                "AtualizadoPor, RecursoBancoId, NomeAlvoObservado, ObjetoAlvoIdObservado) "
                f"OUTPUT INSERTED.MarcacaoId VALUES (?{', ' + marcadores if dados else ''}, ?, ?, ?, ?)",
                alvo_id, *dados.values(), email, alvo["RecursoBancoId"],
                alvo["NomeAlvoObservado"], alvo["ObjetoAlvoIdObservado"],
            )
            cur.fetchone()
        except pyodbc.IntegrityError as exc:
            if re.search(r"\b(?:2601|2627)\b", str(exc)):
                _conflito_marcacao(alvo_sql, alvo_id, email, correlacao_id)
            if "FK_clsf_Marcacao" in str(exc):
                raise HTTPException(404, "Alvo nao encontrado no catalogo") from exc
            raise

    atualizada = _buscar_marcacao(cur, alvo_sql, alvo_id)
    if atualizada is None:  # guarda de contrato; INSERT/UPDATE confirmou uma linha
        raise RuntimeError("Marcacao gravada nao encontrada")
    return antes, _estado_publico(alvo_sql, alvo_id, atualizada,
                                  recurso_banco_id=alvo["RecursoBancoId"]), True


def _validar_marcacao(corpo: CamposMarcacao) -> dict:
    corpo_recebido = corpo.model_dump(exclude_unset=True)
    dados = {campo: corpo_recebido[campo] for campo in _CAMPOS_MARCACAO
             if campo in corpo_recebido}
    for campo, valor in dados.items():
        if isinstance(valor, str):
            dados[campo] = valor.strip() or None
    if "categoria_lgpd" in dados and dados["categoria_lgpd"]:
        cat = dados["categoria_lgpd"].upper()
        if cat not in {"PESSOAL", "SENSIVEL", "NAO_PESSOAL"}:
            raise HTTPException(422, "categoria_lgpd deve ser PESSOAL, SENSIVEL ou NAO_PESSOAL")
        dados["categoria_lgpd"] = cat
    return dados


@router.get("/marcacoes/coluna/{coluna_id}")
def estado_marcacao_coluna(
    coluna_id: IdPositivo, usuario: Usuario = Depends(obter_usuario_atual),
) -> dict:
    with leitura_snapshot() as cur:
        _autorizar_alvos(cur, usuario, Acao.PRIVACIDADE_LER, "ColunaId", [coluna_id], dev_curador=True)
        return _ler_estado_marcacao(cur, "ColunaId", coluna_id)


@router.get("/marcacoes/objeto/{objeto_id}")
def estado_marcacao_objeto(
    objeto_id: IdPositivo, usuario: Usuario = Depends(obter_usuario_atual),
) -> dict:
    with leitura_snapshot() as cur:
        _autorizar_alvos(cur, usuario, Acao.PRIVACIDADE_LER, "ObjetoId", [objeto_id], dev_curador=True)
        return _ler_estado_marcacao(cur, "ObjetoId", objeto_id)


@router.post("/marcacoes/lote/estado")
def estado_marcacao_lote(
    corpo: EstadoMarcacaoLote, usuario: Usuario = Depends(obter_usuario_atual),
) -> dict:
    ids = sorted(set(corpo.coluna_ids))
    with leitura_snapshot() as cur:
        _autorizar_alvos(cur, usuario, Acao.PRIVACIDADE_LER, "ColunaId", ids, dev_curador=True)
        return {"itens": _ler_estados_colunas(cur, ids)}


@router.put("/marcacoes/coluna/{coluna_id}")
def marcar_coluna(coluna_id: IdPositivo, corpo: MarcacaoColuna, request: Request,
                  usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Upsert PARCIAL da marcacao de NEGOCIO da coluna. Ledger + temporal:
    historico de quem marcou fica a prova de adulteracao."""
    dados = _validar_marcacao(corpo)
    versao_esperada = _validar_token_marcacao(corpo.versao_esperada)
    correlacao_id = getattr(request.state, "correlacao_id", None)
    with transacao() as cur:
        geracoes = _autorizar_alvos(cur, usuario, Acao.PRIVACIDADE_CURAR, "ColunaId", [coluna_id], bloquear=True)
        _validar_geracoes_esperadas(geracoes, {coluna_id: corpo.recurso_banco_id_esperado})
        antes, estado_depois, alterado = _upsert_marcacao(
            cur, "ColunaId", coluna_id, dados, usuario.email,
            versao_esperada, correlacao_id,
        )
        depois = {
            "coluna_id": coluna_id,
            **dados,
            "alterado": alterado,
            "versao_marcacao": estado_depois["versao_marcacao"],
            "atualizado_por": estado_depois["atualizado_por"],
            "atualizado_em": estado_depois["atualizado_em"],
        }
        if alterado:
            auditoria.registrar(
                usuario, "MARCAR_COLUNA", "clsf.MarcacaoCatalogo", str(coluna_id),
                antes=antes, depois=estado_depois,
                correlacao_id=correlacao_id, cur=cur,
            )
        else:
            log.info(
                "marcacao_idempotente", tipo_alvo="COLUNA", alvo_id=coluna_id,
                usuario=usuario.email, correlacao_id=correlacao_id,
            )
    return depois


@router.put("/marcacoes/objeto/{objeto_id}")
def marcar_objeto(objeto_id: IdPositivo, corpo: MarcacaoColuna, request: Request,
                  usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Marcacao de negocio em nivel de OBJETO (docs/13: o schema sempre suportou
    ObjetoId - CK_clsf_Marcacao_Alvo - mas nenhuma rota usava)."""
    dados = _validar_marcacao(corpo)
    versao_esperada = _validar_token_marcacao(corpo.versao_esperada)
    correlacao_id = getattr(request.state, "correlacao_id", None)
    with transacao() as cur:
        geracoes = _autorizar_alvos(cur, usuario, Acao.PRIVACIDADE_CURAR, "ObjetoId", [objeto_id], bloquear=True)
        _validar_geracoes_esperadas(geracoes, {objeto_id: corpo.recurso_banco_id_esperado})
        antes, estado_depois, alterado = _upsert_marcacao(
            cur, "ObjetoId", objeto_id, dados, usuario.email,
            versao_esperada, correlacao_id,
        )
        depois = {
            "objeto_id": objeto_id,
            **dados,
            "alterado": alterado,
            "versao_marcacao": estado_depois["versao_marcacao"],
            "atualizado_por": estado_depois["atualizado_por"],
            "atualizado_em": estado_depois["atualizado_em"],
        }
        if alterado:
            auditoria.registrar(
                usuario, "MARCAR_OBJETO", "clsf.MarcacaoCatalogo", str(objeto_id),
                antes=antes, depois=estado_depois,
                correlacao_id=correlacao_id, cur=cur,
            )
        else:
            log.info(
                "marcacao_idempotente", tipo_alvo="OBJETO", alvo_id=objeto_id,
                usuario=usuario.email, correlacao_id=correlacao_id,
            )
    return depois


class MarcacaoLote(CamposMarcacao):
    coluna_ids: list[IdPositivo] = Field(min_length=1, max_length=500)
    recursos_banco_esperados: dict[IdPositivo, IdRecursoBanco | None] | None = Field(default=None, max_length=500)
    versoes_esperadas: dict[IdPositivo, str | None] = Field(
        min_length=1, max_length=500,
    )


@router.post("/marcacoes/lote",
             summary="Marcar colunas em lote (campo vazio PRESERVA o valor atual)")
def marcar_lote(corpo: MarcacaoLote, request: Request,
                usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Aplica a MESMA marcacao parcial a um lote de colunas (docs/13, padrao
    Purview bulk edit): steward define base legal/steward do dominio inteiro
    numa acao; o ledger registra linha a linha."""
    dados = _validar_marcacao(corpo)
    if not dados:
        raise HTTPException(422, "Informe ao menos um campo de marcacao")
    ids = sorted(set(corpo.coluna_ids))
    if set(corpo.versoes_esperadas) != set(ids):
        raise HTTPException(
            422, "versoes_esperadas deve conter exatamente os coluna_ids do lote",
        )
    versoes_esperadas = {
        coluna_id: _validar_token_marcacao(corpo.versoes_esperadas[coluna_id])
        for coluna_id in ids
    }
    correlacao_id = getattr(request.state, "correlacao_id", None)
    ids_alterados: list[int] = []
    versoes_atuais: dict[str, str | None] = {}
    versoes_antes: dict[str, str | None] = {}
    versoes_depois: dict[str, str | None] = {}
    with transacao() as cur:
        geracoes = _autorizar_alvos(cur, usuario, Acao.PRIVACIDADE_CURAR, "ColunaId", ids, bloquear=True)
        _validar_geracoes_esperadas(geracoes, corpo.recursos_banco_esperados)
        # AP15: o lote e ATOMICO. Com autocommit, a falha na coluna 37 de 500
        # deixava 36 marcacoes gravadas, o usuario recebia erro (e assumia que
        # nada foi feito) e a auditoria nunca rodava - escrita de governanca sem
        # trilha. Agora: ou o lote inteiro entra (e audita), ou nada entra.
        for coluna_id in ids:
            antes, depois, alterado = _upsert_marcacao(
                cur, "ColunaId", coluna_id, dados, usuario.email,
                versoes_esperadas[coluna_id], correlacao_id,
            )
            chave = str(coluna_id)
            versoes_atuais[chave] = depois["versao_marcacao"]
            if alterado:
                ids_alterados.append(coluna_id)
                versoes_antes[chave] = antes["versao_marcacao"]
                versoes_depois[chave] = depois["versao_marcacao"]
        if ids_alterados:
            auditoria.registrar(
                usuario, "MARCAR_LOTE", "clsf.MarcacaoCatalogo", None,
                antes={"versoes_marcacao": versoes_antes},
                depois={"coluna_ids": ids_alterados, **dados,
                        "versoes_marcacao": versoes_depois},
                correlacao_id=correlacao_id, cur=cur,
            )
        if len(ids_alterados) < len(ids):
            log.info(
                "marcacao_lote_idempotente",
                alvos_inalterados=len(ids) - len(ids_alterados),
                alvos_total=len(ids), usuario=usuario.email,
                correlacao_id=correlacao_id,
            )
    return {
        # Compatibilidade: "marcadas" sempre significou alvos processados com
        # sucesso. Os campos novos distinguem escrita real de retry idempotente.
        "marcadas": len(ids),
        "alteradas": len(ids_alterados),
        "inalteradas": len(ids) - len(ids_alterados),
        "versoes_marcacao": versoes_atuais,
        **dados,
    }


class ReaberturaLote(BaseModel):
    candidato_ids: list[int] = Field(min_length=1, max_length=500)
    motivo: str = Field(min_length=5, max_length=1000)
    recursos_banco_esperados: dict[IdPositivo, IdRecursoBanco | None] | None = Field(default=None, max_length=500)


@router.post("/curadoria/reabrir",
             summary="Reabrir candidatos rejeitados (ADMIN, exige motivo auditado)")
def reabrir_lote(corpo: ReaberturaLote, request: Request,
                 usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Reabre decisoes (CONFIRMADO/REJEITADO -> PENDENTE). SO ADMIN, motivo
    obrigatorio, auditado - o remedio para rejeicao em lote por engano."""
    ids = sorted(set(corpo.candidato_ids))
    with transacao() as cur:
        travar_politica_escrita(usuario, cur)
        exigir_recurso(usuario, Acao.PRIVACIDADE_CONFIGURAR, Recurso(TipoEscopo.GLOBAL))
        geracoes = _autorizar_alvos(cur, usuario, Acao.PRIVACIDADE_CURAR, "CandidatoPiiId", ids, bloquear=True)
        _validar_geracoes_esperadas(geracoes, corpo.recursos_banco_esperados)
        cur.execute(
            "EXEC clsf.sp_ReabrirCandidatosPii @CandidatosJson=?, @ReabertoPor=?, @Motivo=?",
            json.dumps(ids), usuario.email, corpo.motivo,
        )
        reabertos = int(cur.fetchone().Reabertos)
        auditoria.registrar(
            usuario, "REABRIR_PII", "clsf.CandidatoPii", None,
            antes=None, depois={"candidato_ids": ids, "motivo": corpo.motivo, "reabertos": reabertos},
            correlacao_id=getattr(request.state, "correlacao_id", None), cur=cur,
        )
    return {"reabertos": reabertos}


@router.get("/curadoria/ids")
def ids_da_fila(status: str = "PENDENTE",
                fonte_id: int | None = Query(default=None, ge=1),
                fonte: str | None = None, banco: str | None = None,
                padrao: str | None = None, confianca_min: float | None = None,
                q: str | None = None, ambiente: FiltroAmbienteLeitura | None = None,
                somente_editaveis: bool = False,
                usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Primeiros 500 candidatos do recorte, com total e limite explicitos."""
    with leitura_snapshot() as cur:
        where, params, ambiente_resolvido = _filtros_fila(
            cur, status, fonte_id, fonte, banco, padrao, confianca_min, q, ambiente, usuario,
        )
        if somente_editaveis:
            predicado, extras = predicado_banco(
                usuario, Acao.PRIVACIDADE_CURAR, "f.FonteId", "f.RecursoBancoId",
            )
            where += f" AND ({predicado})"
            params.extend(extras)
        cur.execute(f"SELECT COUNT(*) FROM pub.vFilaCuradoriaPii AS f {where}", *params)
        total = int(cur.fetchone()[0])
        cur.execute(
            f"SELECT TOP 500 CandidatoPiiId, ColunaId, RecursoBancoId FROM pub.vFilaCuradoriaPii AS f {where} "
            f"ORDER BY {_ORDEM_FILA}", *params,
        )
        itens = [{"CandidatoPiiId": int(r.CandidatoPiiId), "ColunaId": int(r.ColunaId),
                  "RecursoBancoId": r.RecursoBancoId}
                 for r in cur.fetchall()]
    return {"itens": itens, "teto": 500, "total": total, "limitado": total > 500,
            **({"ambiente_aplicado": ambiente_resolvido} if ambiente is not None else {})}


@router.get("/referencias/bases-legais")
def bases_legais(usuario: Usuario = Depends(obter_usuario_atual)) -> dict:
    """Vocabulario controlado das bases legais (arts. 7/11 da LGPD) - popula o
    select do modal de marcacao (texto livre inviabilizava relatorio RoPA)."""
    exigir_em_algum_escopo(usuario, Acao.PRIVACIDADE_LER)
    with leitura_snapshot() as cur:
        cur.execute("SELECT BaseLegalId, Nome, Artigo, Descricao FROM clsf.ReferenciaBaseLegal "
                    "WHERE EstaAtivo = 1 ORDER BY BaseLegalId")
        return {"itens": linhas_como_dict(cur)}


@router.get("/cobertura")
def cobertura_classificacao(
    fonte_id: int | None = Query(default=None, ge=1),
    ambiente: FiltroAmbienteLeitura | None = None,
    pag: dict = Depends(parametros_pagina),
    usuario: Usuario = Depends(obter_usuario_atual),
) -> dict:
    """Cobertura paginada por fonte/banco com totais do recorte completo."""
    with leitura_snapshot() as cur:
        predicado, params = predicado_banco(usuario, Acao.PRIVACIDADE_LER, "f.FonteId", "f.RecursoBancoId")
        filtros = [f"({predicado})"]
        ambiente_resolvido = resolver_ambiente_filtrado(cur, usuario, ambiente)
        if ambiente_resolvido is not None:
            filtros.append("Ambiente = ?"); params.append(ambiente_resolvido)
        if fonte_id is not None:
            filtros.append("FonteId = ?"); params.append(fonte_id)
        where = ("WHERE " + " AND ".join(filtros)) if filtros else ""
        sql = f"SELECT * FROM pub.vCoberturaClassificacao AS f {where}"
        ordem = ("NomeFonte COLLATE Latin1_General_CI_AI, FonteId, "
                 "NomeBanco COLLATE Latin1_General_CI_AI, NomeBanco")
        cur.execute(f"""
            SELECT Total = COUNT(*),
                   Colunas = COALESCE(SUM(ColunasTotais), 0),
                   Categoria = COALESCE(SUM(ComCategoriaLgpd), 0),
                   BaseLegal = COALESCE(SUM(ComBaseLegal), 0),
                   Pendentes = COALESCE(SUM(CandidatosPendentes), 0),
                   SemMarcacao = COALESCE(SUM(ConfirmadasSemMarcacao), 0)
            FROM pub.vCoberturaClassificacao AS f {where}
        """, *params)
        totais = linhas_como_dict(cur)[0]
        cur.execute(f"{sql} ORDER BY {ordem} OFFSET ? ROWS FETCH NEXT ? ROWS ONLY",
                    *params, pag["offset"], pag["tamanho"])
        return {**envelope(linhas_como_dict(cur), int(totais["Total"]), pag), "totais": totais,
                **({"ambiente_aplicado": ambiente_resolvido} if ambiente is not None else {})}
