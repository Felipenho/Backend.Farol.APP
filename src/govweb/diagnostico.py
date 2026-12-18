"""Pacote de suporte limitado e projetado por allowlist; nunca exporta logs brutos."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import zipfile
from datetime import UTC, datetime

from . import __version__
from .db import linhas_como_dict

MAX_EXECUCOES = 200
MAX_GRUPOS = 500
MAX_BYTES_JSON = 2 * 1024 * 1024
DOMINIOS = frozenset({"CATALOGO", "SEGURANCA", "CLASSIFICACAO", "LINHAGEM", "QUALIDADE", "OPERACIONAL", "DETECCAO_PII"})
STATUS = frozenset({"EXECUTANDO", "CONCLUIDO", "FALHOU", "PARCIAL", "IGNORADO", "CANCELADO", "PENDENTE", "BLOQUEADO"})
FASES = frozenset({"HARVEST", "STAGING_PRONTO", "PROMOCAO", "RECONCILIACAO", "CATALOGO_PUBLICADO", "ENCERRADA", "BLOQUEADO"})
MOTIVOS = frozenset({"SEM_INSTANCIA", "SEM_BANCO", "SEM_ESQUEMA", "SEM_OBJETO", "SEM_COLUNA",
                     "SEM_INDICE", "SEM_RESTRICAO", "DUPLICADA_ORIGEM"})
EXCLUSOES = [
    "Senhas, tokens, chaves, credenciais e strings de conexão.",
    "Nomes e identificadores originais de fontes, servidores, bancos, objetos e pessoas.",
    "Mensagens de erro, contexto, consultas SQL, definições e amostras de dados.",
    "Logs de contêineres, variáveis de ambiente e informações de outras fontes.",
]
AVISOS = [
    "A prévia resume o pacote. Alterações no resumo, cobertura ou limites exigem atualizar a prévia.",
    "Os detalhes são lidos ao baixar; batimentos e fases podem avançar desde a prévia. A auditoria registra o checksum do arquivo de dados final.",
    "Saúde e cobertura representam a observação atual da fonte, fora do filtro histórico de execuções.",
    "Bancos elegíveis ao catálogo refletem a elegibilidade observada pelo adaptador; não contam a seleção de coleta nem comprovam coleta detalhada recente.",
    "Ausência de erro ou de banco visível não comprova acesso completo nem ausência de problemas.",
    "As fases são os últimos estados registrados; não representam uma duração medida por etapa.",
    "Descartes por motivo são uma amostra retida. Os totais vêm da reconciliação.",
    "RESUMO_SEM_CODIGO indica erro na execução sem ocorrência detalhada retida; não repete os erros por código.",
    "O pacote é baixado localmente e não é enviado automaticamente ao suporte.",
]


def _codigo(valor, permitidos: frozenset[str]) -> str:
    return valor if isinstance(valor, str) and valor in permitidos else "NAO_INFORMADO"


def _numero(valor, *, nulo=False):
    if valor is None:
        return None if nulo else 0
    return max(0, int(valor))


def _data(valor) -> str | None:
    if not isinstance(valor, datetime):
        return None
    return valor.replace(tzinfo=UTC).isoformat() if valor.tzinfo is None else valor.astimezone(UTC).isoformat()


def _versao(valor) -> str | None:
    # Sufixos livres podem conter hostname, caminhos ou tokens; não são exportados.
    return valor if isinstance(valor, str) and re.fullmatch(r"\d{1,4}(?:\.\d{1,6}){1,3}", valor) else None


def versoes_api() -> dict:
    # Apenas o metadado de build já publicado em /health; não enumera o ambiente.
    revisao = os.environ.get("FAROL_REVISION", "")
    return {"versao": _versao(__version__),
            "revisao": revisao if re.fullmatch(r"[a-f0-9]{7,40}", revisao) else None}


def json_seguro(documento: dict) -> bytes:
    dados = json.dumps(documento, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(dados) > MAX_BYTES_JSON:
        raise ValueError("Diagnostico excede o limite de tamanho")
    return dados


def assinatura(documento: dict) -> str:
    return hashlib.sha256(json_seguro(documento)).hexdigest()


def projetar_previa(documento: dict) -> dict:
    """Somente o conteúdo revisável; batimentos/fases internos não bloqueiam a coleta ativa."""
    return {chave: documento[chave] for chave in (
        "recorte", "resumo", "secoes", "limites", "avisos", "exclusoes", "cobertura", "versoes",
    )}


def assinatura_previa(documento: dict) -> str:
    return assinatura(projetar_previa(documento))


def _grupos(cur, sql: str, ids: list[int]) -> tuple[list[dict], bool]:
    if not ids:
        return [], False
    cur.execute(sql, MAX_GRUPOS + 1, json.dumps(ids))
    linhas = linhas_como_dict(cur)
    return linhas[:MAX_GRUPOS], len(linhas) > MAX_GRUPOS


def coletar(cur, selecao, fonte_id: int) -> dict:
    """Exige fonte integral já autorizada no mesmo snapshot pelo handler."""
    parametros = [MAX_EXECUCOES + 1, fonte_id]
    filtro = "e.FonteId=?"
    if selecao.execucao_id is not None:
        filtro += " AND e.ExecucaoId=?"
        parametros.append(selecao.execucao_id)
    else:
        filtro += " AND e.IniciadoEm>=? AND e.IniciadoEm<?"
        parametros.extend([selecao.inicio.replace(tzinfo=None), selecao.fim.replace(tzinfo=None)])
    cur.execute(f"""
        SELECT TOP (?) e.ExecucaoId,e.Dominio,e.Status,e.IniciadoEm,e.EncerradoEm,
               e.DuracaoSegundos,e.LinhasColetadas,e.LinhasDescartadas,
               e.VersaoColetor,e.HeartbeatEm,e.Fase,
               TemErro=CONVERT(bit,CASE WHEN e.MensagemErro IS NULL THEN 0 ELSE 1 END)
        FROM pub.vExecucaoDetalhe e WHERE {filtro}
        ORDER BY e.IniciadoEm DESC,e.ExecucaoId DESC
    """, *parametros)
    registros = linhas_como_dict(cur)
    limitado = len(registros) > MAX_EXECUCOES
    registros = registros[:MAX_EXECUCOES]
    ids = [int(r["ExecucaoId"]) for r in registros]
    # Rótulos de posição, somente neste pacote; sem mapa reversível exportado.
    nomes = {eid: f"execucao-{i:03d}" for i, eid in enumerate(ids, 1)}
    execucoes = [{
        "execucao": nomes[int(r["ExecucaoId"])], "dominio": _codigo(r["Dominio"], DOMINIOS),
        "status": _codigo(r["Status"], STATUS), "inicio": _data(r["IniciadoEm"]),
        "fim": _data(r["EncerradoEm"]), "duracao_segundos": _numero(r["DuracaoSegundos"], nulo=True),
        "linhas_coletadas": _numero(r["LinhasColetadas"], nulo=True),
        "linhas_descartadas": _numero(r["LinhasDescartadas"], nulo=True),
        "versao_coletor": _versao(r["VersaoColetor"]), "ultimo_batimento": _data(r["HeartbeatEm"]),
        "ultima_fase": _codigo(r["Fase"], FASES), "erro_resumido_registrado": bool(r["TemErro"]),
    } for r in registros]
    erros, erros_limitados = _grupos(cur, """
        SELECT TOP (?) e.ExecucaoId,e.NumeroErro,Quantidade=COUNT_BIG(*)
        FROM pub.vErroColeta e JOIN OPENJSON(?) WITH (id bigint '$') j ON j.id=e.ExecucaoId
        GROUP BY e.ExecucaoId,e.NumeroErro ORDER BY e.ExecucaoId,e.NumeroErro
    """, ids)
    erros = [{"execucao": nomes[int(r["ExecucaoId"])],
              "categoria": "CODIGO_SQL" if r["NumeroErro"] is not None else "SEM_CODIGO",
              "codigo": int(r["NumeroErro"]) if r["NumeroErro"] is not None else None,
              "quantidade": _numero(r["Quantidade"])} for r in erros]
    if not erros_limitados:
        com_detalhes = {e["execucao"] for e in erros}
        erros.extend({"execucao": e["execucao"], "categoria": "RESUMO_SEM_CODIGO",
                      "codigo": None, "quantidade": 1}
                     for e in execucoes if e["erro_resumido_registrado"] and e["execucao"] not in com_detalhes)
        if len(erros) > MAX_GRUPOS:
            erros, erros_limitados = erros[:MAX_GRUPOS], True
    reconciliacao, reconciliacao_limitada = _grupos(cur, """
        SELECT TOP (?) r.ExecucaoId,Recebidas=SUM(CONVERT(bigint,r.LinhasRecebidas)),
               Descartadas=SUM(CONVERT(bigint,r.LinhasDescartadas)),Registros=COUNT_BIG(*)
        FROM pub.vReconciliacao r JOIN OPENJSON(?) WITH (id bigint '$') j ON j.id=r.ExecucaoId
        GROUP BY r.ExecucaoId ORDER BY r.ExecucaoId
    """, ids)
    reconciliacao = [{"execucao": nomes[int(r["ExecucaoId"])], "recebidas": _numero(r["Recebidas"]),
                     "descartadas": _numero(r["Descartadas"]), "registros": _numero(r["Registros"])}
                    for r in reconciliacao]
    motivos = ",".join("'" + m + "'" for m in sorted(MOTIVOS))
    descartes, descartes_limitados = _grupos(cur, f"""
        SELECT TOP (?) d.ExecucaoId,d.Motivo,Quantidade=COUNT_BIG(*)
        FROM (SELECT l.ExecucaoId,
              Motivo=CASE WHEN l.CodigoMotivo COLLATE Latin1_General_100_BIN2 IN ({motivos})
                THEN l.CodigoMotivo ELSE 'NAO_INFORMADO' END
              FROM pub.vLinhaDescartada l
              JOIN OPENJSON(?) WITH (id bigint '$') j ON j.id=l.ExecucaoId) d
        GROUP BY d.ExecucaoId,d.Motivo ORDER BY d.ExecucaoId,d.Motivo
    """, ids)
    descartes = [{"execucao": nomes[int(r["ExecucaoId"])], "motivo": _codigo(r["Motivo"], MOTIVOS),
                  "amostra_retida": _numero(r["Quantidade"])} for r in descartes]
    cur.execute("""
        SELECT Dominio,UltimoStatus,UltimoInicioEm,UltimaDuracaoSeg,Total7d,Sucesso7d
        FROM pub.vSaudeMatrizV2 WHERE FonteId=? ORDER BY OrdemEscopo
    """, fonte_id)
    saude = [{"dominio": _codigo(r["Dominio"], DOMINIOS), "status": _codigo(r["UltimoStatus"], STATUS),
              "inicio": _data(r["UltimoInicioEm"]), "duracao_segundos": _numero(r["UltimaDuracaoSeg"], nulo=True),
              "encerradas_7d": _numero(r["Total7d"]), "concluidas_7d": _numero(r["Sucesso7d"])}
             for r in linhas_como_dict(cur)]
    cur.execute("""
        SELECT Bancos=COUNT_BIG(*),
               Acessiveis=COALESCE(SUM(CONVERT(bigint,PodeAcessarBanco)),0),
               NoCatalogo=COALESCE(SUM(CONVERT(bigint,NoEscopoCatalogo)),0)
        FROM pub.vInventarioSqlServer WHERE FonteId=? AND SituacaoObservacao='OBSERVADO'
    """, fonte_id)
    inventario = linhas_como_dict(cur)[0]
    cur.execute("SELECT COUNT_BIG(*) FROM pub.vRecursoBancoAtual WHERE FonteId=?", fonte_id)
    identidades = int(cur.fetchone()[0])
    cur.execute("""
        SELECT Inventario=CONVERT(bit,CASE WHEN EXISTS (
          SELECT 1 FROM pub.vInventarioSqlServerInstancia WHERE FonteId=?
          AND ExecucaoObservacaoId IS NOT NULL) THEN 1 ELSE 0 END),
          IdentidadeBanco=CONVERT(bit,CASE WHEN OBJECT_ID('pub.vRecursoBancoAtual','V') IS NOT NULL THEN 1 ELSE 0 END),
          DetalheExecucao=CONVERT(bit,CASE WHEN OBJECT_ID('pub.vExecucaoDetalhe','V') IS NOT NULL THEN 1 ELSE 0 END)
    """, fonte_id)
    contratos = linhas_como_dict(cur)[0]
    cobertura = {"inventario_observado": bool(contratos["Inventario"]),
                 "bancos_observados": _numero(inventario["Bancos"]),
                 "bancos_acessiveis": _numero(inventario["Acessiveis"]),
                 "bancos_no_escopo_catalogo": _numero(inventario["NoCatalogo"]),
                 "bancos_com_identidade_atual": identidades}
    limites = {"dias_maximos": 30, "execucoes_maximas": MAX_EXECUCOES,
               "grupos_por_secao_maximos": MAX_GRUPOS, "bytes_json_maximos": MAX_BYTES_JSON}
    secoes = [{"id": nome, "titulo": titulo, "itens": len(itens), "limitado": cortado}
              for nome, titulo, itens, cortado in (
                  ("execucoes", "Execuções e última fase", execucoes, limitado),
                  ("erros", "Erros por código", erros, erros_limitados),
                  ("reconciliacao", "Reconciliação por execução", reconciliacao, reconciliacao_limitada),
                  ("descartes", "Amostra de descartes por motivo", descartes, descartes_limitados),
                  ("saude", "Saúde atual da fonte", saude, False))]
    return {
        "versao_contrato": 1,
        "recorte": {"fonte": "fonte-001", "tipo": "execucao" if selecao.execucao_id else "periodo",
                    "inicio": _data(selecao.inicio), "fim": _data(selecao.fim)},
        "versoes": {"api": versoes_api(), "contratos_observados": {
            "identidade_banco": bool(contratos["IdentidadeBanco"]),
            "detalhe_execucao": bool(contratos["DetalheExecucao"])},
            "migracoes_versionadas": "NAO_DISPONIVEL"},
        "resumo": {"execucoes": len(execucoes), "erros": sum(e["quantidade"] for e in erros),
                   "recebidas": sum(r["recebidas"] for r in reconciliacao),
                   "descartadas": sum(r["descartadas"] for r in reconciliacao),
                   "limitado": any(s["limitado"] for s in secoes)},
        "secoes": secoes, "limites": limites, "avisos": AVISOS, "exclusoes": EXCLUSOES,
        "execucoes": execucoes, "erros": erros, "reconciliacao": reconciliacao,
        "descartes": descartes, "saude": saude, "cobertura": cobertura,
    }


def gerar_zip(documento: dict, gerado_em: datetime) -> bytes:
    dados = json_seguro(documento)
    resumo = documento["resumo"]
    linhas = ["# Diagnóstico do Farol", "", f"Gerado em UTC: {_data(gerado_em)}", "",
              f"Execuções incluídas: {resumo['execucoes']}", f"Erros agrupados: {resumo['erros']}",
              f"Linhas recebidas: {resumo['recebidas']}", f"Linhas descartadas: {resumo['descartadas']}",
              "", "Há truncamento: " + ("sim" if resumo["limitado"] else "não"), "",
              "## Seções", ""]
    linhas.extend(f"- {s['titulo']}: {s['itens']} registros" + (" (limitado)" if s["limitado"] else "")
                  for s in documento["secoes"])
    linhas.extend(["", "## Execuções incluídas", "",
                   "| Execução | Domínio | Estado | Início UTC | Duração (s) | Última fase |",
                   "| --- | --- | --- | --- | ---: | --- |"])
    for item in documento["execucoes"]:
        duracao = item["duracao_segundos"]
        linhas.append(f"| {item['execucao']} | {item['dominio']} | {item['status']} | "
                      f"{item['inicio'] or 'Não informado'} | "
                      f"{duracao if duracao is not None else 'Não medida'} | {item['ultima_fase']} |")
    linhas.extend(["", "## Erros por código", "",
                   "| Execução | Categoria | Código | Ocorrências |", "| --- | --- | --- | ---: |"])
    for item in documento["erros"]:
        codigo = item["codigo"]
        linhas.append(f"| {item['execucao']} | {item['categoria']} | "
                      f"{codigo if codigo is not None else 'Não informado'} | {item['quantidade']} |")
    linhas.extend(["", "## Cobertura atual", ""])
    cobertura = documento["cobertura"]
    linhas.extend([
        "Inventário observado: " + ("sim" if cobertura["inventario_observado"] else "não"),
        f"Bancos observados: {cobertura['bancos_observados']}",
        f"Bancos acessíveis na observação: {cobertura['bancos_acessiveis']}",
        f"Bancos elegíveis ao catálogo: {cobertura['bancos_no_escopo_catalogo']}",
        f"Bancos com identidade atual comprovada: {cobertura['bancos_com_identidade_atual']}",
    ])
    linhas.extend(["", "## Como interpretar", "", *["- " + a for a in AVISOS],
                   "", "## Informações excluídas", "", *["- " + e for e in EXCLUSOES], "",
                   "O arquivo diagnostico.json contém as observações estruturadas.", ""])
    destino = io.BytesIO()
    with zipfile.ZipFile(destino, "w", compression=zipfile.ZIP_DEFLATED) as arquivo:
        arquivo.writestr("relatorio.md", "\n".join(linhas).encode("utf-8"))
        arquivo.writestr("diagnostico.json", dados)
    return destino.getvalue()
