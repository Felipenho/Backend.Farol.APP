"""Ponte HTTP/SQL da ACL (ADR-0045), sem ativar ou reescrever rotas existentes.

O usuario deve vir da autenticacao do backend. Filtros de navegacao nao sao
politicas. Identificadores SQL sao constantes do handler, nunca parametros HTTP.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime

from fastapi import HTTPException

from . import contrato_acesso
from .acesso_repositorio import SnapshotPolitica
from .autorizacao import (
    ACOES_CONTEXTO_FONTE,
    ACOES_POR_PERFIL,
    TIPOS_RECURSO_POR_ACAO,
    Acao,
    Atribuicao,
    Escopo,
    LimitesDelegacao,
    Politica,
    Recurso,
    TipoEscopo,
)
from .config import get_settings
from .contexto_ambiente import resolver_ambiente_leitura
from .db import leitura_snapshot

_CONTEXTO = "fonte.ler"
_COLUNA_SQL = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\.[A-Za-z_][A-Za-z0-9_]{0,127}")
_ALIAS_INTERNO = "__farol_acl_fonte"
_ALIAS_BANCO = "__farol_acl_banco"
_ALIAS_GRANT = "__farol_acl_grant"
_LEITURAS_DEV = frozenset({
    Acao.CATALOGO_LER, Acao.PRIVACIDADE_LER, Acao.ACESSOS_LER,
    Acao.OPERACAO_LER, Acao.DADOS_EXPORTAR,
})
_OPERACOES_DEV = frozenset({
    Acao.OPERACAO_COLETAR, Acao.OPERACAO_AGENDAR,
    Acao.FONTE_GERIR, Acao.CREDENCIAL_USAR,
})


def _agora_utc() -> datetime:
    return datetime.now(UTC)


def _instante(agora: datetime | None) -> datetime:
    agora = _agora_utc() if agora is None else agora
    if not isinstance(agora, datetime) or agora.utcoffset() is None:
        raise ValueError("Instante exige data com fuso horario")
    return agora.astimezone(UTC)


def _utc_sql(valor: datetime | None) -> datetime | None:
    # DATETIME2 devolvido pelo ODBC nao carrega tzinfo; estas colunas sao UTC.
    if valor is None:
        return None
    if not isinstance(valor, datetime):
        raise ValueError("Data de politica invalida")
    if valor.tzinfo is None:
        return valor.replace(tzinfo=UTC)
    if valor.utcoffset() is None:
        raise ValueError("Data de politica sem fuso valido")
    return valor.astimezone(UTC)


def atribuicao_de_registro(registro: dict) -> Atribuicao:
    """Decodifica um registro completo sem descartar limites de autorizacao."""
    if type(registro) is not dict:
        raise ValueError("Registro de atribuicao invalido")
    try:
        grupo = registro.get("GrupoId")
        if grupo is not None and (type(grupo) is not int or grupo <= 0):
            raise ValueError("Identificador de grupo invalido")
        limites = None
        perfis = registro.get("PerfisConcediveisJson")
        pode_subdelegar = registro.get("PodeSubdelegar")
        if perfis is not None:
            perfis = json.loads(perfis)
            if not isinstance(perfis, list) or not all(type(p) is str for p in perfis):
                raise ValueError("Perfis concediveis invalidos")
            if len(set(perfis)) != len(perfis) or type(pode_subdelegar) is not bool:
                raise ValueError("Limites de delegacao invalidos")
            limites = LimitesDelegacao(frozenset(perfis), pode_subdelegar)
        elif pode_subdelegar is not None:
            raise ValueError("Delegacao incompleta")
        # Campos alternativos nao pertencem ao contrato SQL e nao podem ser
        # ignorados: isso ocultaria um limite ao evoluir o produtor do snapshot.
        if any(registro.get(c) is not None for c in ("Delegacao", "PerfisConcediveis")):
            raise ValueError("Formato de delegacao desconhecido")
        escopo = Escopo(
            registro["TipoEscopo"], ambiente=registro.get("AmbienteSigla"),
            fonte_id=registro.get("FonteId"), credencial_id=registro.get("CredencialId"),
            recurso_banco_id=registro.get("RecursoBancoId"),
        )
        return Atribuicao(
            registro["AtribuicaoId"], registro["Perfil"], escopo,
            origem=f"grupo:{grupo}" if grupo is not None else "direta",
            valida_ate=_utc_sql(registro.get("ValidaAte")),
            delegacao=limites, ambiente_limite=registro.get("AmbienteLimite"),
            invalidada_em=_utc_sql(registro.get("InvalidadaEm")),
        )
    except KeyError as exc:
        raise ValueError("Registro de atribuicao incompleto") from exc


def politica_de_snapshot(snapshot: SnapshotPolitica, *, permitir_granular: bool | None = None) -> Politica:
    """Falha de conversao nunca vira legado; publicacao aguarda cobertura."""
    if permitir_granular is None:
        permitir_granular = contrato_acesso.GRANULAR_PUBLICADO
    if type(snapshot) is not SnapshotPolitica or type(permitir_granular) is not bool:
        raise ValueError("Snapshot de politica invalido")
    atribuicoes = []
    for registro in snapshot.atribuicoes:
        if type(registro) is not dict:
            raise ValueError("Registro de atribuicao invalido")
        if registro.get("RevogadaEm") is not None:
            continue
        if not permitir_granular and (
            registro.get("TipoEscopo") == "BANCO" or registro.get("Perfil") == "ADMIN_ESCOPO"
            or any(registro.get(campo) is not None for campo in (
                "RecursoBancoId", "AmbienteLimite", "InvalidadaEm", "Delegacao",
                "PerfisConcediveis", "PerfisConcediveisJson", "PodeSubdelegar",
            ))
        ):
            raise ValueError("Contrato granular ainda nao habilitado")
        atribuicoes.append(atribuicao_de_registro(registro))
    return Politica(snapshot.revisao, snapshot.pessoa_ativa, tuple(atribuicoes))


def _politica(usuario) -> Politica | None:
    if usuario is None:
        raise HTTPException(401, "Autenticacao necessaria")
    politica = getattr(usuario, "politica", None)
    if politica is not None:
        if type(politica) is not Politica:
            raise HTTPException(503, "Politica de acesso indisponivel")
        return politica
    # Somente o laboratorio explicito permite o contrato sem politica granular.
    # OIDC/local nunca cai em leitura global por falha da politica ou da sessao.
    if get_settings().auth_mode == "dev":
        return None
    raise HTTPException(503, "Politica de acesso indisponivel")


def _acoes_fonte(acao: Acao | str) -> frozenset[Acao]:
    if acao == _CONTEXTO:
        return ACOES_CONTEXTO_FONTE
    try:
        conhecida = Acao(acao)
    except ValueError:
        return frozenset()
    if TipoEscopo.FONTE not in TIPOS_RECURSO_POR_ACAO.get(conhecida, frozenset()):
        return frozenset()
    return frozenset({conhecida})


def _coluna_fonte(coluna: str) -> str:
    # Qualificacao e obrigatoria: FonteId sem alias dentro do EXISTS poderia
    # ligar-se a coluna interna e transformar a correlacao em tautologia.
    if not isinstance(coluna, str) or not _COLUNA_SQL.fullmatch(coluna):
        raise ValueError("Coluna de fonte exige alias.identificador constante")
    if coluna.split(".", 1)[0].lower() in {_ALIAS_INTERNO, _ALIAS_BANCO, _ALIAS_GRANT}:
        raise ValueError("Alias reservado da autorizacao")
    return coluna


def predicado_fonte(usuario, acao: Acao | str, coluna_fonte_id: str, *,
                    agora: datetime | None = None) -> tuple[str, list]:
    """Predicado anterior a COUNT/facetas/TOP/paginacao; parametros em JSON."""
    coluna = _coluna_fonte(coluna_fonte_id)
    instante = _instante(agora)
    politica = _politica(usuario)
    acoes = _acoes_fonte(acao)
    if not acoes:
        return "1=0", []
    if politica is None:
        return "1=1", []
    if not politica.pessoa_ativa:
        return "1=0", []
    fontes, ambientes, fontes_limitadas = set(), set(), set()
    for atribuicao in politica.atribuicoes:
        if not acoes.intersection(ACOES_POR_PERFIL[atribuicao.perfil]):
            continue
        if not atribuicao.vigente(instante):
            continue
        escopo = atribuicao.escopo
        if escopo.tipo == TipoEscopo.GLOBAL:
            return "1=1", []
        if escopo.tipo == TipoEscopo.FONTE:
            if atribuicao.ambiente_limite is None:
                fontes.add(escopo.fonte_id)
            else:
                fontes_limitadas.add((escopo.fonte_id, atribuicao.ambiente_limite))
        elif escopo.tipo == TipoEscopo.AMBIENTE:
            ambientes.add(escopo.ambiente)
    if not fontes and not ambientes and not fontes_limitadas:
        return "1=0", []
    condicoes, valores = [], []
    if fontes:
        condicoes.append(
            f"{_ALIAS_INTERNO}.FonteId IN (SELECT id FROM OPENJSON(?) WITH (id bigint '$'))",
        )
        valores.append(json.dumps(sorted(fontes)))
    if ambientes:
        # Comparacao exata apos upper ASCII para nao herdar aproximacoes da
        # collation (acentos/trailing spaces) diferentes do avaliador Python.
        condicoes.append(
            f"CONVERT(varbinary(20), UPPER({_ALIAS_INTERNO}.Ambiente COLLATE Latin1_General_100_CI_AS)) "
            "IN (SELECT CONVERT(varbinary(20), sigla) "
            "FROM OPENJSON(?) WITH (sigla varchar(20) '$'))",
        )
        valores.append(json.dumps(sorted(ambientes)))
    if fontes_limitadas:
        condicoes.append(
            f"EXISTS (SELECT 1 FROM OPENJSON(?) WITH (fonte bigint, ambiente varchar(20)) AS {_ALIAS_GRANT} "
            f"WHERE {_ALIAS_GRANT}.fonte={_ALIAS_INTERNO}.FonteId AND "
            f"CONVERT(varbinary(20), {_ALIAS_GRANT}.ambiente)="
            f"CONVERT(varbinary(20), UPPER({_ALIAS_INTERNO}.Ambiente COLLATE Latin1_General_100_CI_AS)))"
        )
        valores.append(json.dumps([{"fonte": f, "ambiente": a} for f, a in sorted(fontes_limitadas)]))
    return (
        f"EXISTS (SELECT 1 FROM ctrl.Fonte AS {_ALIAS_INTERNO} "
        f"WHERE {_ALIAS_INTERNO}.FonteId={coluna} AND ({' OR '.join(condicoes)}))",
        valores,
    )



def predicado_banco(usuario, acao: Acao | str, coluna_fonte_id: str,
                    coluna_recurso_banco_id: str, *, historico: bool = False,
                    agora: datetime | None = None) -> tuple[str, list]:
    """Linha com geracao comprovada, filtrada antes de totais/paginacao.

    O chamador fornece o ID da propria observacao/versao, nunca o ID do pai
    atual para fatos antigos. Historico dispensa continuidade atual, mas nao
    dispensa a prova imutavel da geracao. Ainda sem uso nas rotas publicadas.
    """
    fonte = _coluna_fonte(coluna_fonte_id)
    banco = _coluna_fonte(coluna_recurso_banco_id)
    if type(historico) is not bool:
        raise ValueError("Modo historico deve ser constante do handler")
    instante = _instante(agora)
    politica = _politica(usuario)
    try:
        conhecida = Acao(acao)
    except ValueError:
        return "1=0", []
    if TipoEscopo.BANCO not in TIPOS_RECURSO_POR_ACAO.get(conhecida, frozenset()):
        return "1=0", []
    amplo, valores = predicado_fonte(usuario, conhecida, fonte, agora=instante)
    if amplo == "1=1" or politica is None:
        return amplo, valores
    if not politica.pessoa_ativa:
        return "1=0", []
    concessoes = [{
        "banco": item.escopo.recurso_banco_id, "ambiente": item.ambiente_limite,
    } for item in politica.atribuicoes
        if item.escopo.tipo == TipoEscopo.BANCO
        and item.vigente(instante)
        and conhecida in ACOES_POR_PERFIL[item.perfil]]
    if not concessoes:
        return amplo, valores
    origem = "pub.vRecursoBancoGeracao" if historico else "pub.vRecursoBancoAtual"
    restrito = (
        f"EXISTS (SELECT 1 FROM {origem} AS {_ALIAS_BANCO} "
        f"JOIN ctrl.Fonte AS {_ALIAS_INTERNO} ON {_ALIAS_INTERNO}.FonteId={_ALIAS_BANCO}.FonteId "
        f"JOIN OPENJSON(?) WITH (banco bigint, ambiente varchar(20)) AS {_ALIAS_GRANT} "
        f"ON {_ALIAS_GRANT}.banco={_ALIAS_BANCO}.RecursoBancoId "
        f"WHERE {_ALIAS_BANCO}.RecursoBancoId={banco} AND {_ALIAS_BANCO}.FonteId={fonte} "
        f"AND ({_ALIAS_GRANT}.ambiente IS NULL OR "
        f"CONVERT(varbinary(20), {_ALIAS_GRANT}.ambiente)="
        f"CONVERT(varbinary(20), UPPER({_ALIAS_INTERNO}.Ambiente COLLATE Latin1_General_100_CI_AS))))"
    )
    return f"(({amplo}) OR ({restrito}))", valores + [json.dumps(concessoes)]


def predicado_exportacao_banco(usuario, leitura: Acao | str, coluna_fonte_id: str,
                               coluna_recurso_banco_id: str, *, historico: bool = False,
                               agora: datetime | None = None) -> tuple[str, list]:
    """Intersecao por geracao; uma permissao de exportar nao amplia a leitura."""
    instante = _instante(agora)
    sql_leitura, params_leitura = predicado_banco(
        usuario, leitura, coluna_fonte_id, coluna_recurso_banco_id,
        historico=historico, agora=instante,
    )
    if leitura not in _LEITURAS_DEV - {Acao.DADOS_EXPORTAR}:
        return "1=0", []
    sql_exportar, params_exportar = predicado_banco(
        usuario, Acao.DADOS_EXPORTAR, coluna_fonte_id, coluna_recurso_banco_id,
        historico=historico, agora=instante,
    )
    return f"({sql_leitura}) AND ({sql_exportar})", params_leitura + params_exportar


def predicado_exportacao(usuario, leitura: Acao | str, coluna_fonte_id: str, *,
                         agora: datetime | None = None) -> tuple[str, list]:
    """Intersecao da leitura com exportacao sobre cada linha, sem ampliar fonte."""
    if leitura not in _LEITURAS_DEV - {Acao.DADOS_EXPORTAR}:
        # Ainda validar modo/usuario/coluna; permissao desconhecida nao e sucesso.
        predicado_fonte(usuario, leitura, coluna_fonte_id, agora=agora)
        return "1=0", []
    instante = _instante(agora)
    sql_leitura, valores_leitura = predicado_fonte(usuario, leitura, coluna_fonte_id, agora=instante)
    sql_exportar, valores_exportar = predicado_fonte(
        usuario, Acao.DADOS_EXPORTAR, coluna_fonte_id, agora=instante,
    )
    return f"({sql_leitura}) AND ({sql_exportar})", valores_leitura + valores_exportar


def _permite_dev(usuario, acao: Acao | str, recurso: Recurso) -> bool:
    papel = getattr(usuario, "papel", None)
    if papel not in {"VIEWER", "OPERADOR", "CURADOR", "ADMIN"}:
        return False
    if acao == _CONTEXTO:
        return recurso.tipo == TipoEscopo.FONTE
    try:
        acao = Acao(acao)
    except ValueError:
        return False
    if recurso.tipo not in TIPOS_RECURSO_POR_ACAO.get(acao, frozenset()):
        return False
    if acao in _LEITURAS_DEV:
        return True
    if acao in _OPERACOES_DEV:
        return papel in {"OPERADOR", "ADMIN"}
    if acao == Acao.PRIVACIDADE_CURAR:
        return papel in {"CURADOR", "ADMIN"}
    return papel == "ADMIN"


def exigir_recurso(usuario, acao: Acao | str, recurso: Recurso, *,
                   agora: datetime | None = None) -> Recurso:
    """404 quando fonte invisivel; 403 para acao negada sobre contexto visivel."""
    if type(recurso) is not Recurso:
        raise ValueError("Recurso deve ser resolvido pelo backend")
    instante = _instante(agora)
    politica = _politica(usuario)
    if politica is None:
        permitido = _permite_dev(usuario, acao, recurso)
        visivel = True
    elif acao == _CONTEXTO:
        permitido = politica.pode_ver_contexto_fonte(recurso, agora=instante)
        visivel = permitido
    else:
        permitido = politica.avaliar(acao, recurso, agora=instante).permitido
        if recurso.tipo == TipoEscopo.FONTE:
            visivel = politica.pode_ver_contexto_fonte(recurso, agora=instante)
        elif recurso.tipo == TipoEscopo.BANCO:
            visivel = politica.pode_ver_contexto_banco(recurso, agora=instante)
        elif recurso.tipo == TipoEscopo.CREDENCIAL:
            visivel = politica.avaliar(Acao.CREDENCIAL_USAR, recurso, agora=instante).permitido
        else:
            visivel = True
    if permitido:
        return recurso
    if not visivel:
        raise HTTPException(404, "Recurso nao encontrado")
    raise HTTPException(403, "Acao nao permitida neste recurso")


def resolver_fonte(usuario, acao: Acao | str, fonte_id: int, *, cur=None,
                   agora: datetime | None = None, bloquear: bool = False) -> Recurso:
    """FonteId -> ambiente atual, usando o cursor da leitura/transacao se dado."""
    if type(fonte_id) is not int or fonte_id <= 0:
        raise ValueError("FonteId deve ser inteiro positivo")
    # Recusar politica ausente antes mesmo de consultar os recursos.
    _politica(usuario)
    if cur is None:
        if bloquear:
            raise ValueError("Bloqueio de fonte exige cursor transacional")
        with leitura_snapshot() as leitor:
            return resolver_fonte(usuario, acao, fonte_id, cur=leitor, agora=agora)
    hint = " WITH (HOLDLOCK)" if bloquear else ""
    linha = cur.execute(
        f"SELECT FonteId, Ambiente FROM ctrl.Fonte{hint} WHERE FonteId=?", fonte_id,
    ).fetchone()
    if linha is None:
        raise HTTPException(404, "Recurso nao encontrado")
    recurso = Recurso(TipoEscopo.FONTE, fonte_id=int(linha.FonteId), ambiente=linha.Ambiente)
    return exigir_recurso(usuario, acao, recurso, agora=agora)



def resolver_banco(usuario, acao: Acao | str, recurso_banco_id: int, *,
                   cur=None, historico: bool = False, agora: datetime | None = None) -> Recurso:
    """Resolve geracao e pais no backend, sem usar BancoDadosId/nome do cliente.

    Para mutacoes, o chamador segura a politica e as evidencias da observacao na
    propria transacao. Este resolver e de leitura; nao publica novas rotas.
    """
    if type(recurso_banco_id) is not int or recurso_banco_id <= 0:
        raise ValueError("RecursoBancoId deve ser inteiro positivo")
    if type(historico) is not bool:
        raise ValueError("Modo historico deve ser constante do handler")
    _politica(usuario)
    if cur is None:
        with leitura_snapshot() as leitor:
            return resolver_banco(usuario, acao, recurso_banco_id, cur=leitor,
                                  historico=historico, agora=agora)
    origem = "pub.vRecursoBancoGeracao" if historico else "pub.vRecursoBancoAtual"
    linha = cur.execute(
        f"SELECT RecursoBancoId,FonteId,AmbienteSigla FROM {origem} WHERE RecursoBancoId=?",
        recurso_banco_id,
    ).fetchone()
    if linha is None:
        raise HTTPException(404, "Recurso nao encontrado")
    recurso = Recurso(TipoEscopo.BANCO, ambiente=linha.AmbienteSigla,
                      fonte_id=int(linha.FonteId), recurso_banco_id=int(linha.RecursoBancoId))
    return exigir_recurso(usuario, acao, recurso, agora=agora)


def travar_politica_escrita(usuario, cur, *, atualiza_politica: bool = False) -> None:
    """Segura a revisao avaliada ate commit; ordem: politica, fontes, dados.

    HOLDLOCK compartilhado permite escritas de dados independentes e impede
    uma revogacao de confirmar entre a autorizacao final e a mutacao.
    """
    politica = _politica(usuario)
    if type(atualiza_politica) is not bool:
        raise ValueError("Modo de lock invalido")
    if politica is None and not atualiza_politica:
        return
    if cur.connection.autocommit:
        raise ValueError("Autorizacao de escrita exige transacao")
    lock = "UPDLOCK,HOLDLOCK" if atualiza_politica else "HOLDLOCK"
    row = cur.execute(
        f"SELECT Revisao FROM web.PoliticaAcesso WITH ({lock}) WHERE PoliticaId=1",
    ).fetchone()
    if row is None:
        raise HTTPException(503, "Politica de acesso indisponivel")
    if politica is not None and int(row.Revisao) != politica.revisao:
        raise HTTPException(409, "As permissoes mudaram; recarregue antes de tentar novamente")


def exigir_em_algum_escopo(usuario, acao: Acao | str, *, agora: datetime | None = None) -> None:
    """Gate de vocabulario sem dados: exige concessao vigente da propria area."""
    politica = _politica(usuario)
    instante = _instante(agora)
    if politica is None:
        exigir_recurso(usuario, acao, Recurso(TipoEscopo.GLOBAL), agora=instante)
        return
    try:
        acao = Acao(acao)
    except ValueError as exc:
        raise HTTPException(403, "Acao nao permitida") from exc
    if politica.pessoa_ativa and any(
        acao in ACOES_POR_PERFIL[item.perfil]
        and item.vigente(instante)
        for item in politica.atribuicoes
    ):
        return
    raise HTTPException(403, "Acao nao permitida")


def resolver_ambiente_filtrado(cur, usuario, ambiente: str | None) -> str | None:
    """Filtro de lista nao revela se existe ambiente fora do escopo autorizado."""
    politica = _politica(usuario)
    if politica is None:
        return resolver_ambiente_leitura(cur, ambiente)
    if ambiente is None:
        return None
    # Mesma forma canonica do contrato de escopos; nenhum lookup global.
    try:
        return Escopo(TipoEscopo.AMBIENTE, ambiente=ambiente.strip()).ambiente
    except (ValueError, AttributeError) as exc:
        raise HTTPException(422, "Ambiente invalido") from exc
