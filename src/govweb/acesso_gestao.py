"""Autorizacao de gestao e evidencias da fila (ADR-0045)."""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from uuid import UUID

from fastapi import Depends, HTTPException

from .acesso_http import (
    _politica,
    exigir_em_algum_escopo,
    exigir_recurso,
    predicado_fonte,
    resolver_fonte,
    travar_politica_escrita,
)
from .autorizacao import Recurso, TipoEscopo
from .seguranca import Usuario, exigir_operador, obter_usuario_atual


def usuario_gestao(usuario: Usuario = Depends(obter_usuario_atual)) -> Usuario:
    if _politica(usuario) is None:
        return exigir_operador(usuario)
    return usuario


def moderno(usuario) -> bool:
    return _politica(usuario) is not None


def global_gestao(usuario, acao: str, cur=None) -> None:
    if cur is not None:
        travar_politica_escrita(usuario, cur)
    exigir_recurso(usuario, acao, Recurso(TipoEscopo.GLOBAL))


def alvo(usuario, cur, acao: str, fonte_id: int | None):
    if not moderno(usuario):
        return None
    travar_politica_escrita(usuario, cur)
    if fonte_id is None:
        return exigir_recurso(usuario, "admin.parametros", Recurso(TipoEscopo.GLOBAL))
    return resolver_fonte(usuario, acao, fonte_id, cur=cur, bloquear=True)


def destino(usuario, cur, ambiente: str | None, fonte_id: int | None = None):
    travar_politica_escrita(usuario, cur)
    if not moderno(usuario):
        return None
    if fonte_id is not None:
        return resolver_fonte(usuario, "fonte.gerir", fonte_id, cur=cur, bloquear=True)
    if not ambiente:
        raise HTTPException(422, "Selecione o ambiente do destino antes de testar")
    recurso = Recurso(TipoEscopo.AMBIENTE, ambiente=ambiente.upper())
    return exigir_recurso(usuario, "fonte.gerir", recurso)


def credencial(usuario, credencial_id: int | None, cur=None) -> None:
    if not moderno(usuario):
        return
    if credencial_id is None:
        raise HTTPException(422, "Selecione uma credencial explicita")
    exigir_recurso(usuario, "credencial.usar",
                   Recurso(TipoEscopo.CREDENCIAL, credencial_id=credencial_id))
    if cur is not None:
        # Evita salvar uma fonte com uma versao diferente daquela testada.
        cur.execute("SELECT CredencialId FROM ctrl.Credencial WITH (HOLDLOCK) "
                    "WHERE CredencialId=?", credencial_id).fetchone()


def predicado_credencial(usuario, coluna="c.CredencialId"):
    if not moderno(usuario):
        return "1=1", []
    politica = usuario.politica
    agora = datetime.now(UTC)
    if politica.avaliar("credencial.gerir", Recurso(TipoEscopo.GLOBAL), agora=agora).permitido:
        return "1=1", []
    ids = [item.escopo.credencial_id for item in politica.atribuicoes
           if item.escopo.tipo == TipoEscopo.CREDENCIAL
           and (item.valida_ate is None or item.valida_ate > agora)]
    if not politica.pessoa_ativa:
        ids = []
    return f"{coluna} IN (SELECT CONVERT(INT,value) FROM OPENJSON(?))", [json.dumps(ids)]


def registrar_evidencia(cur, usuario, solicitacao_id: int, acao: str,
                        *, ambiente=None, credencial_id=None, fonte_id=None):
    if not moderno(usuario):
        return
    pessoa = str(UUID(usuario.pessoa_id))
    grupos = getattr(usuario, "grupos_oidc", ())
    expira = getattr(usuario, "grupos_oidc_validos_ate", None)
    if expira is not None:
        expira = expira.astimezone(UTC).replace(tzinfo=None)
    versao = None
    if credencial_id is not None:
        versao = cur.execute("SELECT CONVERT(BINARY(8),VersaoCredencial) "
                             "FROM ctrl.Credencial WITH (HOLDLOCK) WHERE CredencialId=?",
                             credencial_id).fetchval()
    cur.execute(
        "INSERT INTO web.AutorizacaoSolicitacao "
        "(SolicitacaoId,PessoaId,Acao,Ambiente,CredencialId,VersaoCredencial,FonteId,"
        "RevisaoPolitica,GruposOidc,GruposValidosAte,GeracaoOidc) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        solicitacao_id, pessoa, acao, ambiente, credencial_id, versao, fonte_id,
        usuario.politica.revisao, json.dumps(grupos), expira, getattr(usuario, "geracao_oidc", None),
    )


def autorizar_agenda(cur, usuario, agenda: dict) -> None:
    if not moderno(usuario):
        return
    fonte_id = agenda["FonteId"]
    ambiente = None
    if fonte_id is not None:
        ambiente = cur.execute("SELECT Ambiente FROM ctrl.Fonte WITH (HOLDLOCK) "
                               "WHERE FonteId=?", fonte_id).fetchval()
    cur.execute(
        "DELETE FROM web.AutoridadeAgenda WHERE AgendaId=?", agenda["AgendaId"],
    )
    cur.execute(
        "INSERT INTO web.AutoridadeAgenda "
        "(AgendaId,FonteId,Dominio,Ambiente,VersaoAgenda,AutorizadaPor,Ativa) "
        "VALUES (?,?,?,?,?,?,?)",
        agenda["AgendaId"], fonte_id, agenda["Dominio"], ambiente,
        int(agenda["versao_agenda"].split(":")[-1], 16), str(UUID(usuario.pessoa_id)),
        bool(agenda["EstaAtiva"]),
    )


def exigir_janela(usuario, cur, janela_id: int) -> None:
    if not moderno(usuario):
        return
    travar_politica_escrita(usuario, cur)
    # Fontes primeiro, na mesma ordem do escritor de agendas. A politica esta
    # travada; conjunto e fonte atuais sao protegidos antes de ler impacto.
    cur.execute("SELECT FonteId FROM ctrl.Fonte WITH (TABLOCKX,HOLDLOCK)").fetchall()
    cur.execute("SELECT DISTINCT f.FonteId FROM ctrl.Fonte f WITH (UPDLOCK,HOLDLOCK) "
                "JOIN ctrl.Agenda a ON a.FonteId=f.FonteId WHERE a.JanelaId=? "
                "ORDER BY f.FonteId", janela_id)
    ids = [int(row[0]) for row in cur.fetchall()]
    for fonte_id in ids:
        resolver_fonte(usuario, "operacao.agendar", fonte_id, cur=cur, bloquear=True)
    if cur.execute("SELECT 1 FROM ctrl.Agenda WHERE JanelaId=? AND FonteId IS NULL",
                   janela_id).fetchone():
        global_gestao(usuario, "admin.parametros")
    if not ids:
        exigir_em_algum_escopo(usuario, "operacao.agendar")


def predicado_solicitacao(usuario):
    if not moderno(usuario):
        return "1=1", []
    fonte, params = predicado_fonte(usuario, "operacao.ler", "s.FonteId")
    privado, privado_params = predicado_fonte(usuario, "privacidade.curar", "s.FonteId")
    admin = usuario.politica.avaliar(
        "admin.parametros", Recurso(TipoEscopo.GLOBAL), agora=datetime.now(UTC),
    ).permitido
    # O teste nao e uma rotina global: somente dono ainda autorizado no destino
    # e credencial pode obter a prova. O SQL espelha a mesma decisao do scheduler.
    teste = ("s.Dominio='TESTE_CONEXAO' AND EXISTS (SELECT 1 FROM web.AutorizacaoSolicitacao ax "
             "WHERE ax.SolicitacaoId=s.SolicitacaoId AND ax.PessoaId=? "
             "AND web.fn_SolicitacaoAutorizada(ax.SolicitacaoId,SYSUTCDATETIME())=1)")
    return (f"((s.FonteId IS NOT NULL AND s.Dominio<>'TESTE_CONEXAO' AND ({fonte})) "
            f"OR (s.Dominio='DETECCAO_PII' AND ({privado}) AND EXISTS (SELECT 1 FROM web.AutorizacaoSolicitacao dx WHERE dx.SolicitacaoId=s.SolicitacaoId AND dx.PessoaId=?)) "
            f"OR (s.FonteId IS NULL AND s.Dominio IN ('EXPURGO','EXPORT_LEDGER','DIGEST_LEDGER') "
            f"AND {1 if admin else 0}=1) OR ({teste}))"), [*params, *privado_params, str(UUID(usuario.pessoa_id)), str(UUID(usuario.pessoa_id))]


def projetar_credencial(usuario, item: dict) -> dict:
    if not moderno(usuario):
        return item
    if usuario.politica.avaliar("credencial.gerir", Recurso(TipoEscopo.GLOBAL),
                               agora=datetime.now(UTC)).permitido:
        return item
    campos = {"CredencialId", "NomeCredencial", "TipoFonte", "TipoAutenticacao",
              "OrigemSegredo", "EstaAtiva", "versao_credencial"}
    return {chave: valor for chave, valor in item.items() if chave in campos}


def chave_teste(cur, usuario, corpo, destino) -> bytes | None:
    if not moderno(usuario):
        return None
    versao = cur.execute("SELECT CONVERT(BINARY(8),VersaoCredencial) "
                         "FROM ctrl.Credencial WITH (HOLDLOCK) WHERE CredencialId=?",
                         corpo.credencial_id).fetchval()
    dados = [str(UUID(usuario.pessoa_id)), corpo.nome_servidor.strip().lower(),
             destino.ambiente, corpo.fonte_id, corpo.credencial_id,
             bytes(versao).hex(), usuario.politica.revisao,
             getattr(usuario, "geracao_oidc", None)]
    return hashlib.sha256(json.dumps(dados, separators=(",", ":")).encode()).digest()
