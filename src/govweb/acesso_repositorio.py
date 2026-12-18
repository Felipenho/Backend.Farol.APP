"""Persistencia de ACL com administracao global e delegacao limitada (ADR-0046).

CAS, reavaliacao da autoridade, dados e auditoria compartilham uma transacao.
Claims OIDC recebidos aqui devem vir de prova verificada pelo backend; nunca
de parametros do navegador. A ultima ancora global permanente e preservada.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from . import auditoria
from . import hierarquia_administrativa as hierarquia
from .autorizacao import Atribuicao, Escopo, LimitesDelegacao, Recurso, TipoEscopo
from .db import leitura_snapshot, linhas_como_dict, transacao
from .delegacao import avaliar_concessao, avaliar_revogacao
from .identidade import Usuario
from .identidade_repositorio import ColisaoIdentidadeError, hash_exato, texto_exato


class ConflitoPoliticaError(RuntimeError):
    """A politica mudou; recarregar, reautorizar e pedir nova revisao."""


class RecursoAcessoInexistenteError(LookupError):
    """O alvo nao existe; nao produzir uma revisao sem alteracao."""


@dataclass(frozen=True)
class SnapshotPolitica:
    revisao: int
    pessoa_ativa: bool
    atribuicoes: list[dict]
    grupos: list[int]
    grupos_oidc: tuple[int, ...] = ()


def _pessoa(valor: str) -> str:
    return str(UUID(valor))


@contextmanager
def _mutacao(revisao_esperada: int, *, ator=None, exigir_global: bool = True):
    if type(revisao_esperada) is not int or revisao_esperada < 0:
        raise ValueError("Revisao esperada invalida")
    with transacao() as cur:
        row = cur.execute(
            "SELECT Revisao FROM web.PoliticaAcesso WITH (UPDLOCK,HOLDLOCK) WHERE PoliticaId=1",
        ).fetchone()
        if row is None:
            raise RuntimeError("Politica de acesso nao preparada")
        if row.Revisao != revisao_esperada:
            raise ConflitoPoliticaError("A politica de acesso mudou")
        local = ator is not None and getattr(ator, "politica", None) is not None
        if local:
            if ator.politica.revisao != revisao_esperada:
                raise ConflitoPoliticaError("A politica autenticada mudou")
            if exigir_global and not _politica_ator_no_cursor(cur, ator)[0]:
                raise PermissionError("Administracao local nao autorizada")
        revisao = revisao_esperada + 1
        yield cur, revisao
        exigir_administrador_permanente_no_cursor(cur)
        cur.execute(
            "UPDATE web.PoliticaAcesso SET Revisao=?, AtualizadaEm=SYSUTCDATETIME() WHERE PoliticaId=1",
            revisao,
        )


def _auditar(cur, ator, acao, entidade, chave, antes, depois, correlacao_id, revisao):
    auditoria.registrar(
        ator, acao, entidade, str(chave), antes,
        {"Revisao": revisao, **(depois or {})}, correlacao_id, cur=cur,
    )


def criar_grupo(
    nome: str, *, ator: Usuario, revisao_esperada: int, correlacao_id: str | None = None,
) -> dict:
    nome = texto_exato(nome.strip(), 128, "nome")
    with _mutacao(revisao_esperada, ator=ator) as (cur, revisao):
        grupo_id = int(cur.execute(
            "INSERT INTO web.GrupoAcesso(Nome) OUTPUT INSERTED.GrupoId VALUES(?)", nome,
        ).fetchval())
        _auditar(cur, ator, "CRIAR_GRUPO", "web.GrupoAcesso", grupo_id, None,
                 {"Nome": nome}, correlacao_id, revisao)
    return {"GrupoId": grupo_id, "Revisao": revisao}


def mudar_estado_grupo(
    grupo_id: int, ativo: bool, *, ator: Usuario, revisao_esperada: int,
    correlacao_id: str | None = None,
) -> dict:
    if type(ativo) is not bool:
        raise ValueError("Estado invalido")
    with _mutacao(revisao_esperada, ator=ator) as (cur, revisao):
        row = cur.execute("SELECT Ativo FROM web.GrupoAcesso WHERE GrupoId=?", grupo_id).fetchone()
        if row is None:
            raise RecursoAcessoInexistenteError("Grupo inexistente")
        hierarquia.exigir_gestao_grupo_no_cursor(cur, ator, grupo_id)
        cur.execute("UPDATE web.GrupoAcesso SET Ativo=? WHERE GrupoId=?", ativo, grupo_id)
        _auditar(cur, ator, "EDITAR_GRUPO", "web.GrupoAcesso", grupo_id,
                 {"Ativo": bool(row.Ativo)}, {"Ativo": ativo}, correlacao_id, revisao)
    return {"GrupoId": grupo_id, "Revisao": revisao}


def mudar_estado_pessoa(
    pessoa_id: str, ativa: bool, *, ator: Usuario, revisao_esperada: int,
    correlacao_id: str | None = None,
) -> dict:
    pessoa_id = _pessoa(pessoa_id)
    if type(ativa) is not bool:
        raise ValueError("Estado invalido")
    with _mutacao(revisao_esperada, ator=ator) as (cur, revisao):
        row = cur.execute("SELECT Ativa FROM web.Pessoa WHERE PessoaId=?", pessoa_id).fetchone()
        if row is None:
            raise RecursoAcessoInexistenteError("Pessoa inexistente")
        if not ativa and cur.execute("SELECT COUNT(*) FROM authlocal.Conta WHERE PessoaId=?", pessoa_id).fetchval():
            raise PermissionError("A conta de emergencia nao pode ser desativada pelo gerenciamento corporativo")
        hierarquia.exigir_proprietario_no_cursor(cur, ator)
        cur.execute("UPDATE web.Pessoa SET Ativa=? WHERE PessoaId=?", ativa, pessoa_id)
        _auditar(cur, ator, "EDITAR_PESSOA", "web.Pessoa", pessoa_id,
                 {"Ativa": bool(row.Ativa)}, {"Ativa": ativa}, correlacao_id, revisao)
    return {"PessoaId": pessoa_id, "Revisao": revisao}


def mudar_membro(
    grupo_id: int, pessoa_id: str, ativo: bool, *, ator: Usuario, revisao_esperada: int,
    correlacao_id: str | None = None,
) -> dict:
    pessoa_id = _pessoa(pessoa_id)
    if type(ativo) is not bool:
        raise ValueError("Estado invalido")
    with _mutacao(revisao_esperada, ator=ator) as (cur, revisao):
        hierarquia.exigir_gestao_grupo_no_cursor(cur, ator, grupo_id)
        row = cur.execute(
            "SELECT Ativo FROM web.MembroGrupo WHERE GrupoId=? AND PessoaId=?", grupo_id, pessoa_id,
        ).fetchone()
        if row is None:
            cur.execute(
                "INSERT INTO web.MembroGrupo(GrupoId,PessoaId,Ativo) VALUES(?,?,?)",
                grupo_id, pessoa_id, ativo,
            )
        else:
            cur.execute(
                "UPDATE web.MembroGrupo SET Ativo=?, AtualizadoEm=SYSUTCDATETIME() "
                "WHERE GrupoId=? AND PessoaId=?", ativo, grupo_id, pessoa_id,
            )
        _auditar(cur, ator, "EDITAR_MEMBRO", "web.MembroGrupo", f"{grupo_id}:{pessoa_id}",
                 {"Ativo": bool(row.Ativo)} if row else None,
                 {"GrupoId": grupo_id, "PessoaId": pessoa_id, "Ativo": ativo},
                 correlacao_id, revisao)
    return {"GrupoId": grupo_id, "PessoaId": pessoa_id, "Revisao": revisao}


def vincular_grupo_oidc(
    grupo_id: int, issuer: str, claim: str, valor: str, *, ator: Usuario,
    revisao_esperada: int, ativo: bool = True, correlacao_id: str | None = None,
) -> dict:
    issuer = texto_exato(issuer, 2048, "issuer")
    valor = texto_exato(valor, 512, "valor")
    if claim not in {"groups", "roles"} or type(ativo) is not bool:
        raise ValueError("Vinculo OIDC invalido")
    with _mutacao(revisao_esperada, ator=ator) as (cur, revisao):
        hierarquia.exigir_gestao_grupo_no_cursor(cur, ator, grupo_id)
        row = cur.execute(
            "SELECT VinculoId, Issuer, Valor, Ativo FROM web.VinculoGrupoOidc "
            "WHERE GrupoId=? AND IssuerHash=? AND Claim=? AND ValorHash=?",
            grupo_id, hash_exato(issuer), claim, hash_exato(valor),
        ).fetchone()
        if row is not None:
            if row.Issuer != issuer or row.Valor != valor:
                raise ColisaoIdentidadeError("Colisao no vinculo de grupo OIDC")
            vinculo_id = int(row.VinculoId)
            cur.execute("UPDATE web.VinculoGrupoOidc SET Ativo=? WHERE VinculoId=?", ativo, vinculo_id)
        else:
            vinculo_id = int(cur.execute(
                "INSERT INTO web.VinculoGrupoOidc(GrupoId,Issuer,Claim,Valor,Ativo) "
                "OUTPUT INSERTED.VinculoId VALUES(?,?,?,?,?)", grupo_id, issuer, claim, valor, ativo,
            ).fetchval())
        _auditar(cur, ator, "EDITAR_VINCULO_OIDC", "web.VinculoGrupoOidc", vinculo_id,
                 {"Ativo": bool(row.Ativo)} if row else None,
                 {"GrupoId": grupo_id, "Issuer": issuer, "Claim": claim, "Valor": valor, "Ativo": ativo},
                 correlacao_id, revisao)
    return {"VinculoId": vinculo_id, "Revisao": revisao}


def resolver_escopo_no_cursor(cur, escopo: Escopo, *, historico: bool = False,
                              escrita: bool = False) -> Recurso:
    """Pais sao resolvidos no metastore, nunca inferidos do corpo HTTP."""
    if escopo.tipo == TipoEscopo.GLOBAL:
        return Recurso(TipoEscopo.GLOBAL)
    if escopo.tipo == TipoEscopo.AMBIENTE:
        existe = cur.execute(
            "SELECT 1 FROM ctrl.Ambiente WHERE CONVERT(VARBINARY(20),Sigla)=?",
            escopo.ambiente.encode("ascii"),
        ).fetchone()
        if existe is None:
            raise RecursoAcessoInexistenteError("Ambiente inexistente")
        return Recurso(TipoEscopo.AMBIENTE, ambiente=escopo.ambiente)
    if escopo.tipo == TipoEscopo.CREDENCIAL:
        if cur.execute("SELECT 1 FROM ctrl.Credencial WHERE CredencialId=?",
                       escopo.credencial_id).fetchone() is None:
            raise RecursoAcessoInexistenteError("Credencial inexistente")
        return Recurso(TipoEscopo.CREDENCIAL, credencial_id=escopo.credencial_id)
    fonte_id = escopo.fonte_id
    if escopo.tipo == TipoEscopo.BANCO:
        fonte_id = cur.execute(
            "SELECT FonteId FROM pub.vRecursoBancoGeracao WHERE RecursoBancoId=?",
            escopo.recurso_banco_id,
        ).fetchval()
        if fonte_id is None:
            raise RecursoAcessoInexistenteError("Banco inexistente")
    if escrita:
        lock = cur.execute(
            "DECLARE @r INT; EXEC @r=sys.sp_getapplock @Resource=?,@LockMode='Shared',"
            "@LockOwner='Transaction',@LockTimeout=10000; SELECT @r",
            f"govcatalogo:{fonte_id}",
        ).fetchval()
        if lock is None or lock < 0:
            raise ConflitoPoliticaError("A coleta esta atualizando este recurso; tente novamente")
    if escopo.tipo == TipoEscopo.BANCO:
        origem = "pub.vRecursoBancoGeracao" if historico else "pub.vRecursoBancoAtual"
        row = cur.execute(
            f"SELECT FonteId,AmbienteSigla FROM {origem} WHERE RecursoBancoId=?",
            escopo.recurso_banco_id,
        ).fetchone()
    else:
        row = cur.execute("SELECT FonteId,Ambiente AS AmbienteSigla FROM ctrl.Fonte WHERE FonteId=?",
                          fonte_id).fetchone()
    if row is None:
        raise RecursoAcessoInexistenteError("Recurso indisponivel")
    return Recurso(escopo.tipo, ambiente=row.AmbienteSigla, fonte_id=int(row.FonteId),
                   recurso_banco_id=escopo.recurso_banco_id)


def _ator_e_destinatario(pessoa_id, grupo_id, snapshot) -> bool:
    if pessoa_id is not None:
        return pessoa_id == snapshot[1]
    # Inclui os grupos OIDC comprovados, alem da membresia local atual.
    return int(grupo_id) in snapshot[2].grupos


def criar_atribuicao(
    perfil: str, tipo_escopo: str, *, ator: Usuario, revisao_esperada: int,
    pessoa_id: str | None = None, grupo_id: int | None = None,
    ambiente_sigla: str | None = None, fonte_id: int | None = None,
    credencial_id: int | None = None, recurso_banco_id: int | None = None,
    valida_ate: datetime | None = None, delegacao: LimitesDelegacao | None = None,
    correlacao_id: str | None = None,
) -> dict:
    if (pessoa_id is None) == (grupo_id is None):
        raise ValueError("Escolha uma pessoa ou um grupo")
    if pessoa_id is not None:
        pessoa_id = _pessoa(pessoa_id)
    if grupo_id is not None and (type(grupo_id) is not int or grupo_id <= 0):
        raise ValueError("Grupo invalido")
    proposta = Atribuicao(1, perfil, Escopo(tipo_escopo, ambiente_sigla, fonte_id,
                                          credencial_id, recurso_banco_id),
                          valida_ate=valida_ate, delegacao=delegacao)
    if valida_ate is not None:
        # DATETIME2(3): normaliza antes da decisao, sem arredondar o prazo para cima.
        valida_ate = valida_ate.astimezone(UTC)
        valida_ate = valida_ate.replace(microsecond=(valida_ate.microsecond // 1000) * 1000)
    agora = datetime.now(UTC)
    if valida_ate is not None and valida_ate <= agora:
        raise ValueError("A validade deve estar no futuro")
    with _mutacao(revisao_esperada, ator=ator, exigir_global=False) as (cur, revisao):
        politica_ator = politica_ator_no_cursor(cur, ator)
        if proposta.perfil.value == "ADMINISTRADOR":
            hierarquia.exigir_proprietario_no_cursor(cur, ator)
        recurso = resolver_escopo_no_cursor(cur, proposta.escopo, escrita=True)
        if pessoa_id is not None:
            ativo = cur.execute("SELECT Ativa FROM web.Pessoa WHERE PessoaId=?", pessoa_id).fetchval()
        else:
            ativo = cur.execute("SELECT Ativo FROM web.GrupoAcesso WHERE GrupoId=?", grupo_id).fetchval()
        if not ativo:
            raise RecursoAcessoInexistenteError("Destinatario ativo inexistente")
        autoridade_id = ambiente_limite = concedente_id = None
        if politica_ator is not None:
            politica, concedente_id, _ = politica_ator
            decisao = avaliar_concessao(
                politica, proposta.perfil, recurso, agora=datetime.now(UTC), valida_ate=valida_ate,
                delegacao=delegacao,
                destinatario_e_ator=_ator_e_destinatario(pessoa_id, grupo_id, politica_ator),
            )
            if not decisao.permitido:
                raise PermissionError("Concessao fora da autoridade vigente")
            autoridade_id, ambiente_limite = decisao.autoridade_id, decisao.ambiente_limite
        perfis_json = (json.dumps(sorted(p.value for p in delegacao.perfis))
                       if delegacao is not None else None)
        prazo_sql = valida_ate.astimezone(UTC).replace(tzinfo=None) if valida_ate is not None else None
        dados = {
            "PessoaId": pessoa_id, "GrupoId": grupo_id, "Perfil": proposta.perfil.value,
            "TipoEscopo": proposta.escopo.tipo.value, "AmbienteSigla": proposta.escopo.ambiente,
            "FonteId": fonte_id, "CredencialId": credencial_id, "RecursoBancoId": recurso_banco_id,
            "ValidaAte": prazo_sql, "PerfisConcediveisJson": perfis_json,
            "PodeSubdelegar": delegacao.pode_subdelegar if delegacao is not None else None,
            "AmbienteLimite": ambiente_limite, "AutoridadeId": autoridade_id,
            "ConcedidaPorPessoaId": concedente_id, "ConcedidaPorSujeitoId": ator.sujeito_id,
        }
        atribuicao_id = int(cur.execute(
            "INSERT INTO web.AtribuicaoAcesso (" + ",".join(dados) + ") "
            "OUTPUT INSERTED.AtribuicaoId VALUES(" + ",".join("?" for _ in dados) + ")",
            *dados.values(),
        ).fetchval())
        _auditar(cur, ator, "CONCEDER_ACESSO", "web.AtribuicaoAcesso", atribuicao_id,
                 None, dados, correlacao_id, revisao)
    return {"AtribuicaoId": atribuicao_id, "Revisao": revisao}


def revogar_atribuicao(
    atribuicao_id: int, *, ator: Usuario, revisao_esperada: int,
    correlacao_id: str | None = None,
) -> dict:
    from .acesso_http import atribuicao_de_registro

    with _mutacao(revisao_esperada, ator=ator, exigir_global=False) as (cur, revisao):
        politica_ator = politica_ator_no_cursor(cur, ator)
        cur.execute("SELECT * FROM web.AtribuicaoAcesso WHERE AtribuicaoId=?", atribuicao_id)
        rows = linhas_como_dict(cur)
        if not rows:
            raise RecursoAcessoInexistenteError("Atribuicao inexistente")
        registro = rows[0]
        if (registro["Perfil"] == "ADMINISTRADOR" and registro["PessoaId"] is not None
                and cur.execute("SELECT COUNT(*) FROM authlocal.Conta WHERE PessoaId=?", registro["PessoaId"]).fetchval()):
            raise PermissionError("A administracao da conta de emergencia e permanente")
        if registro["Perfil"] == "ADMINISTRADOR":
            hierarquia.exigir_proprietario_no_cursor(cur, ator)
        alvo = atribuicao_de_registro(registro)
        recurso = resolver_escopo_no_cursor(cur, alvo.escopo, historico=True, escrita=True)
        if politica_ator is not None and not avaliar_revogacao(
            politica_ator[0], alvo, recurso, agora=datetime.now(UTC),
        ).permitido:
            raise PermissionError("Revogacao fora da autoridade vigente")
        if registro["RevogadaEm"] is not None:
            raise ValueError("Atribuicao ja revogada")
        cur.execute(
            "UPDATE web.AtribuicaoAcesso SET RevogadaEm=SYSUTCDATETIME() WHERE AtribuicaoId=?",
            atribuicao_id,
        )
        _auditar(cur, ator, "REVOGAR_ACESSO", "web.AtribuicaoAcesso", atribuicao_id,
                 {"RevogadaEm": None}, {"Revogada": True}, correlacao_id, revisao)
    return {"AtribuicaoId": atribuicao_id, "Revisao": revisao}


def grupos_por_claims_verificados(issuer: str, claims: dict) -> tuple[int, tuple[int, ...]]:
    """Somente listas completas de strings de prova verificada; sem overage/fetch.

    Devolve revisao junto com IDs. A leitura de politica rejeita IDs resolvidos
    antes de uma alteracao/revogacao concorrente dos vinculos.
    """
    issuer = texto_exato(issuer, 2048, "issuer")
    valores = {}
    for nome in ("groups", "roles"):
        valor = claims.get(nome)
        if isinstance(valor, (list, tuple)) and all(isinstance(v, str) for v in valor):
            valores[nome] = set(valor)
    # Claims distribuidos/overage nao comprovam a lista completa.
    if claims.get("hasgroups"):
        valores.pop("groups", None)
    distribuidas = claims.get("_claim_names")
    if distribuidas is not None:
        if not isinstance(distribuidas, dict):
            valores.clear()
        else:
            for nome in distribuidas:
                valores.pop(nome, None)
    with leitura_snapshot() as cur:
        revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
        rows = cur.execute(
            "SELECT v.GrupoId,v.Issuer,v.Claim,v.Valor FROM web.VinculoGrupoOidc v "
            "JOIN web.GrupoAcesso g ON g.GrupoId=v.GrupoId "
            "WHERE v.IssuerHash=? AND v.Ativo=1 AND g.Ativo=1", hash_exato(issuer),
        ).fetchall()
        grupos = set()
        for row in rows:
            if row.Issuer != issuer:
                raise ColisaoIdentidadeError("Colisao no emissor do vinculo OIDC")
            if row.Valor in valores.get(row.Claim, set()):
                grupos.add(int(row.GrupoId))
        return revisao, tuple(sorted(grupos))


def carregar_politica(
    pessoa_id: str, grupos_oidc: tuple[int, ...] = (), *, revisao_grupos_oidc: int | None = None,
) -> SnapshotPolitica:
    pessoa_id = _pessoa(pessoa_id)
    if any(type(g) is not int or g <= 0 for g in grupos_oidc):
        raise ValueError("IDs de grupo invalidos")
    with leitura_snapshot() as cur:
        revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
        if grupos_oidc and revisao_grupos_oidc != revisao:
            raise ConflitoPoliticaError("Reavaliar os vinculos OIDC na politica vigente")
        row = cur.execute("SELECT Ativa FROM web.Pessoa WHERE PessoaId=?", pessoa_id).fetchone()
        ativa = bool(row and row.Ativa)
        if not ativa:
            return SnapshotPolitica(revisao, False, [], [])
        grupos = [int(row.GrupoId) for row in cur.execute(
            "SELECT g.GrupoId FROM web.GrupoAcesso g WHERE g.Ativo=1 AND "
            "(EXISTS(SELECT 1 FROM web.MembroGrupo m WHERE m.GrupoId=g.GrupoId AND m.PessoaId=? "
            "AND m.Ativo=1) OR g.GrupoId IN (SELECT CONVERT(INT,value) FROM OPENJSON(?)))",
            pessoa_id, json.dumps(grupos_oidc),
        ).fetchall()]
        cur.execute(
            "SELECT a.AtribuicaoId,a.PessoaId,a.GrupoId,a.Perfil,a.TipoEscopo,"
            "a.AmbienteSigla,a.FonteId,a.CredencialId,a.CriadaEm,a.ValidaAte,a.RevogadaEm,"
            "a.RecursoBancoId,a.PerfisConcediveisJson,a.PodeSubdelegar,a.AmbienteLimite,"
            "a.InvalidadaEm,a.AutoridadeId "
            "FROM web.AtribuicaoAcesso a WHERE a.RevogadaEm IS NULL AND a.InvalidadaEm IS NULL "
            "AND (a.ValidaAte IS NULL OR a.ValidaAte>SYSUTCDATETIME()) "
            "AND (a.PessoaId=? OR a.GrupoId IN (SELECT CONVERT(INT,value) FROM OPENJSON(?))) "
            "ORDER BY a.AtribuicaoId", pessoa_id, json.dumps(grupos),
        )
        atribuicoes = linhas_como_dict(cur)
        for atribuicao in atribuicoes:
            if atribuicao["PessoaId"] is not None:
                atribuicao["PessoaId"] = _pessoa(str(atribuicao["PessoaId"]))
        return SnapshotPolitica(revisao, True, atribuicoes, grupos)


def carregar_politica_no_cursor(
    cur, pessoa_id: str, *, issuer: str | None = None, claims: dict | None = None,
) -> SnapshotPolitica:
    """Resolve regras, grupos locais e prova externa na fotografia do chamador.

    Claims são prova já verificada e ainda válida; ausência significa apenas
    associações locais. Não consulta rede nem aceita grupos do corpo HTTP.
    """
    pessoa_id = _pessoa(pessoa_id)
    revisao = int(cur.execute(
        "SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1",
    ).fetchval())
    pessoa = cur.execute("SELECT Ativa FROM web.Pessoa WHERE PessoaId=?", pessoa_id).fetchone()
    if pessoa is None or not pessoa.Ativa:
        return SnapshotPolitica(revisao, False, [], [])
    externos = set()
    if issuer is not None and claims is not None:
        issuer = texto_exato(issuer, 2048, "issuer")
        valores = {}
        for nome in ("groups", "roles"):
            valor = claims.get(nome)
            if isinstance(valor, (list, tuple)) and all(isinstance(v, str) for v in valor):
                valores[nome] = set(valor)
        if claims.get("hasgroups"):
            valores.pop("groups", None)
        distribuidas = claims.get("_claim_names")
        if distribuidas is not None:
            if not isinstance(distribuidas, dict):
                valores.clear()
            else:
                for nome in distribuidas:
                    valores.pop(nome, None)
        for row in cur.execute(
            "SELECT v.GrupoId,v.Issuer,v.Claim,v.Valor FROM web.VinculoGrupoOidc v "
            "JOIN web.GrupoAcesso g ON g.GrupoId=v.GrupoId "
            "WHERE v.IssuerHash=? AND v.Ativo=1 AND g.Ativo=1", hash_exato(issuer),
        ).fetchall():
            if row.Issuer != issuer:
                raise ColisaoIdentidadeError("Colisao no emissor do vinculo OIDC")
            if row.Valor in valores.get(row.Claim, set()):
                externos.add(int(row.GrupoId))
    grupos = [int(row.GrupoId) for row in cur.execute(
        "SELECT g.GrupoId FROM web.GrupoAcesso g WHERE g.Ativo=1 AND "
        "(EXISTS(SELECT 1 FROM web.MembroGrupo m WHERE m.GrupoId=g.GrupoId AND m.PessoaId=? "
        "AND m.Ativo=1) OR g.GrupoId IN (SELECT CONVERT(INT,value) FROM OPENJSON(?)))",
        pessoa_id, json.dumps(sorted(externos)),
    ).fetchall()]
    cur.execute(
        "SELECT a.AtribuicaoId,a.PessoaId,a.GrupoId,a.Perfil,a.TipoEscopo,"
        "a.AmbienteSigla,a.FonteId,a.CredencialId,a.CriadaEm,a.ValidaAte,a.RevogadaEm,"
            "a.RecursoBancoId,a.PerfisConcediveisJson,a.PodeSubdelegar,a.AmbienteLimite,"
            "a.InvalidadaEm,a.AutoridadeId "
        "FROM web.AtribuicaoAcesso a WHERE a.RevogadaEm IS NULL AND a.InvalidadaEm IS NULL "
        "AND (a.ValidaAte IS NULL OR a.ValidaAte>SYSUTCDATETIME()) "
        "AND (a.PessoaId=? OR a.GrupoId IN (SELECT CONVERT(INT,value) FROM OPENJSON(?))) "
        "ORDER BY a.AtribuicaoId", pessoa_id, json.dumps(grupos),
    )
    atribuicoes = linhas_como_dict(cur)
    for item in atribuicoes:
        if item["PessoaId"] is not None:
            item["PessoaId"] = _pessoa(str(item["PessoaId"]))
    return SnapshotPolitica(revisao, True, atribuicoes, grupos, tuple(sorted(externos)))


def politica_ator_no_cursor(cur, ator):
    """Reavalia identidade e claims verificados na transacao de politica."""
    from .acesso_http import politica_de_snapshot
    from .config import get_settings

    if getattr(ator, "politica", None) is None:
        if get_settings().auth_mode != "dev" or not ator.eh_admin():
            raise PermissionError("Identidade local obrigatoria")
        return None
    pessoa_id = getattr(ator, "pessoa_id", None)
    if pessoa_id is None and ator.sujeito_id.startswith("farol:"):
        pessoa_id = ator.sujeito_id[6:]
    if not pessoa_id:
        raise PermissionError("Identidade local obrigatoria")
    prova_ate = getattr(ator, "grupos_oidc_validos_ate", None)
    prova_valida = prova_ate is not None and prova_ate > datetime.now(UTC)
    snapshot = carregar_politica_no_cursor(
        cur, pessoa_id,
        issuer=getattr(ator, "issuer_oidc", None) if prova_valida else None,
        claims=getattr(ator, "claims_oidc", None) if prova_valida else None,
    )
    politica = politica_de_snapshot(snapshot, permitir_granular=True)
    if not politica.pessoa_ativa:
        raise PermissionError("Pessoa inativa")
    return politica, _pessoa(pessoa_id), snapshot


def _politica_ator_no_cursor(cur, ator):
    from .autorizacao import Acao

    resultado = politica_ator_no_cursor(cur, ator)
    if resultado is None:
        return True, None
    politica, pessoa_id, _ = resultado
    return politica.avaliar(
        Acao.ADMIN_PERMISSOES, Recurso(TipoEscopo.GLOBAL), agora=datetime.now(UTC),
    ).permitido, pessoa_id


def exigir_administrador_permanente_no_cursor(cur, *, issuer: str | None = None) -> None:
    """Preserva a ancora local do ADR-0046 na transacao de politica do chamador.

    A ativacao passa o issuer candidato ja verificado. Nas demais mutacoes,
    a instalacao sem provedor exige a conta local permanente.
    Grupos e concessoes temporarias nao sustentam esta garantia permanente.
    """
    if cur.connection.autocommit:
        raise ValueError("Garantia administrativa exige transacao")
    # Mesmo lock de toda mutacao de ACL; nao deixar duas remocoes concorrentes
    # validarem, separadamente, a outra pessoa como unica ancora.
    politica = cur.execute(
        "SELECT Revisao FROM web.PoliticaAcesso WITH (UPDLOCK,HOLDLOCK) WHERE PoliticaId=1",
    ).fetchone()
    if politica is None:
        raise RuntimeError("Politica de acesso nao preparada")
    if issuer is None:
        estado = cur.execute(
            "SELECT c.RevisaoAtivaId,r.ConfiguracaoJson FROM sso.Configuracao c "
            "LEFT JOIN sso.Revisao r ON r.RevisaoId=c.RevisaoAtivaId "
            "WHERE c.ConfiguracaoId=1",
        ).fetchone()
        if estado is None:
            raise RuntimeError("Configuracao de identidade nao preparada")
        if estado.RevisaoAtivaId is None:
            local = cur.execute(
                "SELECT COUNT(*) FROM authlocal.Conta c JOIN web.Pessoa p ON p.PessoaId=c.PessoaId AND p.Ativa=1 "
                "JOIN authlocal.Instalacao i ON i.Id=1 AND i.ProvisionadaEm IS NOT NULL "
                "JOIN web.AtribuicaoAcesso a ON a.PessoaId=c.PessoaId AND a.Perfil='ADMINISTRADOR' "
                "AND a.TipoEscopo='GLOBAL' AND a.RevogadaEm IS NULL AND a.ValidaAte IS NULL",
            ).fetchval()
            if local:
                return
            raise RuntimeError("Provedor ativo obrigatorio na autorizacao local")
        try:
            issuer = json.loads(estado.ConfiguracaoJson)["issuer"]
        except (TypeError, KeyError, ValueError):
            raise RuntimeError("Emissor ativo indisponivel") from None
    issuer = texto_exato(issuer, 2048, "issuer")
    ancora = cur.execute(
        "SELECT TOP(1) p.PessoaId FROM web.Pessoa p "
        "JOIN web.IdentidadeExterna i ON i.PessoaId=p.PessoaId "
        "JOIN web.AtribuicaoAcesso a ON a.PessoaId=p.PessoaId "
        "WHERE p.Ativa=1 AND i.IssuerHash=? "
        "AND CONVERT(VARBINARY(MAX),i.Issuer)=? "
        "AND a.Perfil='ADMINISTRADOR' AND a.TipoEscopo='GLOBAL' "
        "AND a.GrupoId IS NULL AND a.RevogadaEm IS NULL AND a.ValidaAte IS NULL",
        hash_exato(issuer), issuer.encode("utf-16-le"),
    ).fetchone()
    if ancora is None:
        raise UltimoAdministradorError(
            "Mantenha uma pessoa ativa com acesso direto de administrador global, "
            "sem expiracao, no provedor de login antes de concluir esta alteracao",
        )


class UltimoAdministradorError(RuntimeError):
    """A mudanca deixaria o provedor sem administrador global permanente."""


def revogar_vinculo_oidc(
    vinculo_id: int, *, ator: Usuario, revisao_esperada: int,
    correlacao_id: str | None = None,
) -> dict:
    with _mutacao(revisao_esperada, ator=ator) as (cur, revisao):
        row = cur.execute(
            "SELECT Ativo,GrupoId FROM web.VinculoGrupoOidc WHERE VinculoId=?", vinculo_id,
        ).fetchone()
        if row is None:
            raise RecursoAcessoInexistenteError("Vinculo inexistente")
        hierarquia.exigir_gestao_grupo_no_cursor(cur, ator, int(row.GrupoId))
        cur.execute("UPDATE web.VinculoGrupoOidc SET Ativo=0 WHERE VinculoId=?", vinculo_id)
        _auditar(cur, ator, "REVOGAR_VINCULO_OIDC", "web.VinculoGrupoOidc", vinculo_id,
                 {"Ativo": bool(row.Ativo)}, {"Ativo": False}, correlacao_id, revisao)
    return {"VinculoId": vinculo_id, "Revisao": revisao}
