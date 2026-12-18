"""Persistencia OIDC preparatoria (ADR-0045); nao instala rotas nem ativa login.

O chamador servidor valida OIDC antes de registrar prova/emitir sessao. State e
contexto de conclusao sao consumiveis uma vez; nenhum ID token e persistido.
Segredos usam uma chave Fernet obrigatoria, distinta da chave de fontes.
Ordem dos locks: PoliticaAcesso (quando necessaria), Configuracao, Transacao/Prova.
"""
from __future__ import annotations

import json
import re
import secrets
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from cryptography.fernet import Fernet, InvalidToken

from . import auditoria
from .acesso_repositorio import exigir_administrador_permanente_no_cursor
from .db import cursor, transacao
from .identidade import Usuario
from .identidade_repositorio import (
    ColisaoIdentidadeError,
    hash_exato,
    registrar_identidade_verificada_no_cursor,
    texto_exato,
)

Finalidade = Literal["LOGIN", "TESTE"]


class VersaoOidcDivergente(RuntimeError):
    """A configuracao ou politica mudou; o cliente precisa renovar a leitura."""


class TransicaoOidcOcupada(RuntimeError):
    """Ativacao inicial exige que execucoes e coletores antigos terminem."""


class FluxoOidcInvalido(RuntimeError):
    """Transacao/prova ausente, vencida, consumida ou sem vinculo valido."""


class MaterialOidcInvalido(RuntimeError):
    """Material cifrado nao pode ser autenticado com a chave da instalacao."""


@dataclass(frozen=True)
class ConfiguracaoOidc:
    nome: str
    issuer: str
    client_id: str
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    metodo_autenticacao: str = "client_secret_post"
    algoritmos: tuple[str, ...] = ("RS256",)

    def __post_init__(self):
        texto_exato(self.nome, 128, "nome")
        texto_exato(self.issuer, 2048, "issuer")
        texto_exato(self.client_id, 512, "client_id")
        try:
            url = urlsplit(self.issuer)
            porta = url.port
        except ValueError as exc:
            raise ValueError("Issuer OIDC invalido") from exc
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.password is not None or url.query or url.fragment
                or self.issuer != self.issuer.strip() or "\\" in self.issuer
                or any(ord(c) < 33 for c in self.issuer) or porta == 0):
            raise ValueError("Issuer OIDC exige URL HTTPS sem credenciais, query ou fragmento")
        if self.metodo_autenticacao not in {"client_secret_basic", "client_secret_post"}:
            raise ValueError("Metodo de autenticacao OIDC nao suportado")
        if self.algoritmos != ("RS256",):
            raise ValueError("O perfil inicial aceita somente RS256")
        if (not isinstance(self.scopes, tuple) or "openid" not in self.scopes or len(self.scopes) > 20
                or any(not isinstance(s, str) or not re.fullmatch(r"[\x21\x23-\x5B\x5D-\x7E]{1,128}", s)
                       for s in self.scopes) or len(set(self.scopes)) != len(self.scopes)):
            raise ValueError("Scopes OIDC invalidos")


@dataclass(frozen=True)
class MaterialLogin:
    revisao_id: int
    configuracao: ConfiguracaoOidc
    segredo: str = field(repr=False)


@dataclass(frozen=True)
class InicioOidc:
    transacao_id: str
    revisao_id: int
    finalidade: Finalidade
    valida_ate: datetime
    state: str = field(repr=False)
    nonce: str = field(repr=False)
    code_verifier: str = field(repr=False)


@dataclass(frozen=True)
class ContextoConsumido:
    transacao_id: str
    revisao_id: int
    finalidade: Finalidade
    valida_ate: datetime
    comprovante: str = field(repr=False)
    nonce: str = field(repr=False)
    code_verifier: str = field(repr=False)


@dataclass(frozen=True)
class SessaoEmitida:
    valida_ate: datetime
    token: str = field(repr=False)
    csrf: str = field(repr=False)


def gerar_token() -> str:
    return secrets.token_urlsafe(32)


def _hash_token(token: str) -> bytes:
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise FluxoOidcInvalido("Vinculo de login invalido")
    return sha256(token.encode("ascii")).digest()


def _json(valor: Any) -> str:
    return json.dumps(valor, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _fernet(chave: bytes | str) -> Fernet:
    if not chave:
        raise ValueError("Chave OIDC obrigatoria")
    return Fernet(chave)


def _cifrar(valor: dict, chave: bytes | str, contexto: str) -> bytes:
    return _fernet(chave).encrypt(_json({"contexto": contexto, "valor": valor}).encode())


def _decifrar(blob: bytes, chave: bytes | str, contexto: str) -> dict:
    cifra = _fernet(chave)
    try:
        dados = json.loads(cifra.decrypt(bytes(blob)))
        if dados["contexto"] != contexto or not isinstance(dados["valor"], dict):
            raise ValueError("Contexto de cifra divergente")
        return dados["valor"]
    except (InvalidToken, ValueError, KeyError, TypeError) as exc:
        raise MaterialOidcInvalido("Material OIDC indisponivel") from exc


def _config_json(config: ConfiguracaoOidc) -> str:
    return _json(asdict(config))


def _config_de_json(valor: str) -> ConfiguracaoOidc:
    dados = json.loads(valor)
    dados["scopes"] = tuple(dados["scopes"])
    dados["algoritmos"] = tuple(dados["algoritmos"])
    return ConfiguracaoOidc(**dados)


def _origem_cadastro(autor: str) -> str:
    return "OPERACAO" if autor.startswith(("operacao:", "operacional:")) else "PAINEL"


def _utc(valor: datetime) -> datetime:
    if not isinstance(valor, datetime) or valor.tzinfo is None or valor.utcoffset() is None:
        raise ValueError("Prazo exige datetime com fuso horario")
    return valor.astimezone(UTC)


def _sql_data(valor: datetime) -> datetime:
    return _utc(valor).replace(tzinfo=None)


def _data_db(valor: datetime) -> datetime:
    return valor.replace(tzinfo=UTC) if valor.tzinfo is None else valor.astimezone(UTC)


def _agora(cur) -> datetime:
    return _data_db(cur.execute("SELECT SYSUTCDATETIME()").fetchval())


def _config_locked(cur):
    row = cur.execute(
        "SELECT Versao, RevisaoAtivaId, RevisaoCandidataId, GeracaoAtiva FROM sso.Configuracao "
        "WITH (UPDLOCK, HOLDLOCK) WHERE ConfiguracaoId=1",
    ).fetchone()
    if row is None:
        raise RuntimeError("Armazenamento OIDC nao preparado")
    return row


def _politica_locked(cur, esperada: int) -> None:
    row = cur.execute(
        "SELECT Revisao FROM web.PoliticaAcesso WITH (UPDLOCK, HOLDLOCK) WHERE PoliticaId=1",
    ).fetchone()
    if row is None or row.Revisao != esperada:
        raise VersaoOidcDivergente("Politica de acesso alterada; refaca o teste")


def _auditar(cur, autor: Usuario, acao: str, entidade: str, ident: str, depois: dict) -> None:
    texto_exato(autor.sujeito_id, 100, "autor")
    auditoria.registrar(autor, acao, entidade, ident, None, depois, None, cur=cur)


def ler_configuracao() -> dict:
    """Projecao administrativa; nao seleciona nenhum material cifrado."""
    with cursor() as cur:
        estado = cur.execute(
            "SELECT Versao, RevisaoAtivaId, RevisaoCandidataId, GeracaoAtiva FROM sso.Configuracao WHERE ConfiguracaoId=1",
        ).fetchone()
        if estado is None:
            raise RuntimeError("Armazenamento OIDC nao preparado")
        rows = cur.execute(
            "SELECT RevisaoId, ConfiguracaoJson, CriadaEm, CriadaPor FROM sso.Revisao "
            "WHERE RevisaoId IN (?,?)", estado.RevisaoAtivaId, estado.RevisaoCandidataId,
        ).fetchall()
        revisoes = {r.RevisaoId: {"revisao_id": r.RevisaoId,
                    "configuracao": asdict(_config_de_json(r.ConfiguracaoJson)),
                    "criada_em": _data_db(r.CriadaEm), "criada_por": r.CriadaPor,
                    "origem_cadastro": _origem_cadastro(r.CriadaPor),
                    "segredo_cadastrado": True} for r in rows}
        return {"versao": estado.Versao, "ativa": revisoes.get(estado.RevisaoAtivaId),
                "candidata": revisoes.get(estado.RevisaoCandidataId)}


def criar_revisao(
    configuracao: ConfiguracaoOidc, segredo: str, *, chave: bytes | str,
    versao_esperada: int, autor: Usuario,
    revisao_acl: int | None = None, validar_autor: Callable[[Any, Usuario], None] | None = None,
) -> dict:
    """Cria novo rascunho imutavel; CAS/auditoria nunca modificam a revisao ativa."""
    texto_exato(segredo, 8192, "segredo")
    texto_exato(autor.sujeito_id, 100, "autor")
    config = _config_json(configuracao)
    contexto = "config:" + sha256(config.encode()).hexdigest()
    blob = _cifrar({"segredo": segredo}, chave, contexto)
    with transacao() as cur:
        if validar_autor is not None:
            _politica_locked(cur, revisao_acl)
            validar_autor(cur, autor)
        estado = _config_locked(cur)
        if estado.Versao != versao_esperada:
            raise VersaoOidcDivergente("Configuracao alterada; renove a leitura")
        row = cur.execute(
            "INSERT INTO sso.Revisao(ConfiguracaoJson,SegredoCifrado,CriadaPor) "
            "OUTPUT INSERTED.RevisaoId VALUES(?,?,?)", config, blob, autor.sujeito_id,
        ).fetchone()
        revisao = row.RevisaoId
        cur.execute(
            "UPDATE sso.Configuracao SET RevisaoCandidataId=?,Versao=Versao+1,"
            "AtualizadaEm=SYSUTCDATETIME() WHERE ConfiguracaoId=1", revisao,
        )
        _auditar(cur, autor, "SSO_CRIAR_REVISAO", "sso.Revisao", str(revisao),
                 {"revisao": revisao, "issuer": configuracao.issuer, "nome": configuracao.nome})
        return {"revisao_id": revisao, "versao": estado.Versao + 1}


def obter_material_login(revisao_id: int, *, chave: bytes | str) -> MaterialLogin:
    """Somente servidor OIDC. Nunca retornar este objeto em API administrativa."""
    with cursor() as cur:
        row = cur.execute(
            "SELECT ConfiguracaoJson, SegredoCifrado FROM sso.Revisao WHERE RevisaoId=?", revisao_id,
        ).fetchone()
        if row is None:
            raise FluxoOidcInvalido("Revisao de login indisponivel")
        contexto = "config:" + sha256(row.ConfiguracaoJson.encode()).hexdigest()
        segredo = _decifrar(row.SegredoCifrado, chave, contexto)["segredo"]
        return MaterialLogin(revisao_id, _config_de_json(row.ConfiguracaoJson), segredo)


def _revisao_vigente(estado, row) -> None:
    if row.Finalidade == "LOGIN":
        valido = estado.RevisaoAtivaId == row.RevisaoId and estado.GeracaoAtiva == row.GeracaoAtiva
    else:
        valido = (estado.RevisaoCandidataId == row.RevisaoId
                  and estado.Versao == row.VersaoConfiguracao)
    if not valido:
        raise FluxoOidcInvalido("Configuracao do fluxo foi alterada")


def criar_transacao(
    revisao_id: int, vinculo: str, *, chave: bytes | str, finalidade: Finalidade = "LOGIN",
    iniciador_sujeito_id: str | None = None, vinculo_iniciador: str | None = None, ttl_segundos: int = 600,
) -> InicioOidc:
    if finalidade not in {"LOGIN", "TESTE"} or not 30 <= ttl_segundos <= 600:
        raise ValueError("Finalidade ou prazo OIDC invalido")
    if finalidade == "TESTE":
        texto_exato(iniciador_sujeito_id, 100, "iniciador")
        iniciador_hash = _hash_token(vinculo_iniciador)
    elif iniciador_sujeito_id is not None or vinculo_iniciador is not None:
        raise ValueError("Login comum nao recebe iniciador de teste")
    else:
        iniciador_hash = None
    vinculo_hash = _hash_token(vinculo)
    tid, state, nonce, verifier = str(uuid4()), gerar_token(), gerar_token(), secrets.token_urlsafe(64)
    blob = _cifrar({"nonce": nonce, "code_verifier": verifier}, chave, "transacao:" + tid)
    with transacao() as cur:
        estado = _config_locked(cur)
        alvo = estado.RevisaoAtivaId if finalidade == "LOGIN" else estado.RevisaoCandidataId
        if alvo is None or alvo != revisao_id:
            raise FluxoOidcInvalido("Revisao de login indisponivel")
        agora = _agora(cur)
        prazo = agora + timedelta(seconds=ttl_segundos)
        cur.execute(
            "INSERT INTO sso.Transacao(TransacaoId,StateHash,VinculoHash,RevisaoId,VersaoConfiguracao,"
            "GeracaoAtiva,Finalidade,IniciadorSujeitoId,IniciadorVinculoHash,DadosCifrados,CriadaEm,ValidaAte) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", tid, _hash_token(state), vinculo_hash, revisao_id,
            estado.Versao, estado.GeracaoAtiva, finalidade, iniciador_sujeito_id, iniciador_hash, blob,
            _sql_data(agora), _sql_data(prazo),
        )
    return InicioOidc(tid, revisao_id, finalidade, prazo, state, nonce, verifier)


def consumir_transacao(
    state: str, vinculo: str, *, finalidade: Finalidade, chave: bytes | str,
) -> ContextoConsumido:
    """Confirma o consumo antes do retorno: trocar codigo somente DEPOIS desta chamada."""
    state_hash, vinculo_hash = _hash_token(state), _hash_token(vinculo)
    comprovante = gerar_token()
    with transacao() as cur:
        estado = _config_locked(cur)
        row = cur.execute(
            "SELECT * FROM sso.Transacao WITH (UPDLOCK,HOLDLOCK) WHERE StateHash=? AND VinculoHash=?",
            state_hash, vinculo_hash,
        ).fetchone()
        if (row is None or row.Finalidade != finalidade or row.ConsumidaEm is not None
                or _data_db(row.ValidaAte) <= _agora(cur)):
            raise FluxoOidcInvalido("Transacao de login indisponivel")
        _revisao_vigente(estado, row)
        tid = str(UUID(str(row.TransacaoId)))
        dados = _decifrar(row.DadosCifrados, chave, "transacao:" + tid)
        cur.execute(
            "UPDATE sso.Transacao SET ConsumidaEm=SYSUTCDATETIME(),ConclusaoHash=? WHERE TransacaoId=?",
            _hash_token(comprovante), tid,
        )
        resultado = ContextoConsumido(tid, row.RevisaoId, row.Finalidade, _data_db(row.ValidaAte),
                                      comprovante, dados["nonce"], dados["code_verifier"])
    return resultado


def _resolver_conclusao(cur, contexto: ContextoConsumido, finalidade: Finalidade):
    estado = _config_locked(cur)
    row = cur.execute(
        "SELECT * FROM sso.Transacao WITH(UPDLOCK,HOLDLOCK) WHERE TransacaoId=?",
        str(UUID(contexto.transacao_id)),
    ).fetchone()
    if (row is None or row.Finalidade != finalidade or row.ConsumidaEm is None or row.ConcluidaEm is not None
            or _data_db(row.ValidaAte) <= _agora(cur)
            or not compare_digest(bytes(row.ConclusaoHash), _hash_token(contexto.comprovante))):
        raise FluxoOidcInvalido("Conclusao de login indisponivel")
    _revisao_vigente(estado, row)
    return row


def _claims_grupos(claims: dict) -> dict:
    if not isinstance(claims, dict):
        raise ValueError("Claims verificados invalidos")
    resultado = {}
    for campo in ("groups", "roles"):
        if campo not in claims:
            continue
        valores = claims[campo]
        if not isinstance(valores, list) or len(valores) > 2000:
            raise ValueError("Claim de grupo invalido")
        for valor in valores:
            texto_exato(valor, 512, "grupo")
        resultado[campo] = sorted(set(valores))
    if claims.get("hasgroups"):
        resultado.pop("groups", None)
    distribuidas = claims.get("_claim_names")
    if distribuidas is not None:
        if not isinstance(distribuidas, dict):
            resultado.clear()
        else:
            for campo in distribuidas:
                resultado.pop(campo, None)
    if len(_json(resultado).encode()) > 65536:
        raise ValueError("Claims de grupos excedem o limite")
    return resultado


def _identidade(cur, issuer: str, subject: str):
    texto_exato(issuer, 2048, "issuer")
    texto_exato(subject, 255, "subject")
    row = cur.execute(
        "SELECT i.IdentidadeId,i.PessoaId,i.Issuer,i.Subject,p.Ativa,p.Rotulo "
        "FROM web.IdentidadeExterna i JOIN web.Pessoa p ON p.PessoaId=i.PessoaId "
        "WHERE i.IssuerHash=? AND i.SubjectHash=?", hash_exato(issuer), hash_exato(subject),
    ).fetchone()
    if row is not None and (row.Issuer != issuer or row.Subject != subject):
        raise ColisaoIdentidadeError("Colisao na chave de identidade externa")
    return row


def _issuer_da_revisao(cur, revisao_id: int, issuer: str) -> None:
    valor = cur.execute("SELECT ConfiguracaoJson FROM sso.Revisao WHERE RevisaoId=?", revisao_id).fetchval()
    if valor is None or _config_de_json(valor).issuer != issuer:
        raise FluxoOidcInvalido("Issuer da prova difere da revisao")


def registrar_prova_teste(
    contexto: ContextoConsumido, *, issuer: str, subject: str, claims: dict,
    expira_prova_oidc: datetime, revisao_acl: int, chave: bytes | str, rotulo: str | None = None,
) -> dict:
    """Recebe identidade criptograficamente verificada; TESTE nao faz JIT nem cria sessao."""
    expira = _utc(expira_prova_oidc)
    grupos = _claims_grupos(claims)
    if rotulo is not None:
        texto_exato(rotulo, 256, "rotulo")
    prova_id = str(uuid4())
    with transacao() as cur:
        _politica_locked(cur, revisao_acl)
        tx = _resolver_conclusao(cur, contexto, "TESTE")
        _issuer_da_revisao(cur, tx.RevisaoId, issuer)
        pessoa = _identidade(cur, issuer, subject)
        agora = _agora(cur)
        prazo = min(expira, _data_db(tx.ValidaAte), agora + timedelta(minutes=10))
        if prazo <= agora:
            raise FluxoOidcInvalido("Prova OIDC vencida")
        pessoa_id = str(UUID(str(pessoa.PessoaId))) if pessoa is not None else None
        blob = _cifrar({"issuer": issuer, "subject": subject, "claims": grupos, "rotulo": rotulo}, chave, "prova:" + prova_id)
        cur.execute(
            "INSERT INTO sso.ProvaTeste(ProvaId,TransacaoId,RevisaoPolitica,PessoaId,IdentidadeCifrada,"
            "CriadaEm,ValidaAte) VALUES(?,?,?,?,?,?,?)", prova_id, tx.TransacaoId, revisao_acl,
            pessoa_id, blob, _sql_data(agora), _sql_data(prazo),
        )
        cur.execute("UPDATE sso.Transacao SET ConcluidaEm=SYSUTCDATETIME() WHERE TransacaoId=?", tx.TransacaoId)
        return {"prova_id": prova_id, "pessoa_id": pessoa_id, "revisao_id": tx.RevisaoId,
                "revisao_acl": revisao_acl, "valida_ate": prazo}


def _bloquear_transicao_execucao(cur) -> None:
    resultado = cur.execute(
        "DECLARE @r INT; EXEC @r=sys.sp_getapplock @Resource=N'farol:ativacao-identidade',"
        "@LockMode='Exclusive',@LockOwner='Transaction',@LockTimeout=5000; SELECT @r",
    ).fetchval()
    if resultado is None or resultado < 0:
        raise TransicaoOidcOcupada("Ha uma transicao ou inicio de trabalho em andamento")
    # Schema 3 nao possui transicao de autorizacao permissiva.


def verificar_transicao_execucao() -> None:
    """Preflight sem escrita com os mesmos grants/guard da ativacao definitiva.

    O lock e liberado ao retornar. O resultado orienta o operador; nao reserva
    a instalacao nem substitui a revalidacao transacional de ativar_revisao.
    """
    with transacao() as cur:
        _bloquear_transicao_execucao(cur)


def ativar_revisao(
    revisao_id: int, *, versao_esperada: int, revisao_acl: int, prova_id: str,
    autor: Usuario, vinculo_iniciador: str, chave: bytes | str,
    validar_administradores: Callable[[Any, Usuario, dict], bool | None],
) -> dict:
    """CAS de ativacao; callback verifica administrador atual E candidato no mesmo cursor.

    O callback e codigo servidor, nao booleano da requisicao. Deve levantar erro
    se iniciador/sessao ou candidato nao possuem administracao local vigente.
    Retorno True indica concessao explicita ao candidato feita pelo callback;
    a revisao ACL avanca no mesmo commit, apos todas as verificacoes.
    """
    vinculo_hash = _hash_token(vinculo_iniciador)
    with transacao() as cur:
        _bloquear_transicao_execucao(cur)
        _politica_locked(cur, revisao_acl)
        estado = _config_locked(cur)
        if estado.Versao != versao_esperada or estado.RevisaoCandidataId != revisao_id:
            raise VersaoOidcDivergente("Configuracao alterada; refaca o teste")
        prova = cur.execute(
            "SELECT p.*,t.RevisaoId,t.VersaoConfiguracao,t.IniciadorSujeitoId,t.IniciadorVinculoHash "
            "FROM sso.ProvaTeste p WITH(UPDLOCK,HOLDLOCK) JOIN sso.Transacao t ON t.TransacaoId=p.TransacaoId "
            "WHERE p.ProvaId=? AND t.Finalidade='TESTE' AND t.ConcluidaEm IS NOT NULL",
            str(UUID(prova_id)),
        ).fetchone()
        if (prova is None or prova.UtilizadaEm is not None or _data_db(prova.ValidaAte) <= _agora(cur)
                or prova.RevisaoId != revisao_id or prova.VersaoConfiguracao != versao_esperada
                or prova.RevisaoPolitica != revisao_acl or prova.IniciadorSujeitoId != autor.sujeito_id
                or not compare_digest(bytes(prova.IniciadorVinculoHash), vinculo_hash)):
            raise FluxoOidcInvalido("Prova de ativacao indisponivel")
        candidato = _decifrar(prova.IdentidadeCifrada, chave, "prova:" + str(UUID(prova_id)))
        _issuer_da_revisao(cur, revisao_id, candidato["issuer"])
        identidade = _identidade(cur, candidato["issuer"], candidato["subject"])
        if identidade is None:
            # O teste nao faz JIT. Aqui a prova ja foi validada e o cadastro
            # participa da mesma transacao do autorizador: sem ADMIN aplicavel,
            # o rollback remove pessoa, identidade, auditoria e ativacao.
            registrar_identidade_verificada_no_cursor(
                cur, candidato["issuer"], candidato["subject"], candidato.get("rotulo"),
            )
            identidade = _identidade(cur, candidato["issuer"], candidato["subject"])
        if identidade is None or not identidade.Ativa:
            raise FluxoOidcInvalido("Identidade candidata sem cadastro ativo")
        candidato["pessoa_id"] = str(UUID(str(identidade.PessoaId)))
        candidato["revisao_acl"] = revisao_acl
        candidato["valida_ate"] = _data_db(prova.ValidaAte)
        concessao_local = validar_administradores(cur, autor, candidato) is True
        exigir_administrador_permanente_no_cursor(cur, issuer=candidato["issuer"])
        _politica_locked(cur, revisao_acl)
        if _data_db(prova.ValidaAte) <= _agora(cur):
            raise FluxoOidcInvalido("Prova OIDC vencida")
        if concessao_local:
            cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1,AtualizadaEm=SYSUTCDATETIME() WHERE PoliticaId=1")
        cur.execute(
            "UPDATE sso.Configuracao SET RevisaoAtivaId=?,Versao=Versao+1,GeracaoAtiva=GeracaoAtiva+1,AtualizadaEm=SYSUTCDATETIME() "
            "WHERE ConfiguracaoId=1", revisao_id,
        )
        cur.execute("UPDATE sso.ProvaTeste SET UtilizadaEm=SYSUTCDATETIME() WHERE ProvaId=?", prova.ProvaId)
        cur.execute("UPDATE authlocal.Sessao SET RevogadaEm=SYSUTCDATETIME() WHERE RevogadaEm IS NULL")
        _auditar(cur, autor, "SSO_ATIVAR_REVISAO", "sso.Configuracao", "1",
                 {"revisao_anterior": estado.RevisaoAtivaId, "revisao": revisao_id,
                  "revisao_acl": revisao_acl, "prova_id": str(UUID(prova_id))})
        return {"revisao_id": revisao_id, "versao": estado.Versao + 1}


def emitir_sessao(
    contexto: ContextoConsumido, *, issuer: str, subject: str, claims: dict,
    expira_prova_oidc: datetime, chave: bytes | str,
) -> SessaoEmitida:
    """LOGIN consumido + identidade verificada previamente registrada, sem grants."""
    expira = _utc(expira_prova_oidc)
    grupos = _claims_grupos(claims)
    token, csrf = gerar_token(), gerar_token()
    with transacao() as cur:
        tx = _resolver_conclusao(cur, contexto, "LOGIN")
        _issuer_da_revisao(cur, tx.RevisaoId, issuer)
        identidade = _identidade(cur, issuer, subject)
        if identidade is None or not identidade.Ativa:
            raise FluxoOidcInvalido("Identidade de login indisponivel")
        agora = _agora(cur)
        prazo = min(expira, agora + timedelta(hours=8))
        if prazo <= agora:
            raise FluxoOidcInvalido("Prova OIDC vencida")
        token_hash = _hash_token(token)
        blob = _cifrar(grupos, chave, "sessao:" + token_hash.hex())
        cur.execute(
            "INSERT INTO sso.Sessao(SessaoHash,CsrfHash,TransacaoId,RevisaoId,GeracaoAtiva,PessoaId,IdentidadeId,"
            "ClaimsCifrados,CriadaEm,ValidaAte) VALUES(?,?,?,?,?,?,?,?,?,?)", token_hash, _hash_token(csrf),
            tx.TransacaoId, tx.RevisaoId, tx.GeracaoAtiva, identidade.PessoaId, identidade.IdentidadeId, blob,
            _sql_data(agora), _sql_data(prazo),
        )
        cur.execute("UPDATE sso.Transacao SET ConcluidaEm=SYSUTCDATETIME() WHERE TransacaoId=?", tx.TransacaoId)
    return SessaoEmitida(prazo, token, csrf)


def obter_sessao(token: str, *, chave: bytes | str, csrf: str | None = None) -> dict | None:
    """Autenticacao por leitura atual; pode compartilhar snapshot com a politica."""
    with cursor() as cur:
        return obter_sessao_no_cursor(cur, token, chave=chave, csrf=csrf)


def obter_sessao_no_cursor(cur, token: str, *, chave: bytes | str, csrf: str | None = None) -> dict | None:
    """Nao abre transacao; ativacao usa este contrato sob seus locks de CAS."""
    try:
        token_hash = _hash_token(token)
        csrf_hash = _hash_token(csrf) if csrf is not None else None
    except FluxoOidcInvalido:
        return None
    row = cur.execute(
        "SELECT s.SessaoHash,s.CsrfHash,s.RevisaoId,s.GeracaoAtiva,s.PessoaId,s.ClaimsCifrados,s.ValidaAte,"
        "i.Issuer,i.Subject,p.Rotulo FROM sso.Sessao s "
        "JOIN sso.Configuracao c ON c.ConfiguracaoId=1 AND c.RevisaoAtivaId=s.RevisaoId AND c.GeracaoAtiva=s.GeracaoAtiva "
        "JOIN web.Pessoa p ON p.PessoaId=s.PessoaId AND p.Ativa=1 "
        "JOIN web.IdentidadeExterna i ON i.IdentidadeId=s.IdentidadeId AND i.PessoaId=s.PessoaId "
        "WHERE s.SessaoHash=? AND s.RevogadaEm IS NULL AND s.ValidaAte>SYSUTCDATETIME()", token_hash,
    ).fetchone()
    if row is None or (csrf_hash is not None and not compare_digest(bytes(row.CsrfHash), csrf_hash)):
        return None
    claims = _decifrar(row.ClaimsCifrados, chave, "sessao:" + token_hash.hex())
    return {"pessoa_id": str(UUID(str(row.PessoaId))), "rotulo": row.Rotulo,
            "issuer": row.Issuer, "subject": row.Subject, "claims": claims,
            "revisao_id": row.RevisaoId, "geracao_oidc": row.GeracaoAtiva, "valida_ate": _data_db(row.ValidaAte)}


def ultima_prova_teste(autor: Usuario, vinculo_iniciador: str, *, chave: bytes | str | None = None) -> dict | None:
    """Uso servidor; projecao HTTP deve omitir o identificador da prova."""
    vinculo_hash = _hash_token(vinculo_iniciador)
    with cursor() as cur:
        row = cur.execute(
            "SELECT TOP(1) p.ProvaId,p.PessoaId,p.RevisaoPolitica,p.ValidaAte,p.IdentidadeCifrada,t.RevisaoId "
            "FROM sso.ProvaTeste p JOIN sso.Transacao t ON t.TransacaoId=p.TransacaoId "
            "JOIN sso.Configuracao c ON c.ConfiguracaoId=1 AND c.RevisaoCandidataId=t.RevisaoId "
            "AND c.Versao=t.VersaoConfiguracao "
            "WHERE t.IniciadorSujeitoId=? AND t.IniciadorVinculoHash=? "
            "AND t.Finalidade='TESTE' AND t.ConcluidaEm IS NOT NULL "
            "AND p.UtilizadaEm IS NULL AND p.ValidaAte>SYSUTCDATETIME() "
            "ORDER BY p.CriadaEm DESC,p.ProvaId", autor.sujeito_id, vinculo_hash,
        ).fetchone()
        if row is None:
            return None
        conta = {}
        if chave is not None:
            identidade = _decifrar(row.IdentidadeCifrada, chave, "prova:" + str(UUID(str(row.ProvaId))))
            conta = {"conta_rotulo": identidade.get("rotulo"), "conta_emissor": identidade["issuer"],
                     "conta_subject": identidade["subject"]}
        return {**conta, "prova_id": str(UUID(str(row.ProvaId))),
                "pessoa_id": str(UUID(str(row.PessoaId))) if row.PessoaId is not None else None,
                "revisao_id": row.RevisaoId, "revisao_acl": row.RevisaoPolitica,
                "valida_ate": _data_db(row.ValidaAte)}


def revogar_sessao(token: str) -> None:
    """Logout local idempotente; nao renova cookie nem restaura provas antigas."""
    try:
        token_hash = _hash_token(token)
    except FluxoOidcInvalido:
        return
    with transacao() as cur:
        cur.execute(
            "UPDATE sso.Sessao SET RevogadaEm=SYSUTCDATETIME() WHERE SessaoHash=? AND RevogadaEm IS NULL",
            token_hash,
        )
