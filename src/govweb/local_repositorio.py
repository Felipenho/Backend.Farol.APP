"""Administrador de instalacao/emergencia: MFA obrigatorio, sem recuperacao.

O limite e o consumo de desafios sao confirmados antes de verificar segredos.
Uma falha nao desfaz tentativas nem torna um desafio reutilizavel. Senhas,
tokens e segredos MFA nunca sao incluidos na auditoria.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from hmac import compare_digest
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from cryptography.fernet import Fernet

from . import auditoria
from . import local_crypto as crypto
from .config import get_settings
from .db import cursor, transacao
from .identidade import Usuario
from .oidc_repositorio import (
    FluxoOidcInvalido,
    _agora,
    _bloquear_transicao_execucao,
    _cifrar,
    _config_de_json,
    _data_db,
    _decifrar,
    _hash_token,
    _sql_data,
    gerar_token,
)

DURACAO_CONTINGENCIA_MIN = 15
DURACAO_INATIVIDADE_MIN = 30
DURACAO_ABSOLUTA_HORAS = 8
DURACAO_MFA_RECENTE_MIN = 5
DURACAO_DESAFIO_MIN = 5


class AcessoLocalInvalido(ValueError):
    """Resposta uniforme; nao revela qual fator falhou."""


class LimiteLocalExcedido(RuntimeError):
    """Orcamento global persistido, sem bloqueio permanente."""


def chave_local() -> str:
    config = get_settings()
    chave = config.local_auth_key.get_secret_value()
    if config.auth_mode != "oidc" or not chave:
        raise AcessoLocalInvalido("Acesso local indisponivel")
    Fernet(chave)
    chaves_fontes = {config.cred_key, *(parte.strip() for parte in config.cred_key.split(",") if parte.strip())}
    if chave in {config.sso_key.get_secret_value(), config.bff_key.get_secret_value(), *chaves_fontes}:
        raise AcessoLocalInvalido("A chave local deve ser exclusiva")
    return chave


def _auditar(cur, acao: str, *, pessoa_id: str | None = None, dados: dict | None = None):
    autor = Usuario("Administrador local" if pessoa_id else "Acesso local",
                    "ADMIN" if pessoa_id else "VIEWER",
                    "farol:" + pessoa_id if pessoa_id else "instalacao:local")
    auditoria.registrar(autor, acao, "authlocal.Conta", "1", None, dados, None, cur=cur)


def _limitar() -> None:
    # Admissao antes de Argon2/MFA, compartilhada por replicas e reinicios.
    # Dez etapas a cada cinco minutos; sem prolongar janela por nova tentativa.
    excedido = False
    with transacao() as cur:
        row = cur.execute(
            "SELECT Tentativas,JanelaEm FROM authlocal.Limitador WITH(UPDLOCK,HOLDLOCK) WHERE Id=1",
        ).fetchone()
        if row is None:
            raise AcessoLocalInvalido("Acesso local indisponivel")
        agora = _agora(cur)
        if _data_db(row.JanelaEm) + timedelta(minutes=5) <= agora:
            cur.execute("UPDATE authlocal.Limitador SET Tentativas=1,JanelaEm=? WHERE Id=1", _sql_data(agora))
        elif row.Tentativas >= 10:
            if row.Tentativas == 10:
                cur.execute("UPDATE authlocal.Limitador SET Tentativas=11 WHERE Id=1")
                _auditar(cur, "LOCAL_LIMITE_ATINGIDO")
            excedido = True
        else:
            cur.execute("UPDATE authlocal.Limitador SET Tentativas=Tentativas+1 WHERE Id=1")
    if excedido:
        raise LimiteLocalExcedido("Aguarde antes de tentar novamente")


def _provedor_publico(configuracao_json: str | None) -> str:
    """Somente marca da revisao ativa; nao expor configuracao ou alterar o login."""
    try:
        configuracao = _config_de_json(configuracao_json)
        issuer = urlsplit(configuracao.issuer)
        if (issuer.hostname in {"login.microsoftonline.com", "login.microsoftonline.us", "login.chinacloudapi.cn"}
                and issuer.port in {None, 443}):
            return "microsoft"
    except (ValueError, TypeError, KeyError):
        pass
    return "oidc"


def estado() -> dict:
    indisponivel = {"disponivel": False, "configurado": False, "sso_ativo": False, "provedor": "oidc"}
    if not get_settings().local_auth_key.get_secret_value():
        return indisponivel
    try:
        chave_local()
    except (ValueError, TypeError):
        return indisponivel
    with cursor() as cur:
        row = cur.execute("SELECT ProvisionadaEm FROM authlocal.Instalacao WHERE Id=1").fetchone()
        ativo = cur.execute(
            "SELECT c.RevisaoAtivaId,r.ConfiguracaoJson FROM sso.Configuracao c "
            "LEFT JOIN sso.Revisao r ON r.RevisaoId=c.RevisaoAtivaId WHERE c.ConfiguracaoId=1",
        ).fetchone()
    sso_ativo = bool(ativo and ativo.RevisaoAtivaId is not None)
    return {"disponivel": row is not None, "configurado": bool(row and row.ProvisionadaEm),
            "sso_ativo": sso_ativo, "provedor": _provedor_publico(ativo.ConfiguracaoJson) if sso_ativo else "oidc"}


def _instalacao_valida(cur, codigo: str):
    row = cur.execute(
        "SELECT ProvisionadaEm,CodigoHash,CodigoValidoAte,CodigoConsumidoEm "
        "FROM authlocal.Instalacao WITH(UPDLOCK,HOLDLOCK) WHERE Id=1",
    ).fetchone()
    try:
        codigo_hash = _hash_token(codigo)
    except FluxoOidcInvalido:
        raise AcessoLocalInvalido("Instalacao indisponivel") from None
    if (row is None or row.ProvisionadaEm is not None or row.CodigoHash is None
            or row.CodigoConsumidoEm is not None or row.CodigoValidoAte is None
            or _data_db(row.CodigoValidoAte) <= _agora(cur)
            or not compare_digest(bytes(row.CodigoHash), codigo_hash)
            or cur.execute("SELECT COUNT(*) FROM authlocal.Conta").fetchval()):
        raise AcessoLocalInvalido("Instalacao indisponivel")
    return row


def _desafio(cur, finalidade: str, vinculo: str, dados: dict) -> dict:
    token = gerar_token()
    token_hash = _hash_token(token)
    prazo = _agora(cur) + timedelta(minutes=DURACAO_DESAFIO_MIN)
    cur.execute(
        "INSERT authlocal.Desafio(Hash,VinculoHash,Finalidade,DadosCifrados,ValidaAte) VALUES(?,?,?,?,?)",
        token_hash, _hash_token(vinculo), finalidade,
        _cifrar(dados, chave_local(), "local:desafio:" + token_hash.hex()), _sql_data(prazo),
    )
    return {"transacao": token, "valida_ate": prazo}


def _consumir(token: str, vinculo: str, finalidade: str) -> dict:
    token_hash, vinculo_hash = _hash_token(token), _hash_token(vinculo)
    with transacao() as cur:
        row = cur.execute(
            "SELECT VinculoHash,Finalidade,DadosCifrados,ValidaAte,ConsumidoEm "
            "FROM authlocal.Desafio WITH(UPDLOCK,HOLDLOCK) WHERE Hash=?", token_hash,
        ).fetchone()
        if (row is None or row.ConsumidoEm is not None or row.Finalidade != finalidade
                or _data_db(row.ValidaAte) <= _agora(cur)
                or not compare_digest(bytes(row.VinculoHash), vinculo_hash)):
            raise AcessoLocalInvalido("Desafio indisponivel")
        cur.execute("UPDATE authlocal.Desafio SET ConsumidoEm=SYSUTCDATETIME() WHERE Hash=?", token_hash)
        # Depois de consumido, erro de MFA nunca restaura o desafio.
        dados = _decifrar(row.DadosCifrados, chave_local(), "local:desafio:" + token_hash.hex())
        dados["valida_ate"] = _data_db(row.ValidaAte).isoformat()
    return dados


def _validar_prazo(cur, dados: dict) -> None:
    if datetime.fromisoformat(dados["valida_ate"]) <= _agora(cur):
        raise AcessoLocalInvalido("Desafio expirado")


def registrar_falha(etapa: str) -> None:
    # Sem corpo, fatores, tokens ou mensagem de excecao.
    with transacao() as cur:
        _auditar(cur, "LOCAL_AUTENTICACAO_RECUSADA", dados={"etapa": etapa})


def iniciar_instalacao(codigo_instalacao: str, senha: str, metodo: str, vinculo: str,
                       *, algoritmo: str = "SHA1") -> dict:
    chave_local()
    _limitar()
    if metodo not in {"totp", "webauthn"} or (metodo == "webauthn" and algoritmo != "SHA1"):
        raise AcessoLocalInvalido("Metodo invalido")
    crypto.algoritmo_totp(algoritmo)
    with transacao() as cur:
        _instalacao_valida(cur, codigo_instalacao)
    senha_hash = crypto.hash_senha(senha, chave_local())
    pessoa_id, challenge = str(uuid4()), gerar_token()
    dados = {"codigo_instalacao": codigo_instalacao, "senha_hash": senha_hash, "metodo": metodo,
             "pessoa_id": pessoa_id, "challenge": challenge}
    publica = {"metodo": metodo}
    if metodo == "totp":
        dados["totp"] = crypto.novo_material_totp(algoritmo)
        publica.update(_cadastro_totp_publico(dados["totp"]))
    else:
        publica["public_key"] = crypto.gerar_registro(get_settings().public_origin, pessoa_id, challenge)
    with transacao() as cur:
        _instalacao_valida(cur, codigo_instalacao)
        resultado = _desafio(cur, "INSTALACAO", vinculo, dados)
    return resultado | publica


def _emitir_sessao(cur, pessoa_id: str, versao: int, motivo: str, *, anterior: dict | None = None) -> dict:
    token, csrf = gerar_token(), gerar_token()
    agora = _agora(cur)
    ativo = cur.execute("SELECT RevisaoAtivaId FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval()
    perfil = "contingencia" if ativo is not None else "cotidiano"
    prazo = (agora + timedelta(minutes=DURACAO_CONTINGENCIA_MIN) if ativo is not None
             else agora + timedelta(hours=DURACAO_ABSOLUTA_HORAS))
    if anterior is not None:
        perfil, prazo, motivo = anterior["perfil_local"], anterior["absoluta_ate"], anterior["motivo"]
    inativa = min(prazo, agora + timedelta(minutes=DURACAO_INATIVIDADE_MIN))
    cur.execute("UPDATE authlocal.Sessao SET RevogadaEm=SYSUTCDATETIME() WHERE RevogadaEm IS NULL")
    cur.execute(
        "INSERT authlocal.Sessao(Hash,CsrfHash,PessoaId,Versao,ValidaAte,Motivo,Perfil,InativaAte,UltimaAtividadeEm,MfaEm) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)", _hash_token(token), _hash_token(csrf), pessoa_id, versao, _sql_data(prazo), motivo,
        perfil, _sql_data(inativa), _sql_data(agora), _sql_data(agora),
    )
    _auditar(cur, "LOCAL_REAUTENTICAR" if anterior else "LOCAL_ENTRAR", pessoa_id=pessoa_id,
             dados={"motivo": motivo, "perfil": perfil, "absoluta_ate": prazo.isoformat()})
    return {"session_token": token, "csrf_token": csrf, "valida_ate": inativa, "absoluta_ate": prazo,
            "perfil_local": perfil, "mfa_recente_ate": agora + timedelta(minutes=DURACAO_MFA_RECENTE_MIN)}


def concluir_instalacao(token: str, vinculo: str, *, codigo_totp: str | None,
                        credencial: dict | None, confirmacao_perda: bool) -> dict:
    chave_local()
    _limitar()
    dados = _consumir(token, vinculo, "INSTALACAO")
    if confirmacao_perda is not True:
        raise AcessoLocalInvalido("Confirme a guarda das credenciais")
    passo = None
    if dados["metodo"] == "webauthn":
        material = crypto.verificar_registro(get_settings().public_origin, dados["challenge"], credencial or {})
    else:
        with cursor() as cur:
            agora = _agora(cur)
        # Desafios de instalacao SHA1 anteriores ao upgrade expiram em cinco minutos.
        material = crypto.material_totp(dados["totp"] if "totp" in dados else {"segredo": dados["segredo"]})
        passo = crypto.verificar_totp(material["segredo"], codigo_totp or "", agora=agora,
                                      ultimo_passo=None, algoritmo=material["algoritmo"])
        if passo is None:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
    pessoa_id = dados["pessoa_id"]
    with transacao() as cur:
        # Mesma ordem de locks da ativacao OIDC, seguida do singleton local.
        _bloquear_transicao_execucao(cur)
        cur.execute("SELECT Revisao FROM web.PoliticaAcesso WITH(UPDLOCK,HOLDLOCK) WHERE PoliticaId=1").fetchone()
        _validar_prazo(cur, dados)
        _instalacao_valida(cur, dados["codigo_instalacao"])
        cur.execute("INSERT web.Pessoa(PessoaId,Rotulo) VALUES(?,?)", pessoa_id, "Administrador local")
        cur.execute(
            "INSERT web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo,ConcedidaPorPessoaId,ConcedidaPorSujeitoId) VALUES(?,'ADMINISTRADOR','GLOBAL',?,?)",
            pessoa_id, pessoa_id, "farol:" + pessoa_id,
        )
        cur.execute(
            "INSERT authlocal.Conta(Id,PessoaId,SenhaHash) VALUES(1,?,?)", pessoa_id, dados["senha_hash"],
        )
        cur.execute(
            "INSERT authlocal.Fator(ContaId,Metodo,SegredoCifrado,UltimoPasso,Principal) VALUES(1,?,?,?,1)", dados["metodo"],
            _cifrar(material, chave_local(), "local:conta:" + pessoa_id), passo,
        )
        cur.execute(
            "UPDATE authlocal.Instalacao SET ProvisionadaEm=SYSUTCDATETIME(),"
            "CodigoConsumidoEm=SYSUTCDATETIME() WHERE Id=1",
        )
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1,AtualizadaEm=SYSUTCDATETIME() WHERE PoliticaId=1")
        _auditar(cur, "LOCAL_PROVISIONAR", pessoa_id=pessoa_id, dados={"metodo": dados["metodo"], "sem_recuperacao": True})
        return _emitir_sessao(cur, pessoa_id, 1, "Configuracao inicial")


def _conta(cur, *, bloquear: bool = False):
    hint = " WITH(UPDLOCK,HOLDLOCK)" if bloquear else ""
    return cur.execute(
        "SELECT c.PessoaId,c.SenhaHash,c.Versao,f.FatorId,f.Metodo,f.SegredoCifrado,f.UltimoPasso "
        "FROM authlocal.Conta c" + hint + " JOIN web.Pessoa p ON p.PessoaId=c.PessoaId "
        "JOIN authlocal.Fator f ON f.ContaId=c.Id AND f.Principal=1 AND f.RemovidaEm IS NULL "
        "JOIN authlocal.Instalacao i ON i.Id=1 AND i.ProvisionadaEm IS NOT NULL "
        "WHERE c.Id=1 AND p.Ativa=1",
    ).fetchone()


def _politica_local(cur) -> None:
    # Serializa emissão/rotação com a ativação do IdP: Política -> Conta -> Sessão.
    cur.execute("SELECT Revisao FROM web.PoliticaAcesso WITH(UPDLOCK,HOLDLOCK) WHERE PoliticaId=1").fetchone()


def _fator(cur, *, metodo: str | None = None, fator_id: str | None = None):
    return cur.execute(
        "SELECT FatorId,Metodo,SegredoCifrado,UltimoPasso,Principal FROM authlocal.Fator "
        "WHERE ContaId=1 AND RemovidaEm IS NULL AND " + ("FatorId=?" if fator_id else "Metodo=?"),
        str(UUID(fator_id)) if fator_id else metodo,
    ).fetchone()


def _material(fator, pessoa_id: str) -> dict:
    # O AAD por conta preserva a cifra V1 sem exigir a chave local no pacote do DBA.
    return _decifrar(fator.SegredoCifrado, chave_local(), "local:conta:" + pessoa_id)


def _verificar_fator(cur, dados: dict, *, codigo_totp: str | None, credencial: dict | None) -> None:
    fator = _fator(cur, fator_id=dados["fator_id"])
    if fator is None or (codigo_totp is None) == (credencial is None):
        raise AcessoLocalInvalido("Autenticacao nao concluida")
    material = _material(fator, dados["pessoa_id"])
    if fator.Metodo == "totp":
        if codigo_totp is None:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
        material = crypto.material_totp(material)
        passo = crypto.verificar_totp(material["segredo"], codigo_totp, agora=_agora(cur),
                                      ultimo_passo=fator.UltimoPasso, algoritmo=material["algoritmo"])
        if passo is None:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
        cur.execute("UPDATE authlocal.Fator SET UltimoPasso=? WHERE FatorId=?", passo, fator.FatorId)
    else:
        if credencial is None:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
        material = crypto.verificar_autenticacao(get_settings().public_origin, material, dados["challenge"], credencial)
        cur.execute("UPDATE authlocal.Fator SET SegredoCifrado=? WHERE FatorId=?",
                    _cifrar(material, chave_local(), "local:conta:" + dados["pessoa_id"]), fator.FatorId)
    _validar_prazo(cur, dados)


def _desafio_fator(cur, conta, vinculo: str, finalidade: str, *, metodo: str | None = None,
                    sessao: str, dados_extras: dict | None = None) -> dict:
    fator = _fator(cur, metodo=metodo) if metodo else conta
    if fator is None:
        raise AcessoLocalInvalido("Autenticacao nao concluida")
    pessoa = str(UUID(str(conta.PessoaId)))
    dados = {"pessoa_id": pessoa, "versao": conta.Versao, "sessao_hash": _hash_token(sessao).hex(),
             "fator_id": str(fator.FatorId), "challenge": gerar_token(), **(dados_extras or {})}
    publico = {"metodo": fator.Metodo}
    if fator.Metodo == "webauthn":
        publico["public_key"] = crypto.gerar_autenticacao(get_settings().public_origin, _material(fator, pessoa), dados["challenge"])
    return _desafio(cur, finalidade, vinculo, dados) | publico


def _sessao_desafio(cur, dados: dict, sessao: str, csrf: str):
    conta = _conta(cur, bloquear=True)
    atual = _sessao_da_conta(cur, conta, sessao, csrf, bloquear=True)
    _validar_prazo(cur, dados)
    if (atual["pessoa_id"] != dados["pessoa_id"] or conta.Versao != dados["versao"]
            or not compare_digest(_hash_token(sessao).hex(), dados["sessao_hash"])):
        raise AcessoLocalInvalido("Autenticacao nao concluida")
    return conta, atual


def registrar_atividade(*, sessao: str, csrf: str) -> dict:
    """Somente o endpoint explícito de interação renova inatividade; GET nunca renova."""
    chave_local()
    with transacao() as cur:
        _politica_local(cur)
        conta = _conta(cur, bloquear=True)
        atual = _sessao_da_conta(cur, conta, sessao, csrf, bloquear=True)
        if atual["perfil_local"] == "cotidiano":
            agora = _agora(cur)
            prazo = min(atual["absoluta_ate"], agora + timedelta(minutes=DURACAO_INATIVIDADE_MIN))
            cur.execute("UPDATE authlocal.Sessao SET InativaAte=?,UltimaAtividadeEm=? WHERE Hash=?",
                        _sql_data(prazo), _sql_data(agora), _hash_token(sessao))
        return obter_sessao_no_cursor(cur, sessao, csrf=csrf)


def iniciar_reautenticacao(vinculo: str, *, metodo: str | None, sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    with transacao() as cur:
        _politica_local(cur)
        conta = _conta(cur, bloquear=True)
        _sessao_da_conta(cur, conta, sessao, csrf, bloquear=True)
        return _desafio_fator(cur, conta, vinculo, "REAUTENTICAR", metodo=metodo, sessao=sessao)


def concluir_reautenticacao(token: str, vinculo: str, *, codigo_totp: str | None,
                            credencial: dict | None, sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    dados = _consumir(token, vinculo, "REAUTENTICAR")
    with transacao() as cur:
        _politica_local(cur)
        conta, atual = _sessao_desafio(cur, dados, sessao, csrf)
        _verificar_fator(cur, dados, codigo_totp=codigo_totp, credencial=credencial)
        _sessao_desafio(cur, dados, sessao, csrf)
        return _emitir_sessao(cur, atual["pessoa_id"], conta.Versao, atual["motivo"], anterior=atual)


def iniciar_gestao_fator(senha: str, vinculo: str, *, metodo_atual: str | None,
                         novo_metodo: str | None = None, fator_remover: str | None = None,
                         algoritmo: str = "SHA1", sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    if (novo_metodo is None) == (fator_remover is None) or novo_metodo not in {None, "totp", "webauthn"}:
        raise AcessoLocalInvalido("Operacao indisponivel")
    crypto.algoritmo_totp(algoritmo)
    with cursor() as cur:
        anterior = _conta(cur)
        _sessao_da_conta(cur, anterior, sessao, csrf)
    if not crypto.verificar_senha(anterior.SenhaHash, senha, chave_local()):
        raise AcessoLocalInvalido("Autenticacao nao concluida")
    with transacao() as cur:
        _politica_local(cur)
        conta = _conta(cur, bloquear=True)
        _sessao_da_conta(cur, conta, sessao, csrf, bloquear=True)
        if conta.Versao != anterior.Versao or conta.SenhaHash != anterior.SenhaHash:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
        if novo_metodo and _fator(cur, metodo=novo_metodo):
            raise AcessoLocalInvalido("Este metodo ja esta cadastrado")
        if fator_remover and (_fator(cur, fator_id=fator_remover) is None
                or cur.execute("SELECT COUNT(*) FROM authlocal.Fator WHERE RemovidaEm IS NULL").fetchval() <= 1):
            raise AcessoLocalInvalido("Mantenha pelo menos um fator utilizavel")
        return _desafio_fator(cur, conta, vinculo, "FATOR_REMOVER" if fator_remover else "FATOR_ATUAL",
                              metodo=metodo_atual, sessao=sessao,
                              dados_extras={"novo_metodo": novo_metodo, "fator_remover": fator_remover, "algoritmo": algoritmo})


def autorizar_novo_fator(token: str, vinculo: str, *, codigo_totp: str | None,
                         credencial: dict | None, sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    dados = _consumir(token, vinculo, "FATOR_ATUAL")
    with transacao() as cur:
        _politica_local(cur)
        _sessao_desafio(cur, dados, sessao, csrf)
        if _fator(cur, metodo=dados["novo_metodo"]):
            raise AcessoLocalInvalido("Este metodo ja esta cadastrado")
        _verificar_fator(cur, dados, codigo_totp=codigo_totp, credencial=credencial)
        _sessao_desafio(cur, dados, sessao, csrf)
        dados["challenge"] = gerar_token()
        publico = {"metodo": dados["novo_metodo"]}
        if dados["novo_metodo"] == "totp":
            dados["totp"] = crypto.novo_material_totp(dados["algoritmo"])
            publico.update(_cadastro_totp_publico(dados["totp"]))
        else:
            publico["public_key"] = crypto.gerar_registro(get_settings().public_origin, dados["pessoa_id"], dados["challenge"])
        _auditar(cur, "LOCAL_RESERVA_AUTORIZADA", pessoa_id=dados["pessoa_id"], dados={"metodo": dados["novo_metodo"]})
        return _desafio(cur, "FATOR_NOVO", vinculo, dados) | publico


def concluir_novo_fator(token: str, vinculo: str, *, codigo_totp: str | None, credencial: dict | None,
                        confirmacao_perda: bool, sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    dados = _consumir(token, vinculo, "FATOR_NOVO")
    if confirmacao_perda is not True or (codigo_totp is None) == (credencial is None):
        raise AcessoLocalInvalido("Confirme a guarda do novo fator")
    with transacao() as cur:
        _politica_local(cur)
        conta, atual = _sessao_desafio(cur, dados, sessao, csrf)
        if _fator(cur, metodo=dados["novo_metodo"]):
            raise AcessoLocalInvalido("Este metodo ja esta cadastrado")
        passo = None
        if dados["novo_metodo"] == "totp":
            material = crypto.material_totp(dados["totp"])
            passo = crypto.verificar_totp(material["segredo"], codigo_totp or "", agora=_agora(cur),
                                          ultimo_passo=None, algoritmo=material["algoritmo"])
            if passo is None or credencial is not None:
                raise AcessoLocalInvalido("Autenticacao nao concluida")
            # Autenticador é principal quando cadastrado; FIDO2 permanece disponível.
        else:
            if codigo_totp is not None:
                raise AcessoLocalInvalido("Autenticacao nao concluida")
            material = crypto.verificar_registro(get_settings().public_origin, dados["challenge"], credencial or {})
        _sessao_desafio(cur, dados, sessao, csrf)
        if dados["novo_metodo"] == "totp":
            cur.execute("UPDATE authlocal.Fator SET Principal=0 WHERE Principal=1 AND RemovidaEm IS NULL")
        cur.execute("INSERT authlocal.Fator(ContaId,Metodo,SegredoCifrado,UltimoPasso,Principal) VALUES(1,?,?,?,?)",
                    dados["novo_metodo"], _cifrar(material, chave_local(), "local:conta:" + atual["pessoa_id"]),
                    passo, dados["novo_metodo"] == "totp")
        versao = conta.Versao + 1
        cur.execute("UPDATE authlocal.Conta SET Versao=? WHERE Id=1", versao)
        _auditar(cur, "LOCAL_ADICIONAR_FATOR", pessoa_id=atual["pessoa_id"], dados={"metodo": dados["novo_metodo"]})
        return _emitir_sessao(cur, atual["pessoa_id"], versao, atual["motivo"])


def concluir_remocao_fator(token: str, vinculo: str, *, codigo_totp: str | None,
                           credencial: dict | None, sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    dados = _consumir(token, vinculo, "FATOR_REMOVER")
    with transacao() as cur:
        _politica_local(cur)
        conta, atual = _sessao_desafio(cur, dados, sessao, csrf)
        if cur.execute("SELECT COUNT(*) FROM authlocal.Fator WHERE RemovidaEm IS NULL").fetchval() <= 1:
            raise AcessoLocalInvalido("Mantenha pelo menos um fator utilizavel")
        alvo = _fator(cur, fator_id=dados["fator_remover"])
        if alvo is None:
            raise AcessoLocalInvalido("Fator indisponivel")
        _verificar_fator(cur, dados, codigo_totp=codigo_totp, credencial=credencial)
        _sessao_desafio(cur, dados, sessao, csrf)
        cur.execute("UPDATE authlocal.Fator SET RemovidaEm=SYSUTCDATETIME(),Principal=0 WHERE FatorId=?", alvo.FatorId)
        if alvo.Principal:
            cur.execute("UPDATE authlocal.Fator SET Principal=1 WHERE RemovidaEm IS NULL")
        versao = conta.Versao + 1
        cur.execute("UPDATE authlocal.Conta SET Versao=? WHERE Id=1", versao)
        _auditar(cur, "LOCAL_REMOVER_FATOR", pessoa_id=atual["pessoa_id"], dados={"metodo": alvo.Metodo})
        return _emitir_sessao(cur, atual["pessoa_id"], versao, atual["motivo"])


def iniciar_login(senha: str, vinculo: str, motivo: str = "", *, nova_senha: str | None = None,
                  sessao: str | None = None, csrf: str | None = None, metodo: str | None = None) -> dict:
    chave_local()
    _limitar()
    with cursor() as cur:
        conta = _conta(cur)
        ativo = cur.execute("SELECT RevisaoAtivaId FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval()
    if conta is None or not crypto.verificar_senha(conta.SenhaHash, senha, chave_local()):
        with transacao() as cur:
            _auditar(cur, "LOCAL_ENTRADA_RECUSADA")
        raise AcessoLocalInvalido("Autenticacao nao concluida")
    if ativo is not None and len(motivo.strip()) < 10 and nova_senha is None:
        raise AcessoLocalInvalido("Informe o motivo do acesso de emergencia")
    with cursor() as cur:
        fator = _fator(cur, metodo=metodo) if metodo else conta
    if fator is None:
        raise AcessoLocalInvalido("Autenticacao nao concluida")
    material = _material(fator, str(UUID(str(conta.PessoaId))))
    dados = {"pessoa_id": str(UUID(str(conta.PessoaId))), "versao": conta.Versao,
             "challenge": gerar_token(), "motivo": motivo.strip() or "Configuracao inicial",
             "motivo_informado": len(motivo.strip()) >= 10, "fator_id": str(fator.FatorId)}
    if nova_senha is not None:
        with cursor() as cur:
            atual = obter_sessao_no_cursor(cur, sessao or "", csrf=csrf)
        if atual is None or atual["pessoa_id"] != dados["pessoa_id"]:
            raise AcessoLocalInvalido("Sessao local obrigatoria")
        dados["nova_senha_hash"] = crypto.hash_senha(nova_senha, chave_local())
        dados["sessao_hash"] = _hash_token(sessao).hex()
    with transacao() as cur:
        resultado = _desafio(cur, "SENHA" if nova_senha is not None else "LOGIN", vinculo, dados)
    resultado["metodo"] = fator.Metodo
    if fator.Metodo == "webauthn":
        resultado["public_key"] = crypto.gerar_autenticacao(
            get_settings().public_origin, material, dados["challenge"],
        )
    return resultado


def concluir_login(token: str, vinculo: str, *, codigo_totp: str | None, credencial: dict | None,
                    alterar_senha: bool = False, sessao: str | None = None, csrf: str | None = None) -> dict:
    chave_local()
    _limitar()
    dados = _consumir(token, vinculo, "SENHA" if alterar_senha else "LOGIN")
    with transacao() as cur:
        _politica_local(cur)
        conta = _conta(cur, bloquear=True)
        _validar_prazo(cur, dados)
        ativo = cur.execute("SELECT RevisaoAtivaId FROM sso.Configuracao WHERE ConfiguracaoId=1").fetchval()
        if ativo is not None and not dados["motivo_informado"] and not alterar_senha:
            raise AcessoLocalInvalido("Informe o motivo do acesso de emergencia")
        if conta is None or str(UUID(str(conta.PessoaId))) != dados["pessoa_id"] or conta.Versao != dados["versao"]:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
        _verificar_fator(cur, dados, codigo_totp=codigo_totp, credencial=credencial)
        versao = conta.Versao
        if alterar_senha:
            atual = obter_sessao_no_cursor(cur, sessao or "", csrf=csrf, bloquear=True)
            if (atual is None or atual["pessoa_id"] != dados["pessoa_id"]
                    or not compare_digest(_hash_token(sessao).hex(), dados["sessao_hash"])):
                raise AcessoLocalInvalido("Sessao local obrigatoria")
            versao += 1
            cur.execute("UPDATE authlocal.Conta SET SenhaHash=?,Versao=? WHERE Id=1",
                        dados["nova_senha_hash"], versao)
            _auditar(cur, "LOCAL_TROCAR_SENHA", pessoa_id=dados["pessoa_id"])
        _validar_prazo(cur, dados)
        return _emitir_sessao(cur, dados["pessoa_id"], versao, dados["motivo"])


def _cadastro_totp_publico(material: dict) -> dict:
    perfil = crypto.material_totp(material)
    return {"metodo": "totp", "totp_segredo": perfil["segredo"],
            "totp_uri": crypto.uri_totp(perfil["segredo"], algoritmo=perfil["algoritmo"]),
            **crypto.parametros_totp(perfil)}


def _sessao_da_conta(cur, conta, sessao: str, csrf: str, *, bloquear: bool = False) -> dict:
    if conta is None or not sessao or not csrf:
        raise AcessoLocalInvalido("Sessao local obrigatoria")
    atual = obter_sessao_no_cursor(cur, sessao, csrf=csrf, bloquear=bloquear)
    if atual is None or atual["pessoa_id"] != str(UUID(str(conta.PessoaId))):
        raise AcessoLocalInvalido("Sessao local obrigatoria")
    return atual


def ler_credencial(*, sessao: str, csrf: str) -> dict:
    """Metadados da propria conta local; nunca devolver material de cadastro."""
    chave_local()
    with cursor() as cur:
        conta = _conta(cur)
        _sessao_da_conta(cur, conta, sessao, csrf)
        fatores = cur.execute("SELECT FatorId,Metodo,Principal FROM authlocal.Fator WHERE RemovidaEm IS NULL ORDER BY Principal DESC").fetchall()
        publico = {"metodo": conta.Metodo, "fatores": [{"id": str(UUID(str(f.FatorId))), "metodo": f.Metodo,
                    "principal": bool(f.Principal)} for f in fatores]}
        if conta.Metodo == "totp":
            publico.update(crypto.parametros_totp(_material(conta, str(UUID(str(conta.PessoaId))))))
        return publico


def iniciar_troca_mfa(senha: str, vinculo: str, algoritmo: str, *, sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    crypto.algoritmo_totp(algoritmo)
    with cursor() as cur:
        anterior = _conta(cur)
        _sessao_da_conta(cur, anterior, sessao, csrf)
    if anterior.Metodo != "totp" or not crypto.verificar_senha(anterior.SenhaHash, senha, chave_local()):
        raise AcessoLocalInvalido("Autenticacao nao concluida")
    with transacao() as cur:
        _politica_local(cur)
        conta = _conta(cur, bloquear=True)
        atual = _sessao_da_conta(cur, conta, sessao, csrf, bloquear=True)
        if conta.Metodo != "totp" or conta.Versao != anterior.Versao or conta.SenhaHash != anterior.SenhaHash:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
        # Detecta material corrompido antes de oferecer um fluxo impossivel.
        material = _decifrar(conta.SegredoCifrado, chave_local(), "local:conta:" + atual["pessoa_id"])
        crypto.material_totp(material)
        dados = {"pessoa_id": atual["pessoa_id"], "versao": conta.Versao,
                 "sessao_hash": _hash_token(sessao).hex(), "algoritmo": algoritmo}
        resultado = _desafio(cur, "MFA_ATUAL", vinculo, dados)
        _auditar(cur, "LOCAL_TROCA_MFA_INICIADA", pessoa_id=atual["pessoa_id"],
                 dados={"algoritmo_destino": algoritmo})
        return resultado | {"metodo": "totp"}


def _conta_troca_mfa(cur, dados: dict, sessao: str, csrf: str):
    conta = _conta(cur, bloquear=True)
    atual = _sessao_da_conta(cur, conta, sessao, csrf, bloquear=True)
    _validar_prazo(cur, dados)
    if (conta.Metodo != "totp" or atual["pessoa_id"] != dados["pessoa_id"]
            or conta.Versao != dados["versao"]
            or not compare_digest(_hash_token(sessao).hex(), dados["sessao_hash"])):
        raise AcessoLocalInvalido("Autenticacao nao concluida")
    return conta


def autorizar_troca_mfa(token: str, vinculo: str, *, codigo_totp: str,
                        sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    # O consumo tem commit independente: erro posterior nunca reabre o desafio.
    dados = _consumir(token, vinculo, "MFA_ATUAL")
    with transacao() as cur:
        _politica_local(cur)
        conta = _conta_troca_mfa(cur, dados, sessao, csrf)
        material = crypto.material_totp(_decifrar(
            conta.SegredoCifrado, chave_local(), "local:conta:" + dados["pessoa_id"],
        ))
        passo = crypto.verificar_totp(material["segredo"], codigo_totp, agora=_agora(cur),
                                      ultimo_passo=conta.UltimoPasso, algoritmo=material["algoritmo"])
        if passo is None:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
        candidato = crypto.novo_material_totp(dados["algoritmo"])
        # Revalida apos a verificacao. O segredo antigo permanece ativo.
        _conta_troca_mfa(cur, dados, sessao, csrf)
        cur.execute("UPDATE authlocal.Fator SET UltimoPasso=? WHERE FatorId=?", passo, conta.FatorId)
        proximo = {"pessoa_id": dados["pessoa_id"], "versao": dados["versao"],
                   "sessao_hash": dados["sessao_hash"], "totp": candidato}
        resultado = _desafio(cur, "MFA_NOVO", vinculo, proximo)
        _auditar(cur, "LOCAL_TROCA_MFA_AUTORIZADA", pessoa_id=dados["pessoa_id"],
                 dados={"algoritmo_destino": candidato["algoritmo"]})
        return resultado | _cadastro_totp_publico(candidato)


def concluir_troca_mfa(token: str, vinculo: str, *, codigo_totp: str,
                       confirmacao_perda: bool, sessao: str, csrf: str) -> dict:
    chave_local()
    _limitar()
    dados = _consumir(token, vinculo, "MFA_NOVO")
    if confirmacao_perda is not True:
        raise AcessoLocalInvalido("Confirme a guarda das credenciais")
    with transacao() as cur:
        _politica_local(cur)
        conta = _conta_troca_mfa(cur, dados, sessao, csrf)
        material = crypto.material_totp(dados["totp"])
        anterior = crypto.material_totp(_decifrar(
            conta.SegredoCifrado, chave_local(), "local:conta:" + dados["pessoa_id"],
        ))
        passo = crypto.verificar_totp(material["segredo"], codigo_totp, agora=_agora(cur),
                                      ultimo_passo=None, algoritmo=material["algoritmo"])
        if passo is None:
            raise AcessoLocalInvalido("Autenticacao nao concluida")
        _conta_troca_mfa(cur, dados, sessao, csrf)
        versao = conta.Versao + 1
        cur.execute(
            "UPDATE authlocal.Fator SET SegredoCifrado=?,UltimoPasso=? WHERE FatorId=?",
            _cifrar(material, chave_local(), "local:conta:" + dados["pessoa_id"]), passo, conta.FatorId,
        )
        cur.execute("UPDATE authlocal.Conta SET Versao=? WHERE Id=1", versao)
        _auditar(cur, "LOCAL_TROCAR_MFA", pessoa_id=dados["pessoa_id"],
                 dados={"algoritmo_anterior": anterior["algoritmo"], "algoritmo_novo": material["algoritmo"]})
        # Se a resposta se perder apos commit, o novo fator ja esta ativo.
        # O cliente limpa a sessao antiga e orienta novo login; nao ha reset.
        return _emitir_sessao(cur, dados["pessoa_id"], versao, "Troca autenticada do autenticador")


def obter_sessao_no_cursor(cur, token: str, *, csrf: str | None = None, bloquear: bool = False) -> dict | None:
    if not get_settings().local_auth_key.get_secret_value():
        return None
    try:
        chave_local()
        token_hash = _hash_token(token)
        csrf_hash = _hash_token(csrf) if csrf is not None else None
    except (FluxoOidcInvalido, ValueError, TypeError):
        return None
    if bloquear:
        _conta(cur, bloquear=True)  # Conta -> Sessao, mesma ordem da troca de senha.
    hint = " WITH(UPDLOCK,HOLDLOCK)" if bloquear else ""
    row = cur.execute(
        "SELECT s.CsrfHash,s.PessoaId,s.ValidaAte,s.InativaAte,s.MfaEm,s.Perfil,s.Motivo,p.Rotulo "
        "FROM authlocal.Sessao s" + hint + " JOIN authlocal.Conta c ON c.Id=1 AND c.PessoaId=s.PessoaId AND c.Versao=s.Versao "
        "JOIN web.Pessoa p ON p.PessoaId=s.PessoaId AND p.Ativa=1 "
        "WHERE s.Hash=? AND s.RevogadaEm IS NULL", token_hash,
    ).fetchone()
    if (row is None or min(_data_db(row.ValidaAte), _data_db(row.InativaAte)) <= _agora(cur)
            or (csrf_hash is not None and not compare_digest(bytes(row.CsrfHash), csrf_hash))):
        return None
    return {"pessoa_id": str(UUID(str(row.PessoaId))), "rotulo": row.Rotulo,
            "valida_ate": min(_data_db(row.ValidaAte), _data_db(row.InativaAte)), "absoluta_ate": _data_db(row.ValidaAte),
            "mfa_recente_ate": _data_db(row.MfaEm) + timedelta(minutes=DURACAO_MFA_RECENTE_MIN),
            "perfil_local": row.Perfil, "motivo": row.Motivo,
            "issuer": None, "claims": None, "geracao_oidc": None, "autenticacao": "local"}


def revogar_sessao(token: str) -> None:
    if not get_settings().local_auth_key.get_secret_value():
        return
    with transacao() as cur:
        atual = obter_sessao_no_cursor(cur, token)
        if atual is None:
            return
        cur.execute("UPDATE authlocal.Sessao SET RevogadaEm=SYSUTCDATETIME() WHERE Hash=?", _hash_token(token))
        _auditar(cur, "LOCAL_SAIR", pessoa_id=atual["pessoa_id"])
