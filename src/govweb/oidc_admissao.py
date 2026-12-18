"""AD07: admissao OIDC anterior a discovery/cifra/Transacao, sem fila de espera.

O gate segura somente locks transacionais de admissao em conexao propria.
A confirmacao do orcamento usa outra transacao curta e sobrevive a falha do
provedor. Nao usa locks de sessao no pool nem lease que expire com trabalho vivo.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import timedelta
from hashlib import sha256
from hmac import new as hmac_new
from ipaddress import IPv6Address, ip_address, ip_network
from math import ceil

from fastapi import Request

from .config import get_settings
from .db import transacao
from .oidc_repositorio import _agora, _data_db, _sql_data


class LimiteAdmissaoOidc(RuntimeError):
    def __init__(self, retry_after: int):
        self.retry_after = max(1, retry_after)
        super().__init__("Aguarde antes de iniciar outro login")


def cliente_hash(request: Request) -> bytes:
    # So consumir apos validar_canal_bff. O BFF jamais repassa XFF nem este
    # header do visitante: constroi o valor a partir de gateway autenticado.
    valores = request.headers.getlist("X-Farol-Client-IP")
    agrupamento = "compartilhado"
    if len(valores) == 1:
        try:
            valor = valores[0]
            if "%" in valor or valor != valor.strip():
                raise ValueError("IP nao canonico")
            endereco = ip_address(valor)
            if isinstance(endereco, IPv6Address) and endereco.ipv4_mapped:
                endereco = endereco.ipv4_mapped
            agrupamento = (str(ip_network((endereco, 64), strict=False))
                           if isinstance(endereco, IPv6Address) else str(endereco))
        except ValueError:
            pass  # invalido/ausente nunca cria um bucket escolhido pelo cliente
    chave = get_settings().sso_key.get_secret_value().encode()
    return hmac_new(chave, b"farol:oidc:admissao:v1:" + agrupamento.encode(), sha256).digest()


def _lock(cur, recurso: str) -> bool:
    row = cur.execute(
        "DECLARE @r INT; EXEC @r=sys.sp_getapplock @Resource=?,"
        "@LockMode='Exclusive',@LockOwner='Transaction',@LockTimeout=0,@DbPrincipal='public'; SELECT @r",
        recurso,
    ).fetchone()
    resultado = int(row[0])
    if resultado < -1:
        raise RuntimeError("Coordenacao da admissao indisponivel")
    return resultado >= 0


def _vaga(cur, recurso: str, limite: int) -> None:
    for indice in range(limite):
        if _lock(cur, recurso + ":" + str(indice)):
            return
    # Nao prometemos a duracao da requisicao em andamento. Pode tentar de novo
    # em 1 s; a nova tentativa sempre disputa o gate, sem reservar lugar.
    raise LimiteAdmissaoOidc(1)


def _contabilizar(cliente: bytes, politica) -> None:
    with transacao() as cur:
        if not _lock(cur, "farol:oidc:admissao:orcamento"):
            raise LimiteAdmissaoOidc(1)
        agora = _agora(cur)
        corte = agora - timedelta(seconds=politica.JanelaSegundos)
        # Conservar a maior janela permitida pelo SQL38. Aumentar a janela
        # operacional nao pode apagar admissoes que passam a ser relevantes.
        cur.execute("DELETE FROM sso.AdmissaoInicio WHERE AdmitidaEm<=?",
                    _sql_data(agora - timedelta(seconds=3600)))
        eventos = cur.execute(
            "SELECT ClienteHash,AdmitidaEm FROM sso.AdmissaoInicio WHERE AdmitidaEm>? ORDER BY AdmitidaEm,Id",
            _sql_data(corte),
        ).fetchall()
        proprios = [e for e in eventos if bytes(e.ClienteHash) == cliente]
        esperas = []
        for linhas, limite in ((eventos, politica.LimiteGlobal), (proprios, politica.LimiteCliente)):
            if len(linhas) >= limite:
                # Se a operacao reduziu o limite, aguardar todas as linhas que
                # precisam sair da janela, nao somente a primeira.
                libera = _data_db(linhas[len(linhas) - limite].AdmitidaEm) + timedelta(seconds=politica.JanelaSegundos)
                esperas.append(ceil((libera - agora).total_seconds()))
        if esperas:
            raise LimiteAdmissaoOidc(max(esperas))
        cur.execute("INSERT INTO sso.AdmissaoInicio(ClienteHash,AdmitidaEm) VALUES(?,?)",
                    cliente, _sql_data(agora))


@contextmanager
def admitir(request: Request):
    cliente = cliente_hash(request)
    with transacao() as gate:
        # O shared lock estabiliza a politica ate o fim do trabalho; uma
        # alteracao operacional espera os gates atuais. Nunca bloqueia tabelas
        # de sessao/configuracao OIDC nem segura transacao de negocio na rede.
        politica = gate.execute(
            "SELECT * FROM sso.PoliticaAdmissao WITH(HOLDLOCK) WHERE Id=1",
        ).fetchone()
        if politica is None:
            raise RuntimeError("Politica de admissao ausente")
        _vaga(gate, "farol:oidc:admissao:global", politica.ConcorrenciaGlobal)
        _vaga(gate, "farol:oidc:admissao:cliente:" + cliente.hex(), politica.ConcorrenciaCliente)
        _contabilizar(cliente, politica)
        yield
