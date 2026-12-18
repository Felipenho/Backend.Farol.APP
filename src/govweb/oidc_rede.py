"""Saida HTTPS OIDC: destinos explicitos, DNS fixado e respostas limitadas.

Configuracao pertence a instalacao; o painel do provedor nao amplia esta politica.
Transportes exclusivos do fluxo OIDC configurado.
"""
from __future__ import annotations

import re
import socket
import ssl
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from threading import BoundedSemaphore
from urllib.parse import urlsplit

import httpcore2 as httpcore
import httpx2 as httpx

_DNS_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="oidc-dns")
_DNS_VAGAS = BoundedSemaphore(4)
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_LIMITE_RESPOSTA = 1024 * 1024
_PRAZO_REDE = 20.0
_TIMEOUT_OPERACAO = 5.0
_IP_PLATAFORMA = frozenset({ip_address("168.63.129.16"), ip_address("100.100.100.200")})


class RedeOidcRecusada(RuntimeError):
    """Diagnostico sanitizado: nunca inclui URL, credencial ou corpo remoto."""


def _resolver_dns(host: str, porta: int) -> tuple[str, ...]:
    if not _DNS_VAGAS.acquire(blocking=False):
        raise RedeOidcRecusada("Resolucao OIDC temporariamente ocupada")
    try:
        futuro = _DNS_POOL.submit(socket.getaddrinfo, host, porta, 0, socket.SOCK_STREAM)
    except BaseException:
        _DNS_VAGAS.release()
        raise
    # Timeout nao cancela a chamada nativa. A vaga so volta quando ela termina;
    # quatro resolucoes lentas nao podem criar uma fila ilimitada de threads.
    futuro.add_done_callback(lambda _: _DNS_VAGAS.release())
    try:
        return tuple(dict.fromkeys(item[4][0] for item in futuro.result(timeout=5)))
    except (OSError, TimeoutError) as exc:
        raise RedeOidcRecusada("Nao foi possivel resolver o provedor OIDC") from exc


@dataclass(frozen=True)
class PoliticaRedeOidc:
    hosts: tuple[str, ...]
    portas: tuple[int, ...] = (443,)
    redes_privadas: tuple[str, ...] = ()

    def __post_init__(self):
        if (type(self.hosts) is not tuple or not self.hosts
                or any(type(h) is not str or not _HOST.fullmatch(h) or ".." in h for h in self.hosts)):
            raise ValueError("Hosts OIDC exigem nomes ASCII exatos em minusculas, sem curingas")
        if (type(self.portas) is not tuple or not self.portas
                or any(type(p) is not int or not 1 <= p <= 65535 for p in self.portas)):
            raise ValueError("Portas OIDC invalidas")
        if type(self.redes_privadas) is not tuple:
            raise ValueError("Redes OIDC invalidas")
        for rede in self.redes_privadas:
            ip_network(rede, strict=True)

    def validar_url(self, valor: str) -> httpx.URL:
        if (not isinstance(valor, str) or not valor or len(valor) > 4096
                or re.search(r"[\x00-\x20\x7f\\]", valor)):
            raise RedeOidcRecusada("Endereco OIDC invalido")
        try:
            partes = urlsplit(valor)
            if (partes.scheme != "https" or partes.username is not None
                    or partes.password is not None or partes.fragment or "#" in valor
                    or not partes.hostname or partes.hostname not in self.hosts
                    or (443 if partes.port is None else partes.port) not in self.portas):
                raise ValueError("Destino nao autorizado")
            url = httpx.URL(valor)
            if url.host != partes.hostname:
                raise ValueError("Hostname ambiguo")
            return url
        except (ValueError, httpx.InvalidURL) as exc:
            raise RedeOidcRecusada("Destino OIDC nao autorizado pela instalacao") from exc

    def validar_ip(self, valor: str) -> str:
        try:
            ip = ip_address(valor)
        except ValueError as exc:
            raise RedeOidcRecusada("Resposta DNS OIDC invalida") from exc
        if isinstance(ip, IPv6Address):
            if ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.scope_id:
                raise RedeOidcRecusada("Endereco de transicao OIDC nao autorizado")
        if (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                or ip.is_reserved or ip in _IP_PLATAFORMA):
            raise RedeOidcRecusada("Endereco de infraestrutura nao autorizado para OIDC")
        redes = tuple(ip_network(rede) for rede in self.redes_privadas)
        privado_expresso = any(ip.version == rede.version and ip in rede for rede in redes)
        if not ip.is_global and not privado_expresso:
            raise RedeOidcRecusada("Rede privada OIDC exige permissao da instalacao")
        # Enderecos IPv4 de broadcast tambem nao representam um provedor HTTPS.
        if isinstance(ip, IPv4Address) and ip == IPv4Address("255.255.255.255"):
            raise RedeOidcRecusada("Endereco OIDC invalido")
        return str(ip)


@dataclass(frozen=True)
class _PrazoRede:
    fim: float

    def restante(self, timeout: float | None = None) -> float:
        restante = self.fim - time.monotonic()
        if restante <= 0:
            raise RedeOidcRecusada("Tempo de resposta OIDC excedido")
        return min(restante, _TIMEOUT_OPERACAO if timeout is None else min(timeout, _TIMEOUT_OPERACAO))


class _FluxoComPrazo(httpcore.NetworkStream):
    def __init__(self, fluxo: httpcore.NetworkStream, prazo: _PrazoRede):
        self._fluxo, self._prazo = fluxo, prazo

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        dados = self._fluxo.read(max_bytes, timeout=self._prazo.restante(timeout))
        self._prazo.restante()
        return dados

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        # SyncStream.write renova timeout a cada send interno. O socket publico
        # e sendall preservam um unico prazo para toda a escrita, inclusive TLS.
        sock = self._fluxo.get_extra_info("socket")
        try:
            sock.settimeout(self._prazo.restante(timeout))
            sock.sendall(buffer)
        except TimeoutError:
            raise httpcore.WriteTimeout("Tempo de escrita OIDC excedido") from None
        except OSError:
            raise httpcore.WriteError("Falha de escrita OIDC") from None
        self._prazo.restante()

    def start_tls(self, ssl_context: ssl.SSLContext, server_hostname: str | None = None,
                  timeout: float | None = None) -> httpcore.NetworkStream:
        fluxo = self._fluxo.start_tls(ssl_context, server_hostname,
                                     timeout=self._prazo.restante(timeout))
        try:
            self._prazo.restante()
        except BaseException:
            fluxo.close()
            raise
        return _FluxoComPrazo(fluxo, self._prazo)

    def get_extra_info(self, info: str):
        return self._fluxo.get_extra_info(info)

    def close(self) -> None:
        self._fluxo.close()


class _RedeComPrazo(httpcore.NetworkBackend):
    def __init__(self, prazo: _PrazoRede):
        self._prazo = prazo
        self._backend = httpcore.SyncBackend()

    def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                    local_address: str | None = None, socket_options=None) -> httpcore.NetworkStream:
        fluxo = self._backend.connect_tcp(host, port, timeout=self._prazo.restante(timeout),
                                          local_address=local_address, socket_options=socket_options)
        try:
            self._prazo.restante()
        except BaseException:
            fluxo.close()
            raise
        return _FluxoComPrazo(fluxo, self._prazo)

    def connect_unix_socket(self, path: str, timeout: float | None = None,
                            socket_options=None) -> httpcore.NetworkStream:
        raise RedeOidcRecusada("Socket local nao permitido para OIDC")

    def sleep(self, seconds: float) -> None:
        # O pool e criado sem retries; nenhuma espera de reconexao e permitida.
        raise RedeOidcRecusada("Nova tentativa de rede OIDC nao permitida")


class _RespostaCore(httpx.SyncByteStream):
    def __init__(self, resposta: httpcore.Response):
        self._resposta = resposta

    def __iter__(self):
        yield from self._resposta.iter_stream()

    def close(self) -> None:
        self._resposta.close()


class TransporteOidc(httpx.BaseTransport):
    def __init__(self, politica: PoliticaRedeOidc, *, ca_file: str | None = None,
                 resolver: Callable[[str, int], tuple[str, ...]] = _resolver_dns,
                 transporte: httpx.BaseTransport | None = None):
        self._politica = politica
        self._resolver = resolver
        # CA adicional confiavel, nunca verify=False. Sem proxy do ambiente.
        self._contexto = ssl.create_default_context()
        if ca_file:
            self._contexto.load_verify_locations(cafile=ca_file)
        # Injecao exclusiva dos testes sem socket; producao sempre cria seu pool.
        self._transporte = transporte

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = self._politica.validar_url(str(request.url))
        if request.method not in {"GET", "POST"}:
            raise RedeOidcRecusada("Metodo OIDC nao permitido")
        candidatos = self._resolver(url.host, url.port or 443)
        if not candidatos or len(candidatos) > 64:
            raise RedeOidcRecusada("Resposta DNS OIDC invalida")
        # Recusar toda resposta mista; nao escolher o IP publico para ignorar
        # um destino privado anunciado pelo mesmo nome.
        ips = tuple(self._politica.validar_ip(ip) for ip in candidatos)
        headers = request.headers.copy()
        headers["Host"] = url.netloc.decode("ascii")
        headers["Accept-Encoding"] = "identity"
        headers["Connection"] = "close"
        # O socket conecta apenas ao IP validado. Host/SNI continuam o nome
        # original, incluindo a verificacao do certificado TLS.
        fixada = httpx.Request(
            request.method, url.copy_with(host=ips[0]), headers=headers,
            stream=request.stream,
            extensions={"sni_hostname": url.host,
                        "timeout": {"connect": 5.0, "read": 5.0, "write": 5.0, "pool": 5.0}},
        )
        # DNS tem limite separado de 5 s. O prazo abaixo e absoluto para TCP,
        # TLS, escrita, cabecalhos e corpo; bytes esparsos nao renovam o prazo.
        prazo = _PrazoRede(time.monotonic() + _PRAZO_REDE)
        try:
            with ExitStack() as recursos:
                if self._transporte is not None:
                    resposta = self._transporte.handle_request(fixada)
                else:
                    pool = recursos.enter_context(httpcore.ConnectionPool(
                        ssl_context=self._contexto, proxy=None, retries=0, http1=True, http2=False,
                        max_connections=1, max_keepalive_connections=0,
                        network_backend=_RedeComPrazo(prazo),
                    ))
                    core_request = httpcore.Request(
                        method=fixada.method,
                        url=httpcore.URL(scheme=fixada.url.raw_scheme, host=fixada.url.raw_host,
                                         port=fixada.url.port, target=fixada.url.raw_path),
                        headers=fixada.headers.raw, content=fixada.stream, extensions=fixada.extensions,
                    )
                    core_response = pool.handle_request(core_request)
                    resposta = httpx.Response(core_response.status, headers=core_response.headers,
                                              stream=_RespostaCore(core_response))
                recursos.callback(resposta.close)
                prazo.restante()
                if 300 <= resposta.status_code < 400:
                    raise RedeOidcRecusada("Redirecionamento OIDC nao permitido")
                if resposta.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise RedeOidcRecusada("Compressao de resposta OIDC nao permitida")
                tamanho = resposta.headers.get("Content-Length")
                if tamanho is not None and (not tamanho.isdecimal() or len(tamanho) > 10
                                             or int(tamanho) > _LIMITE_RESPOSTA):
                    raise RedeOidcRecusada("Resposta OIDC excede o limite")
                partes, total = [], 0
                # iter_raw nao descomprime nem acumula a resposta antes do limite.
                for parte in resposta.iter_raw():
                    prazo.restante()
                    total += len(parte)
                    if total > _LIMITE_RESPOSTA:
                        raise RedeOidcRecusada("Resposta OIDC excede o limite")
                    partes.append(parte)
                prazo.restante()
                novos_headers = [(k, v) for k, v in resposta.headers.multi_items()
                                 if k.lower() not in {"set-cookie", "transfer-encoding"}]
                return httpx.Response(resposta.status_code, headers=novos_headers, content=b"".join(partes))
        except (httpcore.TimeoutException, httpcore.NetworkError, httpcore.ProtocolError,
                httpcore.UnsupportedProtocol, httpx.TransportError):
            raise RedeOidcRecusada("Nao foi possivel concluir a conexao HTTPS OIDC") from None

    def close(self) -> None:
        if self._transporte is not None:
            self._transporte.close()
