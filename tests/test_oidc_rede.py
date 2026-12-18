"""Fronteira de saida OIDC; sem IdP ou rede externa."""
import ssl

import httpcore2 as httpcore
import httpx2 as httpx
import pytest

from govweb import oidc_rede
from govweb.oidc_rede import PoliticaRedeOidc, RedeOidcRecusada, TransporteOidc


@pytest.fixture
def politica():
    return PoliticaRedeOidc(("login.example.test",))


@pytest.mark.parametrize("url", [
    "http://login.example.test/token", "https://outro.example.test/token",
    "https://login.example.test:444/token", "https://usuario@login.example.test/token",
    "https://login.example.test/#segredo", "https://login.example.test/#",
    "https://login.example.test./token", "https://login.example.test\\@evil.test/",
    "https://login.example.test/\n", "https://127.0.0.1/token",
    "https://login.example.test:0/token",
])
def test_url_recusada(politica, url):
    with pytest.raises(RedeOidcRecusada):
        politica.validar_url(url)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "::1", "169.254.169.254", "fe80::1", "10.2.3.4", "192.168.1.1",
    "172.16.0.2", "0.0.0.0", "224.0.0.1", "ff02::1", "168.63.129.16",
    "100.100.100.200", "::ffff:127.0.0.1", "2002:7f00:1::", "fe80::1%eth0",
])
def test_dns_recusa_infraestrutura(politica, ip):
    with pytest.raises(RedeOidcRecusada):
        politica.validar_ip(ip)


def test_rede_corporativa_exige_host_e_cidr_explicitos():
    p = PoliticaRedeOidc(("login.corporativo.test",), (443, 8443), ("10.2.0.0/16",))
    p.validar_url("https://login.corporativo.test:8443/token")
    assert p.validar_ip("10.2.3.4") == "10.2.3.4"
    with pytest.raises(RedeOidcRecusada):
        p.validar_ip("10.3.3.4")
    # CIDR amplo nunca libera loopback, link-local e IP da plataforma Azure.
    amplo = PoliticaRedeOidc(("login.corporativo.test",), redes_privadas=("0.0.0.0/0",))
    for ip in ("127.0.0.1", "169.254.169.254", "168.63.129.16"):
        with pytest.raises(RedeOidcRecusada):
            amplo.validar_ip(ip)


def test_socket_recebe_ip_fixo_e_tls_nome_original(politica):
    vistos, resolucoes = [], []

    def resolver(host, porta):
        resolucoes.append((host, porta))
        return ("93.184.216.34",) if len(resolucoes) == 1 else ("127.0.0.1",)

    def receber(req):
        vistos.append(req)
        return httpx.Response(200, stream=httpx.ByteStream(b'{"ok":true}'))

    transporte = TransporteOidc(politica, resolver=resolver, transporte=httpx.MockTransport(receber))
    with httpx.Client(transport=transporte) as cliente:
        resposta = cliente.post("https://login.example.test/token", data={"code": "sintetico"})
        assert resposta.json() == {"ok": True}
        with pytest.raises(RedeOidcRecusada):
            cliente.get("https://login.example.test/jwks")
    assert len(vistos) == 1
    req = vistos[0]
    assert req.url.host == "93.184.216.34"
    assert req.headers["Host"] == "login.example.test"
    assert req.extensions["sni_hostname"] == "login.example.test"
    assert req.headers["Accept-Encoding"] == "identity"
    assert req.extensions["timeout"]["connect"] == 5
    assert b"code=sintetico" == req.content


def test_resposta_dns_mista_nao_abre_conexao(politica):
    def receber(_):
        pytest.fail("Nao deve conectar em nenhum IP da resposta mista")

    transporte = TransporteOidc(politica, resolver=lambda *_: ("93.184.216.34", "10.2.3.4"),
                               transporte=httpx.MockTransport(receber))
    with httpx.Client(transport=transporte) as cliente, pytest.raises(RedeOidcRecusada):
        cliente.get("https://login.example.test/")


# O pytest incluiria todo o corpo de 1 MiB no identificador exibido com -v.
@pytest.mark.parametrize("status,headers,body", [
    (302, {"Location": "http://169.254.169.254/"}, b""),
    (200, {"Content-Encoding": "gzip"}, b"pequeno"),
    (200, {"Content-Length": "1048577"}, b""),
    (200, {}, b"x" * 1048577),
], ids=["redirect", "compressao", "content-length", "limite-do-corpo"])
def test_respostas_remotas_limitadas(politica, status, headers, body):
    respostas = []

    def receber(_):
        r = httpx.Response(status, headers=headers, stream=httpx.ByteStream(body))
        respostas.append(r)
        return r

    transporte = TransporteOidc(politica, resolver=lambda *_: ("93.184.216.34",),
                               transporte=httpx.MockTransport(receber))
    with httpx.Client(transport=transporte, follow_redirects=True) as cliente:
        with pytest.raises(RedeOidcRecusada):
            cliente.get("https://login.example.test/")
    assert len(respostas) == 1 and respostas[0].is_closed


def test_transporte_real_mantem_tls_e_sem_pool_compartilhado(monkeypatch, politica):
    configuracoes, pools = [], []

    class Pool:
        def __init__(self, **kwargs):
            configuracoes.append(kwargs)
            pools.append(self)
            self.fechado = False

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.fechado = True

        def handle_request(self, request):
            assert request.url.host == b"93.184.216.34"
            assert request.extensions["sni_hostname"] == "login.example.test"
            return httpcore.Response(200, content=[b"{}"])

    monkeypatch.setattr(httpcore, "ConnectionPool", Pool)
    with httpx.Client(transport=TransporteOidc(politica, resolver=lambda *_: ("93.184.216.34",))) as cliente:
        for _ in range(2):
            assert cliente.get("https://login.example.test/").json() == {}
    assert len(pools) == 2 and all(p.fechado for p in pools)
    for config in configuracoes:
        assert config["ssl_context"].verify_mode == ssl.CERT_REQUIRED
        assert config["ssl_context"].check_hostname
        assert config["proxy"] is None
        assert config["http2"] is False
        assert config["max_keepalive_connections"] == 0
        assert config["retries"] == 0


@pytest.mark.parametrize("falha", [httpcore.ConnectError, httpcore.ReadTimeout, httpcore.RemoteProtocolError])
def test_falha_de_rede_fecha_pool_e_nao_divulga_detalhes(monkeypatch, politica, falha):
    fechados = []

    class Pool:
        def __init__(self, **_):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            fechados.append(True)

        def handle_request(self, _):
            raise falha("https://segredo-remoto.test/token?code=segredo")

    monkeypatch.setattr(httpcore, "ConnectionPool", Pool)
    with httpx.Client(transport=TransporteOidc(politica, resolver=lambda *_: ("93.184.216.34",))) as cliente:
        with pytest.raises(RedeOidcRecusada) as erro:
            cliente.get("https://login.example.test/")
    assert str(erro.value) == "Nao foi possivel concluir a conexao HTTPS OIDC"
    assert erro.value.__suppress_context__
    assert fechados == [True]


def test_orcamento_unico_atravessa_conexao_tls_escrita_e_leituras(monkeypatch):
    agora, vistos = [100.0], []
    monkeypatch.setattr(oidc_rede.time, "monotonic", lambda: agora[0])

    class Socket:
        def settimeout(self, valor):
            vistos.append(("write_timeout", valor))

        def sendall(self, dados):
            vistos.append(("sendall", dados))
            agora[0] += 0.25

    class Fluxo(httpcore.NetworkStream):
        def read(self, max_bytes, timeout=None):
            vistos.append(("read", timeout))
            agora[0] += 0.5
            return b"x"

        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            vistos.append(("tls", timeout))
            agora[0] += 0.5
            return self

        def get_extra_info(self, info):
            return Socket() if info == "socket" else None

        def close(self):
            vistos.append(("close", None))

    def conectar(_self, host, port, timeout=None, **_):
        vistos.append(("connect", timeout))
        agora[0] += 0.25
        return Fluxo()

    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", conectar)
    fluxo = oidc_rede._RedeComPrazo(oidc_rede._PrazoRede(102.0)).connect_tcp("93.184.216.34", 443)
    fluxo = fluxo.start_tls(ssl.create_default_context(), "login.example.test")
    fluxo.write(b"GET / HTTP/1.1")
    assert fluxo.read(1) == b"x"
    with pytest.raises(RedeOidcRecusada, match="Tempo"):
        fluxo.read(1)
    fluxo.close()
    assert vistos == [("connect", 2.0), ("tls", 1.75), ("write_timeout", 1.25),
                      ("sendall", b"GET / HTTP/1.1"), ("read", 1.0), ("read", 0.5), ("close", None)]
