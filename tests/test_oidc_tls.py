"""Prova TLS real do transporte: socket local, certificado e SNI do hostname.

Somente o teste permite loopback por monkeypatch; a politica de produto o nega.
"""
import ssl
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Event, Thread

import httpx2 as httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from govweb import oidc_rede
from govweb.oidc_rede import PoliticaRedeOidc, RedeOidcRecusada, TransporteOidc


@pytest.fixture
def certificados(tmp_path):
    def gerar(nome_certificado):
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Farol CA descartavel")])
        agora = datetime.now(UTC)
        ca = (x509.CertificateBuilder().subject_name(ca_nome).issuer_name(ca_nome)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(agora - timedelta(minutes=1)).not_valid_after(agora + timedelta(hours=1))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .sign(ca_key, hashes.SHA256()))
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nome_certificado)]))
                .issuer_name(ca_nome).public_key(server_key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(agora - timedelta(minutes=1))
                .not_valid_after(agora + timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(nome_certificado)]), critical=False)
                .sign(ca_key, hashes.SHA256()))
        ca_path, cert_path, key_path = (tmp_path / n for n in ("ca.pem", "cert.pem", "key.pem"))
        ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(server_key.private_bytes(serialization.Encoding.PEM,
                                                    serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
        return ca_path, cert_path, key_path
    return gerar


@pytest.mark.parametrize("nome_certificado", ["login.example.test", "outro.example.test"])
def test_tls_valida_hostname_original_com_socket_fixado(certificados, monkeypatch, nome_certificado):
    ca_path, cert_path, key_path = certificados(nome_certificado)
    vistos, sni = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            vistos.append(self.headers["Host"])
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.load_cert_chain(cert_path, key_path)
    contexto.set_servername_callback(lambda _sock, name, _context: sni.append(name))
    server.socket = contexto.wrap_socket(server.socket, server_side=True)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    porta = server.server_port
    politica = PoliticaRedeOidc(("login.example.test",), portas=(porta,))
    monkeypatch.setattr(PoliticaRedeOidc, "validar_ip", lambda _self, valor: valor)
    transporte = TransporteOidc(politica, ca_file=str(ca_path), resolver=lambda *_: ("127.0.0.1",))
    try:
        with httpx.Client(transport=transporte) as cliente:
            if nome_certificado == "login.example.test":
                assert cliente.get(f"https://login.example.test:{porta}/jwks").json() == {}
                assert vistos == [f"login.example.test:{porta}"]
            else:
                with pytest.raises(RedeOidcRecusada):
                    cliente.get(f"https://login.example.test:{porta}/jwks")
                assert vistos == []
        assert sni == ["login.example.test"]
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


@pytest.mark.parametrize("etapa", ["cabecalho", "corpo"])
def test_deadline_absoluto_interrompe_resposta_tls_gotejada(certificados, monkeypatch, etapa):
    ca_path, cert_path, key_path = certificados("login.example.test")
    encerrar, iniciou = Event(), Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            iniciou.set()
            try:
                if etapa == "cabecalho":
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Lento: ")
                else:
                    self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n")
                # Cada byte chega antes do timeout de inatividade. O prazo
                # absoluto deve encerrar mesmo sem completar os cabecalhos.
                while not encerrar.wait(0.03):
                    self.wfile.write(b"x")
                    self.wfile.flush()
            except (OSError, ssl.SSLError):
                pass

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.load_cert_chain(cert_path, key_path)
    server.socket = contexto.wrap_socket(server.socket, server_side=True)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    politica = PoliticaRedeOidc(("login.example.test",), portas=(server.server_port,))
    monkeypatch.setattr(PoliticaRedeOidc, "validar_ip", lambda _self, valor: valor)
    monkeypatch.setattr(oidc_rede, "_PRAZO_REDE", 0.2)
    transporte = TransporteOidc(politica, ca_file=str(ca_path), resolver=lambda *_: ("127.0.0.1",))
    try:
        with httpx.Client(transport=transporte) as cliente:
            inicio = time.monotonic()
            with pytest.raises(RedeOidcRecusada):
                cliente.get(f"https://login.example.test:{server.server_port}/token")
            duracao = time.monotonic() - inicio
            assert iniciou.is_set()
            assert 0.15 <= duracao < 1.0
    finally:
        encerrar.set()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
