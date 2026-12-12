"""Vérifie les trois correctifs Python dans chaque image finale sans accès externe."""

import imaplib
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.cookies import CookieError, Morsel
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def check_imap() -> None:
    """Un tampon non vide doit interrompre la transition TLS avant toute connexion."""
    client = Mock(spec=imaplib.IMAP4)
    client.capabilities = ("STARTTLS",)
    client._tls_established = False
    client._simple_command.return_value = ("OK", [])
    client._readbuf = [b"x"]
    client.abort = imaplib.IMAP4.abort
    context = Mock(spec=ssl.SSLContext)
    try:
        imaplib.IMAP4.starttls(client, context)
    except imaplib.IMAP4.abort:
        client._simple_command.assert_called_once_with("STARTTLS")
        context.wrap_socket.assert_not_called()
    else:
        raise AssertionError("IMAP a conservé des données antérieures à TLS")


def check_cookie() -> None:
    cookie = Morsel()
    cookie["path"] = "/valid"
    try:
        cookie["path"] = "/invalid;"
    except CookieError:
        return
    raise AssertionError("Le séparateur réservé a été accepté dans le chemin du cookie")


def check_tls(directory: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=5))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    chain, private = directory / "cert.pem", directory / "key.pem"
    chain.write_bytes(cert.public_bytes(pem))
    private.write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(chain, private)
    with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(1) as pool:
        listener.settimeout(5)
        port = listener.getsockname()[1]

        def serve() -> None:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5)
                with server.wrap_socket(conn, server_side=True):
                    pass

        valid = pool.submit(serve)
        actual = ssl.get_server_certificate(("localhost", port), ca_certs=chain, timeout=5)
        valid.result()
        assert actual == chain.read_text(encoding="ascii")

        rejected = pool.submit(serve)
        try:
            ssl.get_server_certificate(("127.0.0.1", port), ca_certs=chain, timeout=5)
        except ssl.SSLCertVerificationError as error:
            if error.verify_code != 64:  # X509_V_ERR_IP_ADDRESS_MISMATCH
                raise
        else:
            raise AssertionError("Le certificat de localhost a été accepté pour une autre identité")
        try:
            rejected.result()
        except ssl.SSLError:
            pass  # Le client interrompt la négociation lorsque le nom est incorrect.


if __name__ == "__main__":
    print(sys.version)
    check_imap()
    print("CVE-2026-115559 OK — transition IMAP interrompue avec tampon non vide")
    check_cookie()
    print("CVE-2026-16052 OK — séparateur réservé refusé")
    with TemporaryDirectory() as tmp:
        check_tls(Path(tmp))
    print("CVE-2026-19552 OK — nom valide accepté, autre identité refusée")
