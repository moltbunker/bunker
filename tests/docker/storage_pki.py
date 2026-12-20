"""Issue short-lived credentials for the disposable storage Docker lab."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


_VOTERS = {"n1", "n2", "n3"}
_CLIENTS = {"client", "restore"}


def _write(path: Path, data: bytes):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
        file.write(data)


def _certificate(name: str, key: Ed25519PrivateKey):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=4))
    )


def _usage(ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not ca, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
        encipher_only=False, decipher_only=False,
    )


def issue(root: Path, hosts: dict[str, str]):
    """Create each node's private fixture files once, with separate API and Raft roots."""
    if set(hosts) != _VOTERS | _CLIENTS | {"connector"}:
        raise ValueError("unexpected storage fixture participants")
    if root.is_symlink() or not root.is_dir() or root.stat().st_mode & 0o077:
        raise ValueError("expected a private, disposable test directory")
    addresses = {name: ip_address(host) for name, host in hosts.items()}
    for name in sorted(hosts):
        (root / name).mkdir(mode=0o700)

    for prefix, members in (("", set(hosts)), ("peer-", _VOTERS)):
        # No CA signing key is written to disk or handed to any container.
        ca_key = Ed25519PrivateKey.generate()
        ca_name = f"bunker-test-{prefix}root"
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_name)])
        ca = (
            _certificate(ca_name, ca_key)
            .issuer_name(issuer)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(_usage(True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, None)
        )
        for name in sorted(members):
            uses = []
            if name in _CLIENTS or prefix:
                uses.append(ExtendedKeyUsageOID.CLIENT_AUTH)
            if name not in _CLIENTS:
                uses.append(ExtendedKeyUsageOID.SERVER_AUTH)
            key = Ed25519PrivateKey.generate()
            cert = (
                _certificate(name, key)
                .issuer_name(issuer)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(_usage(False), critical=True)
                .add_extension(x509.ExtendedKeyUsage(uses), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(addresses[name])]), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, None)
            )
            folder = root / name
            _write(folder / (prefix + "ca.pem"), ca.public_bytes(serialization.Encoding.PEM))
            _write(folder / (prefix + "cert.pem"), cert.public_bytes(serialization.Encoding.PEM))
            _write(folder / (prefix + "key.pem"), key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ))


def fingerprint(folder: Path) -> str:
    """Return the lower-case SHA-256 pin of the API certificate's DER SPKI."""
    cert = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return sha256(spki).hexdigest()
