"""Create a self-signed TLS certificate for the nginx proxy (run by the `certgen` compose service).

Regenerates only when the certificate is missing, expires within 30 days, or no longer covers
the names in CERT_HOSTNAMES (comma separated hostnames and IPs).
"""
from __future__ import annotations

import ipaddress
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

VALID_DAYS = 825


def wanted_names() -> list[str]:
    raw = os.environ.get("CERT_HOSTNAMES", "localhost,127.0.0.1")
    return [n.strip().lower() for n in raw.split(",") if n.strip()]


def _san(names: list[str]) -> x509.SubjectAlternativeName:
    entries: list[x509.GeneralName] = []
    for n in names:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            entries.append(x509.DNSName(n))
    return x509.SubjectAlternativeName(entries)


def current_names(cert: x509.Certificate) -> set[str]:
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return {str(v).lower() for v in san.get_values_for_type(x509.DNSName)} | \
           {str(v) for v in san.get_values_for_type(x509.IPAddress)}


def needs_new(cert_path: Path, names: list[str]) -> str | None:
    if not cert_path.exists():
        return "no certificate yet"
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    if cert.not_valid_after_utc - datetime.now(UTC) < timedelta(days=30):
        return "certificate expires soon"
    if current_names(cert) != set(names):
        return f"host names changed (had {sorted(current_names(cert))})"
    return None


def generate(cert_path: Path, key_path: Path, names: list[str]) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0]),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MasterBlaster 2.0 (self-signed)")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=VALID_DAYS))
            .add_extension(_san(names), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                         data_encipherment=False, key_agreement=True, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    os.chmod(key_path, 0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def main() -> int:
    out = Path(os.environ.get("CERT_DIR", "/certs"))
    out.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = out / "tls.crt", out / "tls.key"
    names = wanted_names()
    reason = needs_new(cert_path, names) if key_path.exists() else "no key yet"
    if reason is None:
        print(f"certificate is current for {names}")
        return 0
    generate(cert_path, key_path, names)
    fp = x509.load_pem_x509_certificate(cert_path.read_bytes()).fingerprint(hashes.SHA256()).hex(":").upper()
    print(f"new self-signed certificate ({reason}) for {names}\nSHA-256 fingerprint: {fp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
