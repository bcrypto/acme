import base64
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.provided import ProviderPrivateKey
from cryptography.x509.oid import NameOID


def b64url_decode(data: str) -> bytes:
    """Декодирование base64url без паддинга."""
    # восстановить паддинг
    padding = 4 - (len(data) % 4)
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)

# Load our key. Raw bign material uses the curve name, not "bign".
pk = b64url_decode("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
key = ProviderPrivateKey.from_private_bytes(pk, "bign-curve256v1")

# BPKI ca1 requires countryName. CN and SAN are the ACME names.
csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "BY"),
    x509.NameAttribute(NameOID.COMMON_NAME, "acme.test"),
])).add_extension(
    x509.SubjectAlternativeName([
        # Describe what sites we want this certificate for.
        x509.DNSName("acme.test"),
    ]),
    critical=False,
# Sign the CSR with our private key.
).sign(key, hashes.Provided("belt-hash", 32, 32))

der = csr.public_bytes(serialization.Encoding.DER)
print(base64.b64encode(der).decode())
out = Path(__file__).resolve().parent / "data" / "csr.der"
out.write_bytes(der)