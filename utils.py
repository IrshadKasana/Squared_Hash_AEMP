import struct
import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec


# ----------------------------
# Certificate Utilities
# ----------------------------

def load_private_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def load_certificate(path):
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())

def verify_certificate(cert, ca_cert):
    ca_public = ca_cert.public_key()
    ca_public.verify(
        cert.signature,
        cert.tbs_certificate_bytes,
        ec.ECDSA(cert.signature_hash_algorithm)
    )


# ----------------------------
# Key Derivation
# ----------------------------

def derive_session_key(shared_secret):
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"STS-Session-Key"
    )
    return hkdf.derive(shared_secret)


# ----------------------------
# TCP Framing (Length Prefix)
# ----------------------------

def send_message(sock, data):
    sock.sendall(struct.pack("!I", len(data)) + data)

def recv_message(sock):
    raw_len = recvall(sock, 4)
    if not raw_len:
        return None
    msg_len = struct.unpack("!I", raw_len)[0]
    return recvall(sock, msg_len)

def recvall(sock, n):
    data = b''
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return None
        data += packet
    return data