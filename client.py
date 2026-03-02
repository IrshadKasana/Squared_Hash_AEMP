import socket
import os
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from utils import *

HOST = "127.0.0.1"
PORT = 5000

# ----------------------------
# Load keys and certificates
# ----------------------------

client_private = load_private_key("client.key")
client_cert = load_certificate("client.crt")
ca_cert = load_certificate("ca.crt")

sock = socket.socket()
sock.connect((HOST, PORT))

# ============================
# STS HANDSHAKE
# ============================

# 1️⃣ Generate client ephemeral key
client_eph_private = ec.generate_private_key(ec.SECP256R1())
client_eph_public = client_eph_private.public_key()
client_eph_bytes = client_eph_public.public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo
)

send_message(sock, client_eph_bytes)

# 2️⃣ Receive server ephemeral, certificate, signature
server_eph_bytes = recv_message(sock)
server_cert_bytes = recv_message(sock)
server_signature = recv_message(sock)

server_cert = x509.load_pem_x509_certificate(server_cert_bytes)
verify_certificate(server_cert, ca_cert)

server_eph_public = serialization.load_pem_public_key(server_eph_bytes)

# 3️⃣ Verify server handshake signature
data_to_sign = client_eph_bytes + server_eph_bytes
server_public = server_cert.public_key()

server_public.verify(
    server_signature,
    data_to_sign,
    ec.ECDSA(hashes.SHA256())
)

# 4️⃣ Send client certificate + signature
client_signature = client_private.sign(
    data_to_sign,
    ec.ECDSA(hashes.SHA256())
)

send_message(sock, client_cert.public_bytes(serialization.Encoding.PEM))
send_message(sock, client_signature)

# 5️⃣ Derive session key
shared_secret = client_eph_private.exchange(ec.ECDH(), server_eph_public)
session_key = derive_session_key(shared_secret)
aes = AESGCM(session_key)

print("Secure channel established with Non-Repudiation enabled.\n")

# ============================
# SECURE CHAT WITH SIGNATURES
# ============================

while True:
    msg = input("Client: ").encode()

    # -------- Sign message (Non-Repudiation) --------
    signature = client_private.sign(
        msg,
        ec.ECDSA(hashes.SHA256())
    )

    # Attach signature length + signature + message
    payload = len(signature).to_bytes(4, 'big') + signature + msg

    nonce = os.urandom(12)
    ciphertext = aes.encrypt(nonce, payload, None)

    send_message(sock, nonce + ciphertext)

    # -------- Receive server response --------
    encrypted = recv_message(sock)
    if encrypted is None:
        break

    nonce = encrypted[:12]
    ciphertext = encrypted[12:]
    decrypted = aes.decrypt(nonce, ciphertext, None)

    # Extract signature and message
    sig_len = int.from_bytes(decrypted[:4], 'big')
    server_signature = decrypted[4:4+sig_len]
    server_message = decrypted[4+sig_len:]

    # -------- Verify server signature --------
    try:
        server_public.verify(
            server_signature,
            server_message,
            ec.ECDSA(hashes.SHA256())
        )
        print("✔ Signature Verified (Server cannot deny)")
        print("Server:", server_message.decode())
    except Exception:
        print("❌ Signature Verification FAILED — Possible Tampering")