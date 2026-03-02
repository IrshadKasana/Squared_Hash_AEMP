import socket
import os
import struct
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

server_private = load_private_key("server.key")
server_cert = load_certificate("server.crt")
ca_cert = load_certificate("ca.crt")

sock = socket.socket()
sock.bind((HOST, PORT))
sock.listen(1)

print("Server listening...")
conn, addr = sock.accept()
print("Connected:", addr)

# ============================
# STS HANDSHAKE
# ============================

# 1️⃣ Receive client ephemeral public key
client_eph_bytes = recv_message(conn)
client_eph_public = serialization.load_pem_public_key(client_eph_bytes)

# 2️⃣ Generate server ephemeral key
server_eph_private = ec.generate_private_key(ec.SECP256R1())
server_eph_public = server_eph_private.public_key()
server_eph_bytes = server_eph_public.public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo
)

# 3️⃣ Sign handshake transcript
data_to_sign = client_eph_bytes + server_eph_bytes
signature = server_private.sign(
    data_to_sign,
    ec.ECDSA(hashes.SHA256())
)

# 4️⃣ Send server ephemeral + certificate + signature
send_message(conn, server_eph_bytes)
send_message(conn, server_cert.public_bytes(serialization.Encoding.PEM))
send_message(conn, signature)

# 5️⃣ Receive client certificate and signature
client_cert_bytes = recv_message(conn)
client_signature = recv_message(conn)

client_cert = x509.load_pem_x509_certificate(client_cert_bytes)
verify_certificate(client_cert, ca_cert)

client_public = client_cert.public_key()

# Verify client handshake signature
client_public.verify(
    client_signature,
    data_to_sign,
    ec.ECDSA(hashes.SHA256())
)

# 6️⃣ Derive session key
shared_secret = server_eph_private.exchange(ec.ECDH(), client_eph_public)
session_key = derive_session_key(shared_secret)
aes = AESGCM(session_key)

print("Secure channel established with Non-Repudiation enabled.\n")

# ============================
# SECURE CHAT WITH SIGNATURES
# ============================

while True:
    encrypted = recv_message(conn)
    if encrypted is None:
        break

    nonce = encrypted[:12]
    ciphertext = encrypted[12:]

    decrypted = aes.decrypt(nonce, ciphertext, None)

    # -------- Extract signature + message --------
    sig_len = int.from_bytes(decrypted[:4], 'big')
    signature = decrypted[4:4+sig_len]
    message = decrypted[4+sig_len:]

    # -------- Verify signature (Non-Repudiation Check) --------
    try:
        client_public.verify(
            signature,
            message,
            ec.ECDSA(hashes.SHA256())
        )
        print("✔ Signature Verified (Client cannot deny)")
        print("Client:", message.decode())
    except Exception:
        print("❌ Signature Verification FAILED — Impersonation or Tampering Detected")
        continue

    # -------- Server reply --------
    reply = input("Server: ").encode()

    # Sign reply
    reply_signature = server_private.sign(
        reply,
        ec.ECDSA(hashes.SHA256())
    )

    payload = len(reply_signature).to_bytes(4, 'big') + reply_signature + reply

    nonce = os.urandom(12)
    ciphertext = aes.encrypt(nonce, payload, None)

    send_message(conn, nonce + ciphertext)