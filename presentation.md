---
marp: true
theme: default
class: lead
paginate: true
backgroundColor: #0f172a
color: #f1f5f9
style: |
  section {
    font-family: 'Segoe UI', 'Roboto', sans-serif;
  }
  h1, h2 {
    color: #38bdf8;
  }
  strong {
    color: #22d3ee;
  }
---

# 🔐 Secure End-to-End Chat System  
### Custom STS Key Exchange + Non-Repudiation  

**Course:** Information Security  
**Authors:** Your Name  
**Protocol:** Custom Station-to-Station (STS)  

---

# 🏛 Certificate Authority (CA) Architecture

## Trust Model


          Root CA
      (Self-Signed Cert)
             |
   ---------------------
   |                   |


   
### Process

1. Generate Root CA (ca.key, ca.crt)
2. Server & Client generate key pairs
3. CSR created
4. CA signs certificates
5. Both verify certificate chain

### Verification Formula

\[
Verify_{CA\_pub}( Signature_{CA}(Cert) ) = True
\]

✔ Establishes authenticated identity  
✔ Prevents MITM attacks  

---

# 🔑 Station-to-Station (STS) Protocol

## Why STS?

TLS Not Allowed ❌  
Custom Secure Authenticated Key Exchange Required ✅  

---

## STS Flow

Where:

\[
K = (g^b)^a = (g^a)^b = g^{ab}
\]

\[
SessionKey = HKDF(K)
\]

---

## Mathematical Security

- ECDH provides forward secrecy
- Digital Signature binds identity

\[
Signature = Sign_{PrivateKey}(H(g^a || g^b))
\]

✔ Mutual Authentication  
✔ Forward Secrecy  
✔ No TLS used  

---

# 🔒 Secure Message Exchange

After STS:

\[
SessionKey = HKDF(ECDH\_SharedSecret)
\]

Encryption:

\[
Ciphertext = AES\_GCM(SessionKey, Message)
\]

---

## Final Message Format


Message Signing:

\[
\sigma = Sign_{SenderPrivate}(H(Message))
\]

Verification:

\[
Verify_{SenderPublic}(\sigma, Message)
\]

✔ Confidentiality  
✔ Integrity  
✔ Authentication  

---

# 🛡 Non-Repudiation Mechanism

## Why AES alone is insufficient?

AES uses shared key → Both parties can forge  

## Our Solution:

Each message digitally signed.


---

## Non-Repudiation Guarantee

Only private key holder can produce:

\[
\sigma = (r,s)
\]

ECDSA Verification:

\[
s^{-1}(H(m))G + s^{-1}(r)Q = R
\]

If valid → Sender cannot deny.

---

# 🧪 Live Demonstration Strategy

## 1️⃣ Normal Message
✔ Signature Verified  

## 2️⃣ Tampered Message
❌ Signature Verification Failed  

## 3️⃣ Impersonation Attempt
❌ Invalid Signature  

---

## Tools & Techniques

| Component | Technology |
|------------|------------|
| Key Exchange | ECDH (SECP256R1) |
| Authentication | ECDSA |
| KDF | HKDF-SHA256 |
| Encryption | AES-256-GCM |
| Certificate Mgmt | OpenSSL |
| Implementation | Python + cryptography |

---

# 🧠 System Security Properties

| Property | Achieved? |
|------------|-----------|
| Confidentiality | ✅ AES-GCM |
| Integrity | ✅ GCM Tag + Signature |
| Authentication | ✅ Certificates |
| Forward Secrecy | ✅ Ephemeral ECDH |
| Non-Repudiation | ✅ Message-Level Signature |
| TLS Used? | ❌ No |

---

# 📌 Final Architecture
