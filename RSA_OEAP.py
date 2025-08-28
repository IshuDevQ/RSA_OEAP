# app_rsa_oaep_streamlit.py
# Streamlit UI for RSAES-OAEP (SHA-256) demo
# Python 3.7+ compatible — download buttons removed

import streamlit as st
import secrets
import hashlib
import math
import base64
import json
from typing import Tuple, Dict, Any

# -------------------------------
# RSA-OAEP IMPLEMENTATION (single-file)
# -------------------------------

# ---------- Number theory ----------
def egcd(a: int, b: int):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def inv_mod(a: int, m: int) -> int:
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("No inverse")
    return x % m

def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    for p in small:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        skip = False
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                skip = True
                break
        if skip:
            continue
        return False
    return True

def randbits(bits: int) -> int:
    if bits < 2:
        raise ValueError("bits must be >= 2")
    n = secrets.randbits(bits - 1) | (1 << (bits - 2))
    n = (n << 1) | 1
    return n

def randprime(bits: int) -> int:
    while True:
        c = randbits(bits)
        if is_probable_prime(c):
            return c

# ---------- Key generation ----------
def generate_keypair(bits: int = 2048, e: int = 65537) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    if bits < 1024:
        raise ValueError("Use >= 1024 bits for demo; 2048+ recommended")
    p = randprime(bits // 2)
    q = randprime(bits // 2)
    while q == p:
        q = randprime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    if math.gcd(e, phi) != 1:
        return generate_keypair(bits, e)
    d = inv_mod(e, phi)
    return (n, e), (n, d)

# ---------- RFC 8017 primitives ----------
def i2osp(x: int, xLen: int) -> bytes:
    if x < 0 or x >= 256 ** xLen:
        raise ValueError("integer too large")
    return x.to_bytes(xLen, 'big')

def os2ip(x: bytes) -> int:
    return int.from_bytes(x, 'big')

def mgf1(seed: bytes, maskLen: int, hashfn=hashlib.sha256) -> bytes:
    hLen = hashfn().digest_size
    T = b''
    for counter in range(0, math.ceil(maskLen / hLen)):
        T += hashfn(seed + i2osp(counter, 4)).digest()
    return T[:maskLen]

# ---------- OAEP (SHA-256) ----------
def oaep_encode(M: bytes, k: int, label: bytes = b"", hashfn=hashlib.sha256) -> bytes:
    hLen = hashfn().digest_size
    lHash = hashfn(label).digest()
    if k < 2 * hLen + 2:
        raise ValueError("modulus too short for OAEP")
    if len(M) > k - 2 * hLen - 2:
        raise ValueError("message too long")
    PS = b'\x00' * (k - len(M) - 2 * hLen - 2)
    DB = lHash + PS + b'\x01' + M
    seed = secrets.token_bytes(hLen)
    dbMask = mgf1(seed, k - hLen - 1, hashfn)
    maskedDB = bytes(x ^ y for x, y in zip(DB, dbMask))
    seedMask = mgf1(maskedDB, hLen, hashfn)
    maskedSeed = bytes(x ^ y for x, y in zip(seed, seedMask))
    EM = b'\x00' + maskedSeed + maskedDB
    return EM

def oaep_decode(EM: bytes, k: int, label: bytes = b"", hashfn=hashlib.sha256) -> bytes:
    hLen = hashfn().digest_size
    if len(EM) != k or k < 2 * hLen + 2:
        raise ValueError("decryption error")
    Y = EM[0]
    maskedSeed = EM[1:1 + hLen]
    maskedDB = EM[1 + hLen:]
    seedMask = mgf1(maskedDB, hLen, hashfn)
    seed = bytes(x ^ y for x, y in zip(maskedSeed, seedMask))
    dbMask = mgf1(seed, len(maskedDB), hashfn)
    DB = bytes(x ^ y for x, y in zip(maskedDB, dbMask))
    lHash = hashfn(label).digest()
    if Y != 0 or DB[:hLen] != lHash:
        raise ValueError("decryption error")
    idx = DB.find(b'\x01', hLen)
    if idx == -1:
        raise ValueError("decryption error")
    M = DB[idx + 1:]
    return M

# ---------- RSAES-OAEP encrypt/decrypt ----------
def rsa_encrypt_oaep(M: bytes, pubkey: Tuple[int, int], label: bytes = b"") -> bytes:
    n, e = pubkey
    k = (n.bit_length() + 7) // 8
    EM = oaep_encode(M, k, label)
    m = os2ip(EM)
    c = pow(m, e, n)
    C = i2osp(c, k)
    return C

def rsa_decrypt_oaep(C: bytes, privkey: Tuple[int, int], label: bytes = b"") -> bytes:
    n, d = privkey
    k = (n.bit_length() + 7) // 8
    if len(C) != k:
        raise ValueError("decryption error")
    c = os2ip(C)
    m = pow(c, d, n)
    EM = i2osp(m, k)
    return oaep_decode(EM, k, label)

# -------------------------------
# STREAMLIT UI
# -------------------------------

st.set_page_config(page_title="RSA-OAEP Demo", layout="wide")

st.title("RSA-OAEP (SHA-256) Demo")
st.caption("Generate keys, encrypt with OAEP, and decrypt — pure Python, no external crypto libraries.")

# Initialize session state
if "pub" not in st.session_state:
    st.session_state.pub = None
if "priv" not in st.session_state:
    st.session_state.priv = None
if "cipher" not in st.session_state:
    st.session_state.cipher = None
if "label" not in st.session_state:
    st.session_state.label = b""
if "bits" not in st.session_state:
    st.session_state.bits = 2048
if "e" not in st.session_state:
    st.session_state.e = 65537

# Sidebar controls
st.sidebar.header("Key Generation")
bits = st.sidebar.selectbox("Modulus size (bits)", options=[1024, 2048, 3072, 4096], index=1)
e = st.sidebar.number_input("Public exponent (e)", min_value=3, value=65537, step=2)

label_text = st.sidebar.text_input("Label (associated data)", value="context")
label_bytes = label_text.encode("utf-8")
st.session_state.label = label_bytes

col_btn1, col_btn2 = st.sidebar.columns(2)
if col_btn1.button("Generate Keypair"):
    try:
        pub, priv = generate_keypair(bits=bits, e=int(e))
        st.session_state.pub = pub
        st.session_state.priv = priv
        st.session_state.bits = bits
        st.session_state.e = int(e)
        st.session_state.cipher = None
        st.success("Keypair generated.")
    except Exception as ex:
        st.error(f"Key generation failed: {ex}")

if col_btn2.button("Clear Keys"):
    st.session_state.pub = None
    st.session_state.priv = None
    st.session_state.cipher = None
    st.info("Cleared.")

# Main layout
left, right = st.columns([3, 2])

with left:
    st.subheader("Message")
    message = st.text_area("Enter message to encrypt", height=150, value="RSA OAEP demo in pure Python.")
    message_bytes = message.encode("utf-8")

    if st.session_state.pub is not None:
        n, e_val = st.session_state.pub
        k = (n.bit_length() + 7) // 8
        hLen = hashlib.sha256().digest_size
        max_len = k - 2 * hLen - 2
        st.caption(f"Max OAEP message length for this key (SHA-256): {max_len} bytes")

        encrypt_col1, encrypt_col2 = st.columns(2)
        with encrypt_col1:
            if st.button("Encrypt"):
                try:
                    if len(message_bytes) > max_len:
                        st.error(f"Message too long for OAEP. Reduce to ≤ {max_len} bytes.")
                    else:
                        C = rsa_encrypt_oaep(message_bytes, st.session_state.pub, label=st.session_state.label)
                        st.session_state.cipher = C
                        st.success("Encrypted.")
                except Exception as ex:
                    st.error(f"Encryption failed: {ex}")

        with encrypt_col2:
            if st.button("Decrypt"):
                try:
                    if st.session_state.cipher is None:
                        st.warning("No ciphertext yet. Encrypt first.")
                    else:
                        P = rsa_decrypt_oaep(st.session_state.cipher, st.session_state.priv, label=st.session_state.label)
                        st.success("Decrypted.")
                        st.text_area("Decrypted Plaintext", value=P.decode("utf-8", errors="replace"), height=120)
                except Exception as ex:
                    st.error(f"Decryption failed: {ex}")
    else:
        st.info("Generate a keypair in the sidebar to enable encryption/decryption.")

with right:
    st.subheader("Keys")
    if st.session_state.pub is not None and st.session_state.priv is not None:
        n, e_val = st.session_state.pub
        n_bits = n.bit_length()
        d = st.session_state.priv[1]
        d_bits = d.bit_length()

        with st.expander("Public Key (n, e)"):
            st.write(f"**n (bits):** {n_bits}")
            st.write("**n (decimal):**")
            st.code(str(n))
            st.write("**e (decimal):**")
            st.code(str(e_val))

        with st.expander("Private Key (n, d)"):
            st.write(f"**d (bits):** {d_bits}")
            st.write("**d (decimal):**")
            st.code(str(d))
    else:
        st.info("No keys generated yet.")

    st.subheader("Ciphertext")
    if st.session_state.cipher is not None:
        C = st.session_state.cipher
        st.write(f"Length (bytes): {len(C)}")
        st.write("Base64:")
        st.code(base64.b64encode(C).decode("ascii"))
        with st.expander("Hex"):
            st.code(C.hex())
    else:
        st.info("No ciphertext to show yet.")

# Footer notes
st.markdown("""---
**Notes**
- RSA-OAEP maximum plaintext size = `k - 2*hLen - 2` bytes (for SHA-256, `hLen = 32`).
- This is a demo implementation (no CRT/blinding/constant-time padding checks). For production, use a vetted crypto library.
""")