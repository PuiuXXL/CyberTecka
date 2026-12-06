#!/usr/bin/env python3
"""Referinta independenta AHPQ2-LAB-2 si generatorul de vectori (README §16.0).

Implementare separata, in Python, a tuturor operatiilor din profil, fara a
reutiliza codul Rust de productie:

- SHA-3/SHAKE/SHA-2/HMAC: `hashlib` si `hmac` din biblioteca standard;
- HKDF (RFC 5869): implementat aici peste `hmac`;
- X25519 (RFC 7748): ladder Montgomery scris aici, verificat pe §6.1;
- AES-256-GCM (NIST SP 800-38D): AES si GHASH scrise aici, verificate pe un
  vector NIST cunoscut;
- produsele matriceale: NumPy int64, comparate cu acumulare scalara Python.

Cheile si seed-urile de aici sunt PUBLICE si exclusiv pentru teste. Acest
script nu demonstreaza securitatea protocolului.

Utilizare:
    python3 ahpq_ref.py --out ../../crates/ahpq/tests/vectors/AHPQ2-LAB-2-vectors.json
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys

try:
    import numpy as np
except ImportError:  # pragma: no cover
    np = None

N, K, Q = 640, 16, 32768
MASK = 0x7FFF


def be16(x: int) -> bytes:
    return struct.pack(">H", x)


def be32(x: int) -> bytes:
    return struct.pack(">I", x)


def be64(x: int) -> bytes:
    return struct.pack(">Q", x)


def lp(x: bytes) -> bytes:
    return be32(len(x)) + x


def sha3_256(*parts: bytes) -> bytes:
    return hashlib.sha3_256(b"".join(parts)).digest()


def sha3_512(*parts: bytes) -> bytes:
    return hashlib.sha3_512(b"".join(parts)).digest()


def sha256(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def sha384(*parts: bytes) -> bytes:
    return hashlib.sha384(b"".join(parts)).digest()


def shake256(data: bytes, n: int) -> bytes:
    return hashlib.shake_256(data).digest(n)


def hmac384(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha384).digest()


# --- HKDF-SHA384 (RFC 5869) --------------------------------------------------


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac384(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac384(prk, t, info, bytes([i]))
        out += t
        i += 1
    return out[:length]


def expand(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    info = b"AHPQ2" + be16(length) + lp(label) + lp(context)
    return hkdf_expand(secret, info, length)


# --- X25519 (RFC 7748) -------------------------------------------------------

P25519 = 2**255 - 19
A24 = 121665


def _decode_scalar(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _decode_u(u: bytes) -> int:
    b = bytearray(u)
    b[31] &= 127
    return int.from_bytes(b, "little") % P25519


def x25519(k: bytes, u: bytes) -> bytes:
    scalar, x1 = _decode_scalar(k), _decode_u(u)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (scalar >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P25519, (x2 - z2) % P25519
        aa, bb = a * a % P25519, b * b % P25519
        e = (aa - bb) % P25519
        c, d = (x3 + z3) % P25519, (x3 - z3) % P25519
        da, cb = d * a % P25519, c * b % P25519
        x3 = (da + cb) ** 2 % P25519
        z3 = x1 * (da - cb) ** 2 % P25519
        x2 = aa * bb % P25519
        z2 = e * (aa + A24 * e) % P25519
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")


def x25519_base(k: bytes) -> bytes:
    return x25519(k, (9).to_bytes(32, "little"))


# --- AES-256 si GCM (FIPS 197, NIST SP 800-38D) ------------------------------


def _build_sbox() -> list[int]:
    sbox, p, q = [0] * 256, 1, 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


SBOX = _build_sbox()


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _expand_key_256(key: bytes) -> list[list[int]]:
    w = [list(key[4 * i : 4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r : 4 * r + 4], []) for r in range(15)]


def _aes_encrypt_block(rk: list[list[int]], block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, rk[0])]
    for rnd in range(1, 15):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows (coloane)
        if rnd != 14:
            out = []
            for c in range(4):
                a = s[4 * c : 4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = out
        s = [b ^ k for b, k in zip(s, rk[rnd])]
    return bytes(s)


def _gf_mul(x: int, y: int) -> int:
    r = 0xE1 << 120
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ r if v & 1 else v >> 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> int:
    def blocks(data: bytes):
        for i in range(0, len(data), 16):
            yield data[i : i + 16].ljust(16, b"\0")

    y = 0
    for blk in list(blocks(aad)) + list(blocks(ct)):
        y = _gf_mul(y ^ int.from_bytes(blk, "big"), h)
    lens = struct.pack(">QQ", 8 * len(aad), 8 * len(ct))
    return _gf_mul(y ^ int.from_bytes(lens, "big"), h)


def aes256_gcm_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> tuple[bytes, bytes]:
    assert len(key) == 32 and len(nonce) == 12
    rk = _expand_key_256(key)
    h = int.from_bytes(_aes_encrypt_block(rk, b"\0" * 16), "big")
    j0 = nonce + b"\0\0\0\1"
    ct = bytearray()
    ctr = int.from_bytes(j0[12:], "big")
    for i in range(0, len(pt), 16):
        ctr = (ctr + 1) & 0xFFFFFFFF
        ks = _aes_encrypt_block(rk, nonce + ctr.to_bytes(4, "big"))
        ct += bytes(a ^ b for a, b in zip(pt[i : i + 16], ks))
    s = _ghash(h, aad, bytes(ct))
    tag = (s ^ int.from_bytes(_aes_encrypt_block(rk, j0), "big")).to_bytes(16, "big")
    return bytes(ct), tag


def aes256_gcm_decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes, tag: bytes) -> bytes | None:
    pt = aes256_gcm_encrypt(key, nonce, ct, aad)[0]  # CTR este simetric
    _, expected = aes256_gcm_encrypt(key, nonce, pt, aad)
    return pt if hmac.compare_digest(expected, tag) else None


# --- LWE ----------------------------------------------------------------------


def expand_a(seed_a: bytes) -> list[int]:
    raw = shake256(seed_a, 2 * N * N)
    return [int.from_bytes(raw[2 * i : 2 * i + 2], "little") & MASK for i in range(N * N)]


def sample(seed: bytes, domain: bytes, count: int) -> list[int]:
    raw = shake256(seed + domain, 24 * count)
    out = []
    for i in range(count):
        base = 24 * i
        a = sum(raw[base + j] & 1 for j in range(12))
        b = sum(raw[base + 12 + j] & 1 for j in range(12))
        out.append((a - b) % Q)
    return out


def matmul(a: list[int], ar: int, ac: int, b: list[int], bc: int) -> list[int]:
    if np is not None:
        ma = np.array(a, dtype=np.int64).reshape(ar, ac)
        mb = np.array(b, dtype=np.int64).reshape(ac, bc)
        res = [int(x) % Q for x in (ma @ mb).reshape(-1)]
    else:
        res = [sum(a[i * ac + k] * b[k * bc + j] for k in range(ac)) % Q for i in range(ar) for j in range(bc)]
    # Verificare scalara independenta pe cateva pozitii (inclusiv colturile).
    for i, j in {(0, 0), (ar - 1, bc - 1), (ar // 2, bc // 3), (0, bc - 1), (ar - 1, 0)}:
        assert res[i * bc + j] == sum(a[i * ac + k] * b[k * bc + j] for k in range(ac)) % Q
    return res


def add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def ser(m: list[int]) -> bytes:
    return b"".join(struct.pack("<H", c) for c in m)


def deser(b: bytes) -> list[int]:
    out = [struct.unpack("<H", b[i : i + 2])[0] for i in range(0, len(b), 2)]
    assert all(c <= MASK for c in out)
    return out


def mu_bits(mu: bytes) -> list[int]:
    return [(mu[i // 8] >> (7 - (i % 8))) & 1 for i in range(K * K)]


def decode(w: list[int]) -> bytes:
    out = bytearray(32)
    for i, c in enumerate(w):
        out[i // 8] |= (((c + 8192) >> 14) & 1) << (7 - (i % 8))
    return bytes(out)


def keygen(seed_a: bytes, seed_s: bytes, seed_e: bytes):
    a = expand_a(seed_a)
    s = sample(seed_s, b"S", N * K)
    e = sample(seed_e, b"E", N * K)
    b = add(matmul(a, N, N, s, K), e)
    return a, s, e, b, seed_a + ser(b)


def encrypt_det(a, b, mu: bytes, coin: bytes):
    sp = sample(coin, b"Sp", K * N)
    ep = sample(coin, b"Ep", K * N)
    epp = sample(coin, b"Epp", K * K)
    u = add(matmul(sp, K, N, a, N), ep)
    v = add(add(matmul(sp, K, N, b, K), epp), [16384 * x for x in mu_bits(mu)])
    return sp, ep, epp, u, v, ser(u) + ser(v)


def kem_encaps(a, b, pk: bytes, mu: bytes):
    g = sha3_512(mu, sha3_256(pk))
    *_, u, v, ct = encrypt_det(a, b, mu, g[32:])
    return g, ct, sha3_256(g[:32], sha3_256(ct))


def kem_decaps(a, b, s, z: bytes, pk: bytes, ct: bytes):
    u, v = deser(ct[: 2 * N * K]), deser(ct[2 * N * K :])
    w = sub(v, matmul(u, K, N, s, K))
    mu_p = decode(w)
    g = sha3_512(mu_p, sha3_256(pk))
    *_, re_ct = encrypt_det(a, b, mu_p, g[32:])
    good = sha3_256(g[:32], sha3_256(ct))
    bad = sha3_256(z, sha3_256(ct))
    return mu_p, w, (good if re_ct == ct else bad)


# --- Envelope, transcript, record --------------------------------------------

MAGIC, VERSION, SUITE = b"AHP2", 2, 2


def envelope(op, sid, base, target, txid, step, body) -> bytes:
    return (
        MAGIC + be16(VERSION) + be16(SUITE) + bytes([op]) + sid + be64(base) + be64(target)
        + txid + bytes([step]) + be32(len(body)) + body
    )


def control_frame(e: bytes, key: bytes) -> bytes:
    frame_len = 1 + len(e) + 48
    tag = hmac384(key, b"AHPQ2 control", be32(frame_len), b"\x00", e)
    return be32(frame_len) + b"\x00" + e + tag


def record_frame(key, iv, sid, epoch, d, gen, seq, rtype, payload: bytes, padding: int, pad_byte: int) -> bytes:
    pt = be32(len(payload)) + payload
    if padding == 512:
        pt += bytes([pad_byte]) * ((-len(pt)) % 512)
    h = MAGIC + be16(VERSION) + be16(SUITE) + sid + be64(epoch) + bytes([d]) + be32(gen) + be64(seq) + bytes([rtype]) + be32(len(pt))
    assert len(h) == 66
    frame_len = 1 + 66 + len(pt) + 16
    aad = be32(frame_len) + b"\x01" + h
    nonce = bytes(x ^ y for x, y in zip(iv, b"\0\0\0\0" + be64(seq)))
    ct, tag = aes256_gcm_encrypt(key, nonce, pt, aad)
    assert aes256_gcm_decrypt(key, nonce, ct, aad, tag) == pt
    bad_tag = bytes([tag[0] ^ 1]) + tag[1:]
    assert aes256_gcm_decrypt(key, nonce, ct, aad, bad_tag) is None
    return be32(frame_len) + b"\x01" + h + ct + tag


# --- Autoteste ale primitivelor scrise aici ----------------------------------


def self_test() -> None:
    a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    assert x25519_base(a).hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert x25519_base(b).hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    assert x25519(a, x25519_base(b)).hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    # FIPS 197 C.3 (AES-256).
    rk = _expand_key_256(bytes(range(32)))
    assert _aes_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "8ea2b7ca516745bfeafc49904b496089"
    # GCM, cazul 14 din specificatia originala McGrew-Viega (cheie zero, 1 bloc zero).
    ct, tag = aes256_gcm_encrypt(bytes(32), bytes(12), bytes(16), b"")
    assert ct.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
    assert tag.hex() == "d0d1c8a799996bf0265b98b5d48ab919"
    # RFC 5869 nu are vectori SHA-384; comparam cu definitia directa pentru 1 bloc.
    assert hkdf_expand(b"k" * 48, b"info", 48) == hmac384(b"k" * 48, b"info", b"\x01")


# --- Generator ----------------------------------------------------------------


def generate(seed_a: bytes = bytes(32)) -> dict:
    self_test()
    if len(seed_a) != 32:
        raise ValueError("seed_A must contain exactly 32 bytes")
    seed_s, seed_e = b"\x11" * 32, b"\x22" * 32
    z, mu = b"\x33" * 32, b"\x44" * 32
    xa = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    xb = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    id_a, id_b = b"\x55" * 32, b"\x66" * 32
    sid, txid = b"\x77" * 32, b"\x88" * 16
    b_conn, e_control = b"\x99" * 32, b"\xaa" * 48

    a, s, e, b, pk = keygen(seed_a, seed_s, seed_e)
    g, ct, k_lwe = kem_encaps(a, b, pk, mu)
    sp, ep, epp, u, v, ct2 = encrypt_det(a, b, mu, g[32:])
    assert ct2 == ct
    mu_p, w, k_dec = kem_decaps(a, b, s, z, pk, ct)
    assert mu_p == mu and k_dec == k_lwe

    # Caz negativ: U[0,0] + 1 mod q.
    u_bad = list(u)
    u_bad[0] = (u_bad[0] + 1) % Q
    ct_bad = ser(u_bad) + ser(v)
    mu_bad, _, k_bad = kem_decaps(a, b, s, z, pk, ct_bad)
    assert mu_bad == mu and k_bad == sha3_256(z, sha3_256(ct_bad))

    p_a, p_b = x25519_base(xa), x25519_base(xb)
    x = x25519(xa, p_b)
    assert x == x25519(xb, p_a)

    export_ctx = be16(2) + be16(2) + id_a + id_b
    binding_hash = sha384(b_conn)
    auth_prk = hkdf_extract(b"\0" * 48, e_control)
    auth_a = hkdf_expand(auth_prk, b"AHPQ2 auth A", 48)
    auth_b = hkdf_expand(auth_prk, b"AHPQ2 auth B", 48)

    e1 = envelope(0, sid, 0, 0, txid, 1, seed_a + be16(0) + ser(b) + p_a)
    e2 = envelope(0, sid, 0, 0, txid, 2, ser(u) + ser(v) + p_b)
    th = sha384(b"AHPQ2 transcript", id_a, id_b, binding_hash, lp(e1), lp(e2))
    salt = sha384(b"AHPQ2 extract", th)
    prk = hkdf_extract(salt, k_lwe + x)
    epoch = 0
    t = {d: expand(prk, b"traffic", th + be64(epoch) + bytes([d]), 48) for d in (0, 1)}
    f_a, f_b = expand(prk, b"finished A", th, 48), expand(prk, b"finished B", th, 48)
    c_a, c_b = expand(prk, b"commit A", th, 48), expand(prk, b"commit B", th, 48)

    def ctx(d, gen):
        return th + be64(epoch) + bytes([d]) + be32(gen)

    def key_iv(tsec, d, gen):
        return expand(tsec, b"key", ctx(d, gen), 32), expand(tsec, b"iv", ctx(d, gen), 12)

    k_ab0, iv_ab0 = key_iv(t[0], 0, 0)
    k_ba0, iv_ba0 = key_iv(t[1], 1, 0)
    t_ab1 = expand(t[0], b"update", ctx(0, 1), 48)
    k_ab1, iv_ab1 = key_iv(t_ab1, 0, 1)

    fin_a = hmac384(f_a, b"AHPQ2 confirm A", th)
    fin_b = hmac384(f_b, b"AHPQ2 confirm B", th, fin_a)
    commit = hmac384(c_a, b"AHPQ2 commit", th, fin_a, fin_b)
    ack = hmac384(c_b, b"AHPQ2 ack", th, commit)

    frames = [
        control_frame(e1, auth_a),
        control_frame(e2, auth_b),
        control_frame(envelope(0, sid, 0, 0, txid, 3, fin_a), auth_a),
        control_frame(envelope(0, sid, 0, 0, txid, 4, fin_b), auth_b),
        control_frame(envelope(0, sid, 0, 0, txid, 5, commit), auth_a),
        control_frame(envelope(0, sid, 0, 0, txid, 6, ack), auth_b),
    ]

    def rec(name, key, iv, d, gen, seq, rtype, payload, padding=0, pad_byte=0xEE):
        return {
            "name": name,
            "direction": d,
            "generation": gen,
            "sequence": seq,
            "type": rtype,
            "padding": padding,
            "padding_byte": f"{pad_byte:02x}",
            "payload": payload.hex(),
            "frame": record_frame(key, iv, sid, epoch, d, gen, seq, rtype, payload, padding, pad_byte).hex(),
        }

    records = [
        rec("application A->B g0 s0", k_ab0, iv_ab0, 0, 0, 0, 0, b"AHPQ2 vector A->B g0"),
        rec("key_update A->B g0 s1", k_ab0, iv_ab0, 0, 0, 1, 1, be32(1)),
        rec("application A->B g1 s0", k_ab1, iv_ab1, 0, 1, 0, 0, b"AHPQ2 vector A->B g1"),
        rec("application B->A g0 s0", k_ba0, iv_ba0, 1, 0, 0, 0, b"AHPQ2 vector B->A g0"),
        rec("close B->A g0 s1", k_ba0, iv_ba0, 1, 0, 1, 2, b""),
    ]
    # Test unitar alternativ izolat (stare injectata), NU continuarea transcriptului.
    padded = rec("padding=512 unit case A->B g0 s7", k_ab0, iv_ab0, 0, 0, 7, 0, b"padded payload", 512, 0xEE)

    hx = lambda bts: bts.hex()  # noqa: E731
    return {
        "suite": "AHPQ2-LAB-2",
        "warning": "Public test-only keys and seeds. Never reuse these key/nonce pairs in a real session.",
        "generator": "backend/cryptography/tools/reference/ahpq_ref.py (independent Python reference)",
        "inputs": {
            "seed_A": hx(seed_a), "seed_S": hx(seed_s), "seed_E": hx(seed_e), "z": hx(z), "mu": hx(mu),
            "x25519_a": hx(xa), "x25519_b": hx(xb), "id_A": hx(id_a), "id_B": hx(id_b),
            "session_id": hx(sid), "transaction_id": hx(txid), "B_conn": hx(b_conn), "E_control": hx(e_control),
            "op": 0, "base_epoch": 0, "target_epoch": 0, "padding": 0,
        },
        "lattice": {
            "A_first16": a[:16],
            "A_sha3_256": hx(sha3_256(ser(a))),
            "S_first16": s[:16],
            "S_sha3_256": hx(sha3_256(ser(s))),
            "E_first16": e[:16],
            "E_sha3_256": hx(sha3_256(ser(e))),
            "pk": hx(pk),
            "pk_sha3_256": hx(sha3_256(pk)),
            "g": hx(g),
            "coin_seed": hx(g[32:]),
            "Sp_first16": sp[:16],
            "Ep_first16": ep[:16],
            "Epp_first16": epp[:16],
            "ct": hx(ct),
            "ct_sha3_256": hx(sha3_256(ct)),
            "W_first16": w[:16],
            "mu_prime": hx(mu_p),
            "K_LWE": hx(k_lwe),
        },
        "lattice_negative": {
            "description": "U[0,0] = (U[0,0] + 1) mod q; mu' unchanged, re-encryption differs",
            "ct": hx(ct_bad),
            "mu_prime": hx(mu_bad),
            "K_LWE_implicit": hx(k_bad),
        },
        "x25519": {"P_A": hx(p_a), "P_B": hx(p_b), "X": hx(x)},
        "connection": {
            "export_ctx": hx(export_ctx),
            "binding_hash": hx(binding_hash),
            "auth_prk": hx(auth_prk),
            "auth_A": hx(auth_a),
            "auth_B": hx(auth_b),
        },
        "schedule": {
            "E1": hx(e1), "E2": hx(e2), "TH": hx(th), "salt": hx(salt), "IKM": hx(k_lwe + x), "PRK": hx(prk),
            "T_AB_0": hx(t[0]), "T_BA_0": hx(t[1]), "F_A": hx(f_a), "F_B": hx(f_b), "C_A": hx(c_a), "C_B": hx(c_b),
            "K_AB_0": hx(k_ab0), "IV_AB_0": hx(iv_ab0), "K_BA_0": hx(k_ba0), "IV_BA_0": hx(iv_ba0),
            "T_AB_1": hx(t_ab1), "K_AB_1": hx(k_ab1), "IV_AB_1": hx(iv_ab1),
        },
        "confirm": {"finished_A": hx(fin_a), "finished_B": hx(fin_b), "commit_A": hx(commit), "ack_B": hx(ack)},
        "control_frames": [{"step": i + 1, "frame": hx(f)} for i, f in enumerate(frames)],
        "records": records,
        "records_padding_512": padded,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    data = generate()
    compact = {
        "SHA3-256(serialize(A))": data["lattice"]["A_sha3_256"],
        "SHA3-256(pk)": data["lattice"]["pk_sha3_256"],
        "SHA3-256(ct)": data["lattice"]["ct_sha3_256"],
        "K_LWE": data["lattice"]["K_LWE"],
        "TH": data["schedule"]["TH"],
        "PRK": data["schedule"]["PRK"],
        "K[A->B,0]": data["schedule"]["K_AB_0"],
        "IV[A->B,0]": data["schedule"]["IV_AB_0"],
    }
    expected = {
        "SHA3-256(serialize(A))": "f8a7087a3183107b173c41671e628913ed0d916b669dac1074ae94f39b888a2a",
        "SHA3-256(pk)": "085faa60a39431a36a8c9b83ba6570ea18d2c7fc6cee3778e86a6ca9854b7720",
        "SHA3-256(ct)": "5b03a52b20a266fb316ee592eece5ca7d4bd7740bc7c8ef6599f8e4a55904335",
        "K_LWE": "856656db219455f2841863951f5393532e743135fc1c93f8f703f7f6f9d48ca8",
        "TH": "4028e12463d08bdb0a9c17ec5d65eabae588f316d88c557c99274d4ee000d74fa66c5e2de8ae20a9792cca5e861c49d8",
        "PRK": "2b5f1b53a5bc20dfc2d915a69b65e0d4825e0dc5c9286af64071ecc0e58be51d33aad92746b9f1e514b1ae1a3e76d618",
        "K[A->B,0]": "086f4d58597886dd19092aec377b81550a51634a728f1e82d5a1135205a83253",
        "IV[A->B,0]": "47f5bb47bfa499b26b7c52cd",
    }
    ok = True
    for name, value in compact.items():
        match = value == expected[name]
        ok &= match
        print(f"{'OK ' if match else 'BAD'} {name}")
    if not ok:
        print("compact README §16.0 values do not match; refusing to write fixtures", file=sys.stderr)
        return 1
    with open(args.out, "w", encoding="ascii") as fh:
        json.dump(data, fh, indent=1)
        fh.write("\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
