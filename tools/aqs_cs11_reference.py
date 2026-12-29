#!/usr/bin/env python3
# Copyright 2026 Edzel Buhisan
# SPDX-License-Identifier: Apache-2.0
"""Independent AQS-CS-11 / CS-12 / CS-13 / CS-14 reference implementation, written from
AQS-CS-11-Specification.md (AQS-SPEC-CS11-001 v1.1), AQS-CS-12-Specification.md
(AQS-SPEC-CS12-001 v1.0), AQS-CS-13-Specification.md (AQS-SPEC-CS13-001 v1.0),
AQS-CS-14-Specification.md (AQS-SPEC-CS14-001 v1.0), RFC 5869, and RFC 8452 only.

It uses only the Python standard library (hashlib/hmac) plus a deliberately slow, pure-Python
AES-256 and AES-256-GCM-SIV. It is a vector generator / checker for the deterministic parts of
the profile; it is NOT a production implementation and is not constant time.

Usage:
    python -I tools/aqs_cs11_reference.py            # self-test, then print vectors as JSON
    python -I tools/aqs_cs11_reference.py --out FILE # self-test, then write vectors to FILE
    python -I tools/aqs_cs11_reference.py --cs12 --out FILE   # CS-12 vectors
    python -I tools/aqs_cs11_reference.py --cs13 --out FILE   # CS-13 vectors
    python -I tools/aqs_cs11_reference.py --cs14 --out FILE   # CS-14 vectors
    python -I tools/aqs_cs11_reference.py --cs15 --out FILE   # CS-15 vectors
    python -I tools/aqs_cs11_reference.py --cs16 --out FILE   # CS-16 vectors

ML-KEM-1024, ML-DSA-87 and P-256 operations are randomized or outside the stdlib, so the vectors
fix their *outputs* (shared secrets, SPKI/ciphertext bytes) as inputs. Every byte computed from
those inputs here -- context, offer, transcript, key schedule, confirmations, signature messages,
record keys, AAD layers, AEAD body and commitment tag, and the final frame -- is specified by the
profile and is checked against the .NET implementation by the validation executable.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys

# ---------------------------------------------------------------- AES-256 (encrypt only)


def _gf8_mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return r


def _build_sbox() -> list[int]:
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if _gf8_mul(x, y) == 1:
                inv[x] = y
                break
    box = []
    for x in range(256):
        b = inv[x]
        s = b
        for shift in range(1, 5):
            s ^= ((b << shift) | (b >> (8 - shift))) & 0xFF
        box.append(s ^ 0x63)
    return box


SBOX = _build_sbox()
assert SBOX[0x00] == 0x63 and SBOX[0x53] == 0xED  # FIPS 197 spot checks


def _expand_key_256(key: bytes) -> list[list[int]]:
    assert len(key) == 32
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        t = list(words[i - 1])
        if i % 8 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[v] for v in t]
            t[0] ^= rcon
            rcon = _gf8_mul(rcon, 2)
        elif i % 8 == 4:
            t = [SBOX[v] for v in t]
        words.append([words[i - 8][j] ^ t[j] for j in range(4)])
    return [sum(words[r * 4:r * 4 + 4], []) for r in range(15)]


def aes256_encrypt_block(round_keys: list[list[int]], block: bytes) -> bytes:
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 15):
        s = [SBOX[v] for v in s]
        # ShiftRows (column-major state: index = col*4 + row)
        s = [s[((c + r) % 4) * 4 + r] for c in range(4) for r in range(4)]
        if rnd != 14:
            mixed = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                mixed += [
                    _gf8_mul(a[0], 2) ^ _gf8_mul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _gf8_mul(a[1], 2) ^ _gf8_mul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _gf8_mul(a[2], 2) ^ _gf8_mul(a[3], 3),
                    _gf8_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf8_mul(a[3], 2),
                ]
            s = mixed
        s = [s[i] ^ round_keys[rnd][i] for i in range(16)]
    return bytes(s)


# ---------------------------------------------------------------- POLYVAL / AES-256-GCM-SIV (RFC 8452)

_P = (1 << 128) | (1 << 127) | (1 << 126) | (1 << 121) | 1


def _gf128_mulmod(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    for bit in range(r.bit_length() - 1, 127, -1):
        if r >> bit & 1:
            r ^= _P << (bit - 128)
    return r


def _gf128_pow(a: int, e: int) -> int:
    r = 1
    while e:
        if e & 1:
            r = _gf128_mulmod(r, a)
        a = _gf128_mulmod(a, a)
        e >>= 1
    return r


_X_INV_128 = _gf128_pow(_gf128_mulmod(1 << 127, 2), (1 << 128) - 2)  # (x^128 mod P)^-1


def polyval(h: bytes, data: bytes) -> bytes:
    assert len(data) % 16 == 0
    hi = int.from_bytes(h, "little")
    s = 0
    for i in range(0, len(data), 16):
        x = int.from_bytes(data[i:i + 16], "little")
        s = _gf128_mulmod(_gf128_mulmod(s ^ x, hi), _X_INV_128)
    return s.to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return b + b"\x00" * (-len(b) % 16)


def aes256_gcm_siv_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    rk = _expand_key_256(key)
    derived = b"".join(aes256_encrypt_block(rk, struct.pack("<I", i) + nonce)[:8] for i in range(6))
    auth_key, enc_key = derived[:16], derived[16:48]
    length_block = struct.pack("<QQ", len(aad) * 8, len(plaintext) * 8)
    s = bytearray(polyval(auth_key, _pad16(aad) + _pad16(plaintext) + length_block))
    for i in range(12):
        s[i] ^= nonce[i]
    s[15] &= 0x7F
    erk = _expand_key_256(enc_key)
    tag = aes256_encrypt_block(erk, bytes(s))
    counter = bytearray(tag)
    counter[15] |= 0x80
    out = bytearray()
    for off in range(0, len(plaintext), 16):
        ks = aes256_encrypt_block(erk, bytes(counter))
        chunk = plaintext[off:off + 16]
        out += bytes(c ^ k for c, k in zip(chunk, ks))
        c32 = (struct.unpack_from("<I", counter, 0)[0] + 1) & 0xFFFFFFFF
        struct.pack_into("<I", counter, 0, c32)
    return bytes(out) + tag


def self_test() -> None:
    # RFC 8452 Appendix A POLYVAL example.
    got = polyval(bytes.fromhex("25629347589242761d31f826ba4b757b"),
                  bytes.fromhex("4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362"))
    assert got.hex() == "f7a3b47b846119fae5b7866cf5e5b77e", got.hex()
    # RFC 8452 Appendix C.2 AES-256-GCM-SIV vector (also used by the .NET suite).
    got = aes256_gcm_siv_seal(bytes.fromhex("01" + "00" * 31), bytes.fromhex("03" + "00" * 11),
                              bytes.fromhex("0100000000000000"), b"")
    assert got.hex() == "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28", got.hex()


# ---------------------------------------------------------------- AQS-CS-11 (spec sections 3-6)

DOMAIN = b"AQS-CS-11 transcript ML-KEM-1024 P-256 ML-DSA-87 v1"
MLKEM1024_CIPHERTEXT = 1568


def be16(v: int) -> bytes: return struct.pack(">H", v)
def be32(v: int) -> bytes: return struct.pack(">I", v)
def be64(v: int) -> bytes: return struct.pack(">Q", v)
def hmac512(key: bytes, msg: bytes) -> bytes: return hmac.new(key, msg, hashlib.sha512).digest()


def context(epoch: int, issued: int, expires: int, challenge: bytes, client: str, server: str) -> bytes:
    c, s = client.encode("utf-8"), server.encode("utf-8")
    assert epoch != 0 and 0 < expires - issued <= 300 and len(challenge) == 32
    assert 1 <= len(c) <= 512 and 1 <= len(s) <= 512
    return (b"AQS7" + b"\x01" + be64(epoch) + struct.pack(">q", issued) + struct.pack(">q", expires)
            + challenge + be16(len(c)) + be16(len(s)) + c + s)


def offer(p256_spki: bytes, kem_ct: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(kem_ct) == MLKEM1024_CIPHERTEXT
    return b"AQH11" + b"\x01" + b"\x0b" + be16(len(p256_spki)) + be16(len(kem_ct)) + p256_spki + kem_ct


def transcript(ctx: bytes, kem_spki: bytes, p256_spki: bytes, off: bytes) -> bytes:
    data = DOMAIN
    for part in (ctx, kem_spki, p256_spki, off):
        data += be32(len(part)) + part
    return hashlib.sha512(data).digest()


def expand(prk: bytes, label: bytes, epoch: int) -> bytes:
    return hmac512(prk, label + be64(epoch) + b"\x01")[:32]


def handshake_keys(ss_kem: bytes, ss_ecdh: bytes, th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = DOMAIN + be32(len(ss_kem)) + ss_kem + be32(len(ss_ecdh)) + ss_ecdh
    prk = hmac512(th, ikm)
    return {name: expand(prk, b"AQS-CS-11 " + name.encode(), epoch)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm")}


def signature_message(role: str, th: bytes) -> bytes:
    return f"AQS-CS-11 {role} authentication ML-DSA-87 v1".encode("ascii") + th


def confirmation(key: bytes, role: str, th: bytes) -> bytes:
    return hmac512(key, signature_message(role, th))[:32]


def record_keys(traffic_key: bytes, th: bytes, epoch: int) -> tuple[bytes, bytes]:
    prk = hmac512(th, traffic_key)
    return (expand(prk, b"AQS-CS-11 record key AES-256-GCM-SIV", epoch),
            expand(prk, b"AQS-CS-11 envelope commitment HMAC-SHA-512", epoch))


def seal_frame(traffic_key: bytes, th: bytes, epoch: int, seq: int, key_id: str, nonce: bytes,
               plaintext: bytes, user_aad: bytes) -> dict[str, bytes]:
    kid = key_id.encode("utf-8")
    assert 1 <= len(kid) <= 128 and len(nonce) == 12
    assert len(plaintext) <= 16 * 1024 * 1024 and len(user_aad) <= 65520
    header = b"AQSC" + b"\x01\x00\x0b" + be64(epoch) + be16(len(kid)) + kid + nonce + th
    frame_header = b"AQF4" + be64(seq)
    frame_aad = frame_header + be32(len(user_aad)) + user_aad
    envelope_aad = header + be64(len(frame_aad)) + frame_aad
    record_aad = b"AQS-CS-11" + th + be64(epoch) + be64(len(envelope_aad)) + envelope_aad
    aead_key, commit_key = record_keys(traffic_key, th, epoch)
    body = aes256_gcm_siv_seal(aead_key, nonce, plaintext, record_aad)
    commit = hmac512(commit_key, b"AQS-CS-11 envelope commitment v1" + nonce + be64(len(record_aad))
                     + record_aad + be64(len(body)) + body)[:32]
    return {"record_aead_key": aead_key, "record_commitment_key": commit_key, "record_aad": record_aad,
            "aead_body": body, "commitment_tag": commit, "frame": frame_header + header + body + commit}


def vectors() -> dict:
    epoch = 7
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(32)), "client.example", "server.example")
    kem_spki = bytes((i * 7 + 1) & 0xFF for i in range(1590))       # synthetic fixed bytes
    server_p256 = bytes((i * 11 + 3) & 0xFF for i in range(91))     # synthetic fixed bytes
    client_p256 = bytes((i * 13 + 5) & 0xFF for i in range(91))     # synthetic fixed bytes
    kem_ct = bytes((i * 17 + 9) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    ss_kem = bytes(range(0x40, 0x60))
    ss_ecdh = bytes(range(0x80, 0xA0))
    off = offer(client_p256, kem_ct)
    th = transcript(ctx, kem_spki, server_p256, off)
    keys = handshake_keys(ss_kem, ss_ecdh, th, epoch)
    rec = seal_frame(keys["client-to-server"], th, epoch, 0, "kid-1", bytes(range(0x10, 0x1C)),
                     b"AQS-CS-11 vector record", b"tenant=a|obj=1")
    hexd = lambda b: b.hex()  # noqa: E731
    return {
        "profile": "AQS-CS-11", "spec": "AQS-SPEC-CS11-001 v1.1",
        "note": "SPKI, ciphertext and shared-secret inputs are fixed synthetic bytes, not real key material.",
        "inputs": {
            "epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
            "challenge": hexd(bytes(range(32))), "client_identity": "client.example",
            "server_identity": "server.example", "server_mlkem1024_spki": hexd(kem_spki),
            "server_p256_spki": hexd(server_p256), "client_p256_spki": hexd(client_p256),
            "mlkem1024_ciphertext": hexd(kem_ct), "ss_kem": hexd(ss_kem), "ss_ecdh": hexd(ss_ecdh),
            "record": {"direction": "client-to-server", "sequence": 0, "key_id": "kid-1",
                       "nonce": hexd(bytes(range(0x10, 0x1C))),
                       "plaintext_utf8": "AQS-CS-11 vector record", "user_aad_utf8": "tenant=a|obj=1"},
        },
        "outputs": {
            "context": hexd(ctx), "offer_sha512": hashlib.sha512(off).hexdigest(), "transcript": hexd(th),
            **{k.replace("-", "_"): hexd(v) for k, v in keys.items()},
            "client_confirmation": hexd(confirmation(keys["client-confirm"], "client", th)),
            "server_confirmation": hexd(confirmation(keys["server-confirm"], "server", th)),
            "server_signature_message_sha512": hashlib.sha512(signature_message("server", th)).hexdigest(),
            **{k: hexd(v) for k, v in rec.items()},
        },
    }


# ---------------------------------------------------------------- AQS-CS-12 (AQS-SPEC-CS12-001 v1.0)

DOMAIN12 = b"AQS-CS-12 transcript ML-KEM-1024 P-256 ML-DSA-87 v1"
RATCHET_INTERVAL = 1 << 16


def offer12(p256_spki: bytes, kem_ct: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(kem_ct) == MLKEM1024_CIPHERTEXT
    return b"AQH12" + b"\x01" + b"\x0c" + be16(len(p256_spki)) + be16(len(kem_ct)) + p256_spki + kem_ct


def transcript12(ctx, server_mldsa, client_mldsa, kem_spki, p256_spki, off) -> bytes:
    data = DOMAIN12
    for part in (ctx, server_mldsa, client_mldsa, kem_spki, p256_spki, off):
        data += be32(len(part)) + part
    return hashlib.sha512(data).digest()


def handshake_keys12(ss_kem: bytes, ss_ecdh: bytes, th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = DOMAIN12 + be32(len(ss_kem)) + ss_kem + be32(len(ss_ecdh)) + ss_ecdh
    prk = hmac512(th, ikm)
    return {name: expand(prk, b"AQS-CS-12 " + name.encode(), epoch)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm")}


def confirmation12(key: bytes, role: str, th: bytes) -> bytes:
    return hmac512(key, f"AQS-CS-12 {role} authentication ML-DSA-87 v1".encode("ascii") + th)[:32]


def ratchet12(tk: bytes, epoch: int, next_generation: int) -> bytes:
    return hmac512(tk, b"AQS-CS-12 traffic ratchet" + be64(epoch) + be64(next_generation))[:32]


def traffic_key12(tk0: bytes, epoch: int, seq: int) -> bytes:
    tk = tk0
    for g in range(1, seq // RATCHET_INTERVAL + 1):
        tk = ratchet12(tk, epoch, g)
    return tk


def seal_frame12(tk0: bytes, th: bytes, epoch: int, seq: int, key_id: str, nonce: bytes,
                 plaintext: bytes, user_aad: bytes) -> dict[str, bytes]:
    tk = traffic_key12(tk0, epoch, seq)
    kid = key_id.encode("utf-8")
    header = b"AQSC" + b"\x01\x00\x0c" + be64(epoch) + be16(len(kid)) + kid + nonce + th
    frame_header = b"AQF4" + be64(seq)
    frame_aad = frame_header + be32(len(user_aad)) + user_aad
    envelope_aad = header + be64(len(frame_aad)) + frame_aad
    record_aad = b"AQS-CS-12" + th + be64(epoch) + be64(len(envelope_aad)) + envelope_aad
    prk = hmac512(th, tk)
    aead_key = expand(prk, b"AQS-CS-12 record key AES-256-GCM-SIV", epoch)
    commit_key = expand(prk, b"AQS-CS-12 envelope commitment HMAC-SHA-512", epoch)
    body = aes256_gcm_siv_seal(aead_key, nonce, plaintext, record_aad)
    commit = hmac512(commit_key, b"AQS-CS-12 envelope commitment v1" + nonce + be64(len(record_aad))
                     + record_aad + be64(len(body)) + body)[:32]
    return {"traffic_key": tk, "record_aead_key": aead_key, "frame": frame_header + header + body + commit}


def vectors12() -> dict:
    epoch = 9
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(32, 64)), "client.example", "server.example")
    server_mldsa = bytes((i * 3 + 2) & 0xFF for i in range(2614))  # synthetic fixed bytes
    client_mldsa = bytes((i * 5 + 4) & 0xFF for i in range(2614))  # synthetic fixed bytes
    kem_spki = bytes((i * 7 + 1) & 0xFF for i in range(1590))
    server_p256 = bytes((i * 11 + 3) & 0xFF for i in range(91))
    client_p256 = bytes((i * 13 + 5) & 0xFF for i in range(91))
    kem_ct = bytes((i * 17 + 9) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    ss_kem, ss_ecdh = bytes(range(0x40, 0x60)), bytes(range(0x80, 0xA0))
    off = offer12(client_p256, kem_ct)
    th = transcript12(ctx, server_mldsa, client_mldsa, kem_spki, server_p256, off)
    keys = handshake_keys12(ss_kem, ss_ecdh, th, epoch)
    tk0 = keys["client-to-server"]
    last0 = seal_frame12(tk0, th, epoch, RATCHET_INTERVAL - 1, "kid-1", bytes(range(0x20, 0x2C)), b"generation 0", b"aad")
    first1 = seal_frame12(tk0, th, epoch, RATCHET_INTERVAL, "kid-1", bytes(range(0x30, 0x3C)), b"generation 1", b"aad")
    hexd = lambda b: b.hex()  # noqa: E731
    return {
        "profile": "AQS-CS-12", "spec": "AQS-SPEC-CS12-001 v1.0",
        "note": "SPKI, ciphertext and shared-secret inputs are fixed synthetic bytes, not real key material.",
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(32, 64))), "server_mldsa87_spki_len": 2614,
                   "client_mldsa87_spki_len": 2614, "ss_kem": hexd(ss_kem), "ss_ecdh": hexd(ss_ecdh),
                   "frames": "client-to-server, key_id kid-1, user AAD 'aad'; seq 65535 and 65536"},
        "outputs": {
            "context": hexd(ctx), "transcript": hexd(th),
            **{k.replace("-", "_"): hexd(v) for k, v in keys.items()},
            "client_confirmation": hexd(confirmation12(keys["client-confirm"], "client", th)),
            "server_confirmation": hexd(confirmation12(keys["server-confirm"], "server", th)),
            "c2s_generation1_traffic_key": hexd(first1["traffic_key"]),
            "frame_seq_65535": hexd(last0["frame"]), "frame_seq_65536": hexd(first1["frame"]),
        },
    }


# ---------------------------------------------------------------- AQS-CS-13 (AQS-SPEC-CS13-001 v1.0)

DOMAIN13 = b"AQS-CS-13 transcript ML-KEM-1024 P-256 ML-DSA-87 v1"
MLKEM1024_EK = 1568


def offer13(p256_spki: bytes, kem_ct: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(kem_ct) == MLKEM1024_CIPHERTEXT
    return b"AQH13" + b"\x01" + b"\x0d" + be16(len(p256_spki)) + be16(len(kem_ct)) + p256_spki + kem_ct


def transcript13(ctx, server_mldsa, client_mldsa, kem_spki, p256_spki, off) -> bytes:
    data = DOMAIN13
    for part in (ctx, server_mldsa, client_mldsa, kem_spki, p256_spki, off):
        data += be32(len(part)) + part
    return hashlib.sha512(data).digest()


def handshake_keys13(ss_kem: bytes, ss_ecdh: bytes, th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = DOMAIN13 + be32(len(ss_kem)) + ss_kem + be32(len(ss_ecdh)) + ss_ecdh
    prk = hmac512(th, ikm)
    keys = {name: expand(prk, b"AQS-CS-13 " + name.encode(), epoch)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm")}
    keys["root"] = hmac512(prk, b"AQS-CS-13 root" + be64(epoch) + b"\x01")  # all 64 bytes
    return keys


def confirmation13(key: bytes, role: str, th: bytes) -> bytes:
    return hmac512(key, f"AQS-CS-13 {role} authentication ML-DSA-87 v1".encode("ascii") + th)[:32]


def key_update13(root: bytes, ss: bytes, th: bytes, epoch: int, phase: int, ek: bytes, ct: bytes) -> dict[str, bytes]:
    assert len(root) == 64 and len(ss) == 32 and phase >= 1
    ut = hashlib.sha512(b"AQS-CS-13 key update v1" + th + be32(phase)
                        + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    new_root = hmac512(ut, root + ss)
    out = {"update_transcript": ut, "root": new_root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = hmac512(new_root, f"AQS-CS-13 {d} phase".encode() + be64(epoch) + be32(phase) + b"\x01")[:32]
    return out


def ratchet13(tk: bytes, epoch: int, phase: int, next_generation: int) -> bytes:
    return hmac512(tk, b"AQS-CS-13 traffic ratchet" + be64(epoch) + be32(phase) + be64(next_generation))[:32]


def seal_frame13(tk_phase: bytes, th: bytes, epoch: int, phase: int, phase_start: int, seq: int, rtype: int,
                 key_id: str, nonce: bytes, plaintext: bytes, user_aad: bytes) -> dict[str, bytes]:
    tk = tk_phase
    for g in range(1, (seq - phase_start) // RATCHET_INTERVAL + 1):
        tk = ratchet13(tk, epoch, phase, g)
    kid = key_id.encode("utf-8")
    header = b"AQSC" + b"\x01\x00\x0d" + be64(epoch) + be16(len(kid)) + kid + nonce + th
    frame_header = b"AQF5" + be64(seq) + be32(phase) + bytes([rtype])
    frame_aad = frame_header + be32(len(user_aad)) + user_aad
    envelope_aad = header + be64(len(frame_aad)) + frame_aad
    record_aad = b"AQS-CS-13" + th + be64(epoch) + be64(len(envelope_aad)) + envelope_aad
    prk = hmac512(th, tk)
    aead_key = expand(prk, b"AQS-CS-13 record key AES-256-GCM-SIV", epoch)
    commit_key = expand(prk, b"AQS-CS-13 envelope commitment HMAC-SHA-256", epoch)
    body = aes256_gcm_siv_seal(aead_key, nonce, plaintext, record_aad)
    commit = hmac.new(commit_key, b"AQS-CS-13 envelope commitment v1" + nonce + be64(len(record_aad))
                      + record_aad + be64(len(body)) + body, hashlib.sha256).digest()
    return {"traffic_key": tk, "record_aead_key": aead_key, "record_commitment_key": commit_key,
            "commitment_tag": commit, "frame": frame_header + header + body + commit}


def vectors13() -> dict:
    epoch = 13
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(64, 96)), "client.example", "server.example")
    server_mldsa = bytes((i * 3 + 2) & 0xFF for i in range(2614))  # synthetic fixed bytes
    client_mldsa = bytes((i * 5 + 4) & 0xFF for i in range(2614))
    kem_spki = bytes((i * 7 + 1) & 0xFF for i in range(1590))
    server_p256 = bytes((i * 11 + 3) & 0xFF for i in range(91))
    client_p256 = bytes((i * 13 + 5) & 0xFF for i in range(91))
    kem_ct = bytes((i * 17 + 9) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    ss_kem, ss_ecdh = bytes(range(0x40, 0x60)), bytes(range(0x80, 0xA0))
    off = offer13(client_p256, kem_ct)
    th = transcript13(ctx, server_mldsa, client_mldsa, kem_spki, server_p256, off)
    keys = handshake_keys13(ss_kem, ss_ecdh, th, epoch)
    upd_ek = bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK))
    upd_ct = bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    upd_ss = bytes(range(0xC0, 0xE0))
    upd = key_update13(keys["root"], upd_ss, th, epoch, 1, upd_ek, upd_ct)
    phase0 = seal_frame13(keys["client-to-server"], th, epoch, 0, 0, 0, 0, "kid-1",
                          bytes(range(0x40, 0x4C)), b"phase 0", b"aad")
    phase1 = seal_frame13(upd["client-to-server"], th, epoch, 1, 5, 5, 0, "kid-1",
                          bytes(range(0x50, 0x5C)), b"phase 1", b"aad")
    hexd = lambda b: b.hex()  # noqa: E731
    return {
        "profile": "AQS-CS-13", "spec": "AQS-SPEC-CS13-001 v1.0",
        "note": "SPKI, ciphertext, encapsulation-key and shared-secret inputs are fixed synthetic bytes, not real key material.",
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(64, 96))), "ss_kem": hexd(ss_kem), "ss_ecdh": hexd(ss_ecdh),
                   "update": {"phase": 1, "ek_pattern": "(i*19+7)&0xff x1568", "ct_pattern": "(i*23+1)&0xff x1568",
                              "ss": hexd(upd_ss)},
                   "frames": "client-to-server, type 0, key_id kid-1, user AAD 'aad'; phase 0 seq 0; phase 1 seq 5 (phase start 5)"},
        "outputs": {
            "context": hexd(ctx), "transcript": hexd(th),
            **{k.replace("-", "_"): hexd(v) for k, v in keys.items()},
            "client_confirmation": hexd(confirmation13(keys["client-confirm"], "client", th)),
            "server_confirmation": hexd(confirmation13(keys["server-confirm"], "server", th)),
            "phase1_update_transcript": hexd(upd["update_transcript"]), "phase1_root": hexd(upd["root"]),
            "phase1_client_to_server": hexd(upd["client-to-server"]),
            "phase1_server_to_client": hexd(upd["server-to-client"]),
            "phase0_p1_ratchet_g1_c2s": hexd(ratchet13(keys["client-to-server"], epoch, 0, 1)),
            "frame_phase0_seq0": hexd(phase0["frame"]), "frame_phase1_seq5": hexd(phase1["frame"]),
        },
    }


# ---------------------------------------------------------------- AQS-CS-14 (AQS-SPEC-CS14-001 v1.0)

DOMAIN14 = b"AQS-CS-14 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK v1"


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:  # RFC 5869, SHA-512
    return hmac512(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:  # RFC 5869, SHA-512
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac512(prk, t + info + bytes([i]))
        out += t
        i += 1
    return out[:length]


def offer14(p256_spki: bytes, ek: bytes, psk_id: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ek) == MLKEM1024_EK and len(psk_id) <= 255
    return (b"AQH14" + b"\x01" + b"\x0e" + be16(len(p256_spki)) + be16(len(ek)) + bytes([len(psk_id)])
            + p256_spki + ek + psk_id)


def share14(p256_spki: bytes, ct: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ct) == MLKEM1024_CIPHERTEXT
    return b"AQR14" + b"\x01" + b"\x0e" + be16(len(p256_spki)) + be16(len(ct)) + p256_spki + ct


def transcript14(ctx, server_mldsa, client_mldsa, off, share) -> bytes:
    data = DOMAIN14
    for part in (ctx, server_mldsa, client_mldsa, off, share):
        data += be32(len(part)) + part
    return hashlib.sha512(data).digest()


def handshake_keys14(ss_kem: bytes, ss_ecdh: bytes, psk: bytes | None, th: bytes, epoch: int) -> dict[str, bytes]:
    prk = hkdf_extract(th, ss_kem + ss_ecdh + (psk if psk is not None else bytes(32)))
    keys = {name: hkdf_expand(prk, b"AQS-CS-14 " + name.encode() + be64(epoch), 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm")}
    for name in ("root", "exporter"):
        keys[name] = hkdf_expand(prk, b"AQS-CS-14 " + name.encode() + be64(epoch), 64)
    return keys


def confirmation14(key: bytes, role: str, th: bytes) -> bytes:
    return hmac512(key, f"AQS-CS-14 {role} authentication ML-DSA-87 v1".encode("ascii") + th)[:32]


def exporter14(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    return hkdf_expand(secret, b"AQS-CS-14 exporter " + label.encode("ascii") + b"\x00" + be32(len(context)) + context, length)


def key_update14(root, ss, th, epoch, phase, ek, ct) -> dict[str, bytes]:
    ut = hashlib.sha512(b"AQS-CS-14 key update v1" + th + be32(phase) + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    new_root = hmac512(ut, root + ss)
    out = {"root": new_root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = hkdf_expand(new_root, f"AQS-CS-14 {d} phase".encode() + be64(epoch) + be32(phase), 32)
    return out


def seal_frame14(tk: bytes, th: bytes, epoch: int, phase: int, seq: int, rtype: int,
                 key_id: str, nonce: bytes, plaintext: bytes, user_aad: bytes) -> bytes:
    kid = key_id.encode("utf-8")
    header = b"AQSC" + b"\x01\x00\x0e" + be64(epoch) + be16(len(kid)) + kid + nonce + th
    frame_header = b"AQF6" + be64(seq) + be32(phase) + bytes([rtype])
    frame_aad = frame_header + be32(len(user_aad)) + user_aad
    envelope_aad = header + be64(len(frame_aad)) + frame_aad
    record_aad = b"AQS-CS-14" + th + be64(epoch) + be64(len(envelope_aad)) + envelope_aad
    prk = hmac512(th, tk)
    aead_key = expand(prk, b"AQS-CS-14 record key AES-256-GCM-SIV", epoch)
    commit_key = expand(prk, b"AQS-CS-14 envelope commitment HMAC-SHA-256", epoch)
    body = aes256_gcm_siv_seal(aead_key, nonce, plaintext, record_aad)
    commit = hmac.new(commit_key, b"AQS-CS-14 envelope commitment v1" + nonce + be64(len(record_aad))
                      + record_aad + be64(len(body)) + body, hashlib.sha256).digest()
    return frame_header + header + body + commit


def vectors14() -> dict:
    epoch = 14
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_mldsa = bytes((i * 3 + 2) & 0xFF for i in range(2614))  # synthetic fixed bytes
    client_mldsa = bytes((i * 5 + 4) & 0xFF for i in range(2614))
    client_p256 = bytes((i * 13 + 5) & 0xFF for i in range(91))
    server_p256 = bytes((i * 11 + 3) & 0xFF for i in range(91))
    ek = bytes((i * 29 + 3) & 0xFF for i in range(MLKEM1024_EK))
    ct = bytes((i * 31 + 11) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    ss_kem, ss_ecdh = bytes(range(0x40, 0x60)), bytes(range(0x80, 0xA0))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    share = share14(server_p256, ct)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_share_sha512": hashlib.sha512(share).hexdigest()}
    for mode, pid, key in (("nopsk", b"", None), ("psk", psk_id, psk)):
        off = offer14(client_p256, ek, pid)
        th = transcript14(ctx, server_mldsa, client_mldsa, off, share)
        keys = handshake_keys14(ss_kem, ss_ecdh, key, th, epoch)
        out[f"{mode}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{mode}_transcript"] = hexd(th)
        out.update({f"{mode}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{mode}_client_confirmation"] = hexd(confirmation14(keys["client-confirm"], "client", th))
        out[f"{mode}_server_confirmation"] = hexd(confirmation14(keys["server-confirm"], "server", th))
        out[f"{mode}_export_test_32"] = hexd(exporter14(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if mode == "psk":
            out["psk_frame_phase0_seq0"] = hexd(seal_frame14(keys["client-to-server"], th, epoch, 0, 0, 0, "kid-1",
                                                             bytes(range(0x60, 0x6C)), b"cs14 phase 0", b"aad"))
            upd = key_update14(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1,
                               bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK)),
                               bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT)))
            out["psk_phase1_root"] = hexd(upd["root"])
            out["psk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    return {
        "profile": "AQS-CS-14", "spec": "AQS-SPEC-CS14-001 v1.0",
        "note": "SPKI, encapsulation-key, ciphertext, PSK and shared-secret inputs are fixed synthetic bytes, not real key material.",
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_ecdh": hexd(ss_ecdh),
                   "psk_identity_utf8": "psk-1", "psk": hexd(psk),
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "frame": "PSK mode, client-to-server, phase 0, seq 0, type 0, key_id kid-1, user AAD 'aad'",
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df"},
        "outputs": out,
    }



DOMAIN15 = b"AQS-CS-15 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity v1"


def chain_id15(server_mldsa: bytes, client_mldsa: bytes) -> bytes:
    data = b"AQS-CS-15 chain id v1" + be32(len(server_mldsa)) + server_mldsa + be32(len(client_mldsa)) + client_mldsa
    return hashlib.sha256(data).digest()[:16]


def chain_binder15(chain: bytes, cid: bytes, index: int, ek: bytes, p256_spki: bytes, psk_id: bytes) -> bytes:
    assert len(chain) == 32 and len(cid) == 16
    msg = (b"AQS-CS-15 chain binder v1" + cid + be64(index)
           + be32(len(ek)) + ek + be32(len(p256_spki)) + p256_spki
           + bytes([0 if len(psk_id) == 0 else 1]) + be32(len(psk_id)) + psk_id)
    return hmac512(chain, msg)[:32]


def offer15(p256_spki: bytes, ek: bytes, psk_id: bytes, chain_index: int, binder: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ek) == MLKEM1024_EK and len(psk_id) <= 255
    assert (chain_index != 0) == (len(binder) == 32)
    return (b"AQH15" + b"\x01" + b"\x0f" + be16(len(p256_spki)) + be16(len(ek)) + bytes([len(psk_id)])
            + bytes([1 if binder else 0]) + be64(chain_index)
            + p256_spki + ek + psk_id + binder)


def share15(p256_spki: bytes, ct: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ct) == MLKEM1024_CIPHERTEXT
    return b"AQR15" + b"\x01" + b"\x0f" + be16(len(p256_spki)) + be16(len(ct)) + p256_spki + ct


def transcript15(ctx, server_mldsa, client_mldsa, off, share) -> bytes:
    data = DOMAIN15
    for part in (ctx, server_mldsa, client_mldsa, off, share):
        data += be32(len(part)) + part
    return hashlib.sha512(data).digest()


def handshake_keys15(ss_kem: bytes, ss_ecdh: bytes, psk: bytes | None, chain: bytes | None,
                     th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = ss_kem + ss_ecdh + (psk if psk is not None else bytes(32)) + (chain if chain is not None else bytes(32))
    prk = hkdf_extract(th, ikm)
    keys = {name: hkdf_expand(prk, b"AQS-CS-15 " + name.encode() + be64(epoch), 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm", "continuity")}
    for name in ("root", "exporter"):
        keys[name] = hkdf_expand(prk, b"AQS-CS-15 " + name.encode() + be64(epoch), 64)
    return keys


def confirmation15(key: bytes, role: str, th: bytes) -> bytes:
    return hmac512(key, f"AQS-CS-15 {role} authentication ML-DSA-87 v1".encode("ascii") + th)[:32]


def exporter15(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    return hkdf_expand(secret, b"AQS-CS-15 exporter " + label.encode("ascii") + b"\x00" + be32(len(context)) + context, length)


def key_update15(root, ss, th, epoch, phase, ek, ct) -> dict[str, bytes]:
    ut = hashlib.sha512(b"AQS-CS-15 key update v1" + th + be32(phase) + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    new_root = hmac512(ut, root + ss)
    out = {"root": new_root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = hkdf_expand(new_root, f"AQS-CS-15 {d} phase".encode() + be64(epoch) + be32(phase), 32)
    return out


def seal_frame15(tk: bytes, th: bytes, epoch: int, phase: int, seq: int, rtype: int,
                 key_id: str, nonce: bytes, plaintext: bytes, user_aad: bytes) -> bytes:
    kid = key_id.encode("utf-8")
    header = b"AQSC" + b"\x01\x00\x0f" + be64(epoch) + be16(len(kid)) + kid + nonce + th
    frame_header = b"AQF7" + be64(seq) + be32(phase) + bytes([rtype])
    frame_aad = frame_header + be32(len(user_aad)) + user_aad
    envelope_aad = header + be64(len(frame_aad)) + frame_aad
    record_aad = b"AQS-CS-15" + th + be64(epoch) + be64(len(envelope_aad)) + envelope_aad
    prk = hmac512(th, tk)
    aead_key = expand(prk, b"AQS-CS-15 record key AES-256-GCM-SIV", epoch)
    commit_key = expand(prk, b"AQS-CS-15 envelope commitment HMAC-SHA-256", epoch)
    body = aes256_gcm_siv_seal(aead_key, nonce, plaintext, record_aad)
    commit = hmac.new(commit_key, b"AQS-CS-15 envelope commitment v1" + nonce + be64(len(record_aad))
                      + record_aad + be64(len(body)) + body, hashlib.sha256).digest()
    return frame_header + header + body + commit


def vectors15() -> dict:
    epoch = 15
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_mldsa = bytes((i * 3 + 2) & 0xFF for i in range(2614))  # synthetic fixed bytes
    client_mldsa = bytes((i * 5 + 4) & 0xFF for i in range(2614))
    client_p256 = bytes((i * 13 + 5) & 0xFF for i in range(91))
    server_p256 = bytes((i * 11 + 3) & 0xFF for i in range(91))
    ek = bytes((i * 29 + 3) & 0xFF for i in range(MLKEM1024_EK))
    ct = bytes((i * 31 + 11) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    ss_kem, ss_ecdh = bytes(range(0x40, 0x60)), bytes(range(0x80, 0xA0))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    chain = bytes(range(0x10, 0x30))
    chain_index = 7
    share = share15(server_p256, ct)
    cid = chain_id15(server_mldsa, client_mldsa)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_share_sha512": hashlib.sha512(share).hexdigest(), "chain_id": hexd(cid)}
    # Three modes: first contact (no chain, no PSK), a continued chain, and a continued chain with a PSK.
    modes = (("bootstrap", b"", None, None, 0),
             ("chain", b"", None, chain, chain_index),
             ("chainpsk", psk_id, psk, chain, chain_index))
    for mode, pid, key, chn, idx in modes:
        binder = chain_binder15(chn, cid, idx, ek, client_p256, pid) if idx else b""
        off = offer15(client_p256, ek, pid, idx, binder)
        th = transcript15(ctx, server_mldsa, client_mldsa, off, share)
        keys = handshake_keys15(ss_kem, ss_ecdh, key, chn, th, epoch)
        if binder:
            out[f"{mode}_chain_binder"] = hexd(binder)
        out[f"{mode}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{mode}_transcript"] = hexd(th)
        out.update({f"{mode}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{mode}_client_confirmation"] = hexd(confirmation15(keys["client-confirm"], "client", th))
        out[f"{mode}_server_confirmation"] = hexd(confirmation15(keys["server-confirm"], "server", th))
        out[f"{mode}_export_test_32"] = hexd(exporter15(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if mode == "chainpsk":
            out["chainpsk_frame_phase0_seq0"] = hexd(seal_frame15(keys["client-to-server"], th, epoch, 0, 0, 0, "kid-1",
                                                                  bytes(range(0x60, 0x6C)), b"cs15 phase 0", b"aad"))
            upd = key_update15(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1,
                               bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK)),
                               bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT)))
            out["chainpsk_phase1_root"] = hexd(upd["root"])
            out["chainpsk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    return {
        "profile": "AQS-CS-15", "spec": "AQS-SPEC-CS15-001 v1.0",
        "note": "SPKI, encapsulation-key, ciphertext, PSK, chain and shared-secret inputs are fixed synthetic bytes, not real key material.",
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_ecdh": hexd(ss_ecdh),
                   "psk_identity_utf8": "psk-1", "psk": hexd(psk),
                   "chain": hexd(chain), "chain_index": chain_index,
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "frame": "chain+PSK mode, client-to-server, phase 0, seq 0, type 0, key_id kid-1, user AAD 'aad'",
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df"},
        "outputs": out,
    }



DOMAIN16 = b"AQS-CS-16 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity dual-extract v1"


def dual_extract16(ikm: bytes, th: bytes) -> bytes:
    """M1: PRK = HMAC(TH, IKM) XOR HMAC(IKM, "AQS-CS-16 dual extract v1" || TH).

    The first term is RFC 5869 / SP 800-56C extract, which keys HMAC with the public salt and so needs HMAC to be a
    dual-PRF. The second keys HMAC with the secret, needing only the ordinary PRF assumption. XOR is pseudorandom if
    either term is.
    """
    salt_keyed = hmac512(th, ikm)
    secret_keyed = hmac512(ikm, b"AQS-CS-16 dual extract v1" + th)
    return bytes(a ^ b for a, b in zip(salt_keyed, secret_keyed))


def chain_id16(server_mldsa: bytes, client_mldsa: bytes) -> bytes:
    data = b"AQS-CS-16 chain id v1" + be32(len(server_mldsa)) + server_mldsa + be32(len(client_mldsa)) + client_mldsa
    return hashlib.sha256(data).digest()[:16]


def chain_binder16(chain: bytes, cid: bytes, index: int, ek: bytes, p256_spki: bytes, psk_id: bytes) -> bytes:
    assert len(chain) == 32 and len(cid) == 16
    msg = (b"AQS-CS-16 chain binder v1" + cid + be64(index)
           + be32(len(ek)) + ek + be32(len(p256_spki)) + p256_spki
           + bytes([0 if len(psk_id) == 0 else 1]) + be32(len(psk_id)) + psk_id)
    return hmac512(chain, msg)[:32]


def offer16(p256_spki: bytes, ek: bytes, psk_id: bytes, chain_index: int, binder: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ek) == MLKEM1024_EK and len(psk_id) <= 255
    assert (chain_index != 0) == (len(binder) == 32)
    return (b"AQH16" + b"\x01" + b"\x10" + be16(len(p256_spki)) + be16(len(ek)) + bytes([len(psk_id)])
            + bytes([1 if binder else 0]) + be64(chain_index)
            + p256_spki + ek + psk_id + binder)


def share16(p256_spki: bytes, ct: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ct) == MLKEM1024_CIPHERTEXT
    return b"AQR16" + b"\x01" + b"\x10" + be16(len(p256_spki)) + be16(len(ct)) + p256_spki + ct


def transcript16(ctx, server_mldsa, client_mldsa, off, share) -> bytes:
    data = DOMAIN16
    for part in (ctx, server_mldsa, client_mldsa, off, share):
        data += be32(len(part)) + part
    return hashlib.sha512(data).digest()


def handshake_keys16(ss_kem: bytes, ss_ecdh: bytes, psk: bytes | None, chain: bytes | None,
                     th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = ss_kem + ss_ecdh + (psk if psk is not None else bytes(32)) + (chain if chain is not None else bytes(32))
    prk = dual_extract16(ikm, th)
    keys = {name: hkdf_expand(prk, b"AQS-CS-16 " + name.encode() + be64(epoch), 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm", "continuity")}
    for name in ("root", "exporter"):
        keys[name] = hkdf_expand(prk, b"AQS-CS-16 " + name.encode() + be64(epoch), 64)
    return keys


def confirmation16(key: bytes, role: str, th: bytes) -> bytes:
    return hmac512(key, f"AQS-CS-16 {role} authentication ML-DSA-87 v1".encode("ascii") + th)[:32]


def exporter16(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    return hkdf_expand(secret, b"AQS-CS-16 exporter " + label.encode("ascii") + b"\x00" + be32(len(context)) + context, length)


def key_update16(root, ss, th, epoch, phase, ek, ct) -> dict[str, bytes]:
    ut = hashlib.sha512(b"AQS-CS-16 key update v1" + th + be32(phase) + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    new_root = hmac512(ut, root + ss)
    out = {"root": new_root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = hkdf_expand(new_root, f"AQS-CS-16 {d} phase".encode() + be64(epoch) + be32(phase), 32)
    return out


def seal_frame16(tk: bytes, th: bytes, epoch: int, phase: int, seq: int, rtype: int,
                 key_id: str, nonce: bytes, plaintext: bytes, user_aad: bytes) -> bytes:
    kid = key_id.encode("utf-8")
    header = b"AQSC" + b"\x01\x00\x10" + be64(epoch) + be16(len(kid)) + kid + nonce + th
    frame_header = b"AQF8" + be64(seq) + be32(phase) + bytes([rtype])
    frame_aad = frame_header + be32(len(user_aad)) + user_aad
    envelope_aad = header + be64(len(frame_aad)) + frame_aad
    record_aad = b"AQS-CS-16" + th + be64(epoch) + be64(len(envelope_aad)) + envelope_aad
    # The record layer is CS-2's: a single-argument extract keyed by TH, unchanged by M1 (which is handshake-only).
    prk = hmac512(th, tk)
    aead_key = expand(prk, b"AQS-CS-16 record key AES-256-GCM-SIV", epoch)
    commit_key = expand(prk, b"AQS-CS-16 envelope commitment HMAC-SHA-256", epoch)
    body = aes256_gcm_siv_seal(aead_key, nonce, plaintext, record_aad)
    commit = hmac.new(commit_key, b"AQS-CS-16 envelope commitment v1" + nonce + be64(len(record_aad))
                      + record_aad + be64(len(body)) + body, hashlib.sha256).digest()
    return frame_header + header + body + commit


def vectors16() -> dict:
    epoch = 16
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_mldsa = bytes((i * 3 + 2) & 0xFF for i in range(2614))  # synthetic fixed bytes
    client_mldsa = bytes((i * 5 + 4) & 0xFF for i in range(2614))
    client_p256 = bytes((i * 13 + 5) & 0xFF for i in range(91))
    server_p256 = bytes((i * 11 + 3) & 0xFF for i in range(91))
    ek = bytes((i * 29 + 3) & 0xFF for i in range(MLKEM1024_EK))
    ct = bytes((i * 31 + 11) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    ss_kem, ss_ecdh = bytes(range(0x40, 0x60)), bytes(range(0x80, 0xA0))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    chain = bytes(range(0x10, 0x30))
    chain_index = 7
    share = share16(server_p256, ct)
    cid = chain_id16(server_mldsa, client_mldsa)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_share_sha512": hashlib.sha512(share).hexdigest(), "chain_id": hexd(cid)}
    # M1 shown term by term, so a reviewer can check the XOR rather than only the result.
    ikm_demo = ss_kem + ss_ecdh + psk + chain
    th_demo = transcript16(ctx, server_mldsa, client_mldsa,
                           offer16(client_p256, ek, psk_id, chain_index,
                                   chain_binder16(chain, cid, chain_index, ek, client_p256, psk_id)), share)
    out["m1_salt_keyed_term"] = hexd(hmac512(th_demo, ikm_demo))
    out["m1_secret_keyed_term"] = hexd(hmac512(ikm_demo, b"AQS-CS-16 dual extract v1" + th_demo))
    out["m1_dual_extract_prk"] = hexd(dual_extract16(ikm_demo, th_demo))
    modes = (("bootstrap", b"", None, None, 0),
             ("chain", b"", None, chain, chain_index),
             ("chainpsk", psk_id, psk, chain, chain_index))
    for mode, pid, key, chn, idx in modes:
        binder = chain_binder16(chn, cid, idx, ek, client_p256, pid) if idx else b""
        off = offer16(client_p256, ek, pid, idx, binder)
        th = transcript16(ctx, server_mldsa, client_mldsa, off, share)
        keys = handshake_keys16(ss_kem, ss_ecdh, key, chn, th, epoch)
        if binder:
            out[f"{mode}_chain_binder"] = hexd(binder)
        out[f"{mode}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{mode}_transcript"] = hexd(th)
        out.update({f"{mode}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{mode}_client_confirmation"] = hexd(confirmation16(keys["client-confirm"], "client", th))
        out[f"{mode}_server_confirmation"] = hexd(confirmation16(keys["server-confirm"], "server", th))
        out[f"{mode}_export_test_32"] = hexd(exporter16(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if mode == "chainpsk":
            out["chainpsk_frame_phase0_seq0"] = hexd(seal_frame16(keys["client-to-server"], th, epoch, 0, 0, 0, "kid-1",
                                                                  bytes(range(0x60, 0x6C)), b"cs16 phase 0", b"aad"))
            upd = key_update16(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1,
                               bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK)),
                               bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT)))
            out["chainpsk_phase1_root"] = hexd(upd["root"])
            out["chainpsk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    return {
        "profile": "AQS-CS-16", "spec": "AQS-SPEC-CS16-001 v1.0",
        "note": "SPKI, encapsulation-key, ciphertext, PSK, chain and shared-secret inputs are fixed synthetic bytes, not real key material.",
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_ecdh": hexd(ss_ecdh),
                   "psk_identity_utf8": "psk-1", "psk": hexd(psk),
                   "chain": hexd(chain), "chain_index": chain_index,
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "frame": "chain+PSK mode, client-to-server, phase 0, seq 0, type 0, key_id kid-1, user AAD 'aad'",
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df",
                   "m1_terms": "both dual-extract terms over the chain+PSK transcript, so the XOR can be checked"},
        "outputs": out,
    }


# ---------------------------------------------------------------------------
# AQS-CS-17: Keccak primitives (FIPS 202 / SP 800-185), embedded because hashlib
# offers shake_256 but not cSHAKE, and KMAC cannot be built on shake_256: cSHAKE
# uses domain suffix 0x04 where SHAKE uses 0x1F. This is the published algorithm
# transcribed, not new cryptographic mathematics. Verified against hashlib's
# shake_256 and against .NET's Kmac256, including SP 800-185 Sample 4.
# ---------------------------------------------------------------------------

RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
MASK = (1 << 64) - 1


def _rotl(value: int, shift: int) -> int:
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & MASK


def _keccak_f(state: list[list[int]]) -> None:
    for rnd in range(24):
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl(state[x][y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & MASK) & b[(x + 2) % 5][y])
        state[0][0] ^= RC[rnd]


def _keccak(rate_bytes: int, data: bytes, suffix: int, out_len: int) -> bytes:
    state = [[0] * 5 for _ in range(5)]
    block = bytearray()

    def absorb(chunk: bytes) -> None:
        for i in range(0, rate_bytes, 8):
            lane = int.from_bytes(chunk[i:i + 8], "little")
            state[(i // 8) % 5][(i // 8) // 5] ^= lane
        _keccak_f(state)

    offset = 0
    while len(data) - offset >= rate_bytes:
        absorb(data[offset:offset + rate_bytes])
        offset += rate_bytes
    block = bytearray(data[offset:])
    block.append(suffix)
    block.extend(b"\x00" * (rate_bytes - len(block)))
    block[rate_bytes - 1] ^= 0x80
    absorb(bytes(block))

    out = bytearray()
    while len(out) < out_len:
        for i in range(0, rate_bytes, 8):
            out.extend(state[(i // 8) % 5][(i // 8) // 5].to_bytes(8, "little"))
            if len(out) >= out_len:
                break
        if len(out) < out_len:
            _keccak_f(state)
    return bytes(out[:out_len])


def left_encode(value: int) -> bytes:
    if value == 0:
        return b"\x01\x00"
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return bytes([len(raw)]) + raw


def right_encode(value: int) -> bytes:
    if value == 0:
        return b"\x00\x01"
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return raw + bytes([len(raw)])


def encode_string(value: bytes) -> bytes:
    return left_encode(len(value) * 8) + value


def bytepad(value: bytes, width: int) -> bytes:
    padded = left_encode(width) + value
    if len(padded) % width:
        padded += b"\x00" * (width - len(padded) % width)
    return padded


def cshake256(data: bytes, out_len: int, name: bytes, custom: bytes) -> bytes:
    if not name and not custom:
        return _keccak(136, data, 0x1F, out_len)
    prefix = bytepad(encode_string(name) + encode_string(custom), 136)
    return _keccak(136, prefix + data, 0x04, out_len)


def kmac256(key: bytes, data: bytes, out_len: int, custom: bytes = b"") -> bytes:
    """KMAC256 per SP 800-185, matching .NET's Kmac256.HashData(key, source, outputLength, customizationString)."""
    newx = bytepad(encode_string(key), 136) + data + right_encode(out_len * 8)
    return cshake256(newx, out_len, b"KMAC", custom)

DOMAIN17 = b"AQS-CS-17 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 PSK continuity dual-extract KMAC v1"
HQC256_PK = 7237
HQC256_CT = 14421
X448_PUBLIC = 56
X448_SHARED = 56


def dual_extract17(ikm: bytes, th: bytes) -> bytes:
    """M1 with KMAC256: PRK = KMAC(TH, IKM, 64, "extract") XOR KMAC(IKM, TH, 64, "dual extract").

    KMAC's customization string supplies the domain separation that CS-16 encoded by prepending a label
    to the message, so the two terms are separated by construction rather than by convention.
    """
    salt_keyed = kmac256(th, ikm, 64, b"AQS-CS-17 extract v1")
    secret_keyed = kmac256(ikm, th, 64, b"AQS-CS-17 dual extract v1")
    return bytes(a ^ b for a, b in zip(salt_keyed, secret_keyed))


def chain_id17(server_mldsa: bytes, client_mldsa: bytes) -> bytes:
    data = b"AQS-CS-17 chain id v1" + be32(len(server_mldsa)) + server_mldsa + be32(len(client_mldsa)) + client_mldsa
    return hashlib.sha256(data).digest()[:16]


def chain_binder17(chain: bytes, cid: bytes, index: int, ek: bytes, x448_pub: bytes, hqc_pk: bytes,
                   psk_id: bytes) -> bytes:
    assert len(chain) == 32 and len(cid) == 16
    msg = (cid + be64(index) + be32(len(ek)) + ek + be32(len(x448_pub)) + x448_pub
           + be32(len(hqc_pk)) + hqc_pk + bytes([0 if len(psk_id) == 0 else 1]) + be32(len(psk_id)) + psk_id)
    return kmac256(chain, msg, 32, b"AQS-CS-17 chain binder v1")


def offer17(x448_pub: bytes, ek: bytes, hqc_pk: bytes, psk_id: bytes, chain_index: int, binder: bytes) -> bytes:
    assert len(x448_pub) == X448_PUBLIC and len(ek) == MLKEM1024_EK and len(hqc_pk) == HQC256_PK
    assert len(psk_id) <= 255 and (chain_index != 0) == (len(binder) == 32)
    return (b"AQH17" + b"\x01" + b"\x11" + be16(len(x448_pub)) + be16(len(ek)) + be16(len(hqc_pk))
            + bytes([len(psk_id)]) + bytes([1 if binder else 0]) + be64(chain_index)
            + x448_pub + ek + hqc_pk + psk_id + binder)


def share17(x448_pub: bytes, ct: bytes, hqc_ct: bytes) -> bytes:
    assert len(x448_pub) == X448_PUBLIC and len(ct) == MLKEM1024_CIPHERTEXT and len(hqc_ct) == HQC256_CT
    return (b"AQR17" + b"\x01" + b"\x11" + be16(len(x448_pub)) + be16(len(ct)) + be16(len(hqc_ct))
            + x448_pub + ct + hqc_ct)


def transcript17(ctx, server_mldsa, client_mldsa, off, share) -> bytes:
    """SHA3-512, not SHA-512: Keccak is already a hard dependency through FIPS 203 and FIPS 204."""
    data = DOMAIN17
    for part in (ctx, server_mldsa, client_mldsa, off, share):
        data += be32(len(part)) + part
    return hashlib.sha3_512(data).digest()


def expand17(prk: bytes, label: str, epoch: int, length: int) -> bytes:
    return kmac256(prk, be64(epoch), length, b"AQS-CS-17 " + label.encode())


def handshake_keys17(ss_kem: bytes, ss_hqc: bytes, ss_x448: bytes, psk: bytes | None, chain: bytes | None,
                     th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = (ss_kem + ss_hqc + ss_x448 + (psk if psk is not None else bytes(32))
           + (chain if chain is not None else bytes(32)))
    assert len(ikm) == 184
    prk = dual_extract17(ikm, th)
    keys = {name: expand17(prk, name, epoch, 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm", "continuity")}
    for name in ("root", "exporter"):
        keys[name] = expand17(prk, name, epoch, 64)
    return keys


def confirmation17(key: bytes, role: str, th: bytes) -> bytes:
    return kmac256(key, th, 32, f"AQS-CS-17 {role} key confirmation v1".encode())


def exporter17(secret: bytes, label: str, ctx: bytes, length: int) -> bytes:
    info = b"\x00" + be32(len(ctx)) + ctx
    return kmac256(secret, info, length, f"AQS-CS-17 exporter {label}".encode())


def key_update17(prev_root: bytes, ss: bytes, th: bytes, epoch: int, phase: int, ek: bytes, ct: bytes) -> dict:
    ut = hashlib.sha3_512(b"AQS-CS-17 key update v1" + th + be32(phase)
                          + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    root = kmac256(ut, prev_root + ss, 64, b"AQS-CS-17 key update v1")
    out = {"root": root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = kmac256(root, be64(epoch) + be32(phase), 32, f"AQS-CS-17 {d} phase".encode())
    return out


def vectors17() -> dict:
    epoch = 17
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_mldsa = bytes((i * 3 + 2) & 0xFF for i in range(2614))
    client_mldsa = bytes((i * 5 + 4) & 0xFF for i in range(2614))
    client_x448 = bytes((i * 13 + 5) & 0xFF for i in range(X448_PUBLIC))
    server_x448 = bytes((i * 11 + 3) & 0xFF for i in range(X448_PUBLIC))
    ek = bytes((i * 29 + 3) & 0xFF for i in range(MLKEM1024_EK))
    ct = bytes((i * 31 + 11) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    hqc_pk = bytes((i * 37 + 13) & 0xFF for i in range(HQC256_PK))
    hqc_ct = bytes((i * 41 + 17) & 0xFF for i in range(HQC256_CT))
    ss_kem = bytes(range(0x40, 0x60))
    ss_hqc = bytes(range(0xE0, 0x100))
    ss_x448 = bytes((i * 7 + 1) & 0xFF for i in range(X448_SHARED))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    chain = bytes(range(0x10, 0x30))
    chain_index = 7
    share = share17(server_x448, ct, hqc_ct)
    cid = chain_id17(server_mldsa, client_mldsa)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_share_sha512": hashlib.sha512(share).hexdigest(), "chain_id": hexd(cid)}
    ikm_demo = ss_kem + ss_hqc + ss_x448 + psk + chain
    th_demo = transcript17(ctx, server_mldsa, client_mldsa,
                           offer17(client_x448, ek, hqc_pk, psk_id, chain_index,
                                   chain_binder17(chain, cid, chain_index, ek, client_x448, hqc_pk, psk_id)), share)
    out["m1_salt_keyed_term"] = hexd(kmac256(th_demo, ikm_demo, 64, b"AQS-CS-17 extract v1"))
    out["m1_secret_keyed_term"] = hexd(kmac256(ikm_demo, th_demo, 64, b"AQS-CS-17 dual extract v1"))
    out["m1_dual_extract_prk"] = hexd(dual_extract17(ikm_demo, th_demo))
    modes = (("bootstrap", b"", None, None, 0),
             ("chain", b"", None, chain, chain_index),
             ("chainpsk", psk_id, psk, chain, chain_index))
    for mode, pid, key, chn, idx in modes:
        binder = chain_binder17(chn, cid, idx, ek, client_x448, hqc_pk, pid) if idx else b""
        off = offer17(client_x448, ek, hqc_pk, pid, idx, binder)
        th = transcript17(ctx, server_mldsa, client_mldsa, off, share)
        keys = handshake_keys17(ss_kem, ss_hqc, ss_x448, key, chn, th, epoch)
        if binder:
            out[f"{mode}_chain_binder"] = hexd(binder)
        out[f"{mode}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{mode}_transcript"] = hexd(th)
        out.update({f"{mode}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{mode}_client_confirmation"] = hexd(confirmation17(keys["client-confirm"], "client", th))
        out[f"{mode}_server_confirmation"] = hexd(confirmation17(keys["server-confirm"], "server", th))
        out[f"{mode}_export_test_32"] = hexd(exporter17(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if mode == "chainpsk":
            upd = key_update17(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1,
                               bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK)),
                               bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT)))
            out["chainpsk_phase1_root"] = hexd(upd["root"])
            out["chainpsk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    return {
        "profile": "AQS-CS-17", "spec": "AQS-SPEC-CS17-001 v1.0",
        "note": ("SPKI, encapsulation-key, ciphertext, HQC, X448, PSK, chain and shared-secret inputs are fixed "
                 "synthetic bytes, not real key material. ss_hqc and ss_x448 are given rather than computed, as "
                 "ss_kem already was: these vectors pin the transcript and the key schedule, not the KEMs."),
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_hqc": hexd(ss_hqc),
                   "ss_x448": hexd(ss_x448), "psk_identity_utf8": "psk-1", "psk": hexd(psk),
                   "chain": hexd(chain), "chain_index": chain_index,
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "hqc_pk_pattern": "(i*37+13)&0xff x7237", "hqc_ct_pattern": "(i*41+17)&0xff x14421",
                   "client_x448_pattern": "(i*13+5)&0xff x56", "server_x448_pattern": "(i*11+3)&0xff x56",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df",
                   "m1_terms": "both dual-extract terms over the chain+PSK transcript, so the XOR can be checked"},
        "outputs": out,
    }


# FIPS 205 Table 2, SLH-DSA-SHAKE-256f: 64-byte public key, 49 856-byte signature, security category 5.
SLHDSA_SHAKE_256F_PK = 64
SLHDSA_SHAKE_256F_SIG = 49856


def identity20(mldsa_spki: bytes, slh_pk: bytes) -> bytes:
    """CS-20 binds a peer's whole identity: the ML-DSA-87 SPKI and the raw SLH-DSA public key."""
    assert len(slh_pk) == SLHDSA_SHAKE_256F_PK
    return be32(len(mldsa_spki)) + mldsa_spki + be32(len(slh_pk)) + slh_pk


DOMAIN20 = (b"AQS-CS-20 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 SLH-DSA-SHAKE-256f "
            b"PSK continuity dual-extract KMAC v1")
HQC256_PK = 7237
HQC256_CT = 14421
X448_PUBLIC = 56
X448_SHARED = 56


def dual_extract20(ikm: bytes, th: bytes) -> bytes:
    """M1 with KMAC256: PRK = KMAC(TH, IKM, 64, "extract") XOR KMAC(IKM, TH, 64, "dual extract").

    KMAC's customization string supplies the domain separation that CS-16 encoded by prepending a label
    to the message, so the two terms are separated by construction rather than by convention.
    """
    salt_keyed = kmac256(th, ikm, 64, b"AQS-CS-20 extract v1")
    secret_keyed = kmac256(ikm, th, 64, b"AQS-CS-20 dual extract v1")
    return bytes(a ^ b for a, b in zip(salt_keyed, secret_keyed))


def chain_id20(server_mldsa: bytes, client_mldsa: bytes) -> bytes:
    data = b"AQS-CS-20 chain id v1" + be32(len(server_mldsa)) + server_mldsa + be32(len(client_mldsa)) + client_mldsa
    return hashlib.sha256(data).digest()[:16]


def chain_binder20(chain: bytes, cid: bytes, index: int, ek: bytes, x448_pub: bytes, hqc_pk: bytes,
                   psk_id: bytes) -> bytes:
    assert len(chain) == 32 and len(cid) == 16
    msg = (cid + be64(index) + be32(len(ek)) + ek + be32(len(x448_pub)) + x448_pub
           + be32(len(hqc_pk)) + hqc_pk + bytes([0 if len(psk_id) == 0 else 1]) + be32(len(psk_id)) + psk_id)
    return kmac256(chain, msg, 32, b"AQS-CS-20 chain binder v1")


def offer20(x448_pub: bytes, ek: bytes, hqc_pk: bytes, psk_id: bytes, chain_index: int, binder: bytes) -> bytes:
    assert len(x448_pub) == X448_PUBLIC and len(ek) == MLKEM1024_EK and len(hqc_pk) == HQC256_PK
    assert len(psk_id) <= 255 and (chain_index != 0) == (len(binder) == 32)
    return (b"AQH20" + b"\x01" + b"\x14" + be16(len(x448_pub)) + be16(len(ek)) + be16(len(hqc_pk))
            + bytes([len(psk_id)]) + bytes([1 if binder else 0]) + be64(chain_index)
            + x448_pub + ek + hqc_pk + psk_id + binder)


def share20(x448_pub: bytes, ct: bytes, hqc_ct: bytes) -> bytes:
    assert len(x448_pub) == X448_PUBLIC and len(ct) == MLKEM1024_CIPHERTEXT and len(hqc_ct) == HQC256_CT
    return (b"AQR20" + b"\x01" + b"\x14" + be16(len(x448_pub)) + be16(len(ct)) + be16(len(hqc_ct))
            + x448_pub + ct + hqc_ct)


def transcript20(ctx, server_mldsa, client_mldsa, off, share) -> bytes:
    """SHA3-512, not SHA-512: Keccak is already a hard dependency through FIPS 203 and FIPS 204."""
    data = DOMAIN20
    for part in (ctx, server_mldsa, client_mldsa, off, share):
        data += be32(len(part)) + part
    return hashlib.sha3_512(data).digest()


def expand20(prk: bytes, label: str, epoch: int, length: int) -> bytes:
    return kmac256(prk, be64(epoch), length, b"AQS-CS-20 " + label.encode())


def handshake_keys20(ss_kem: bytes, ss_hqc: bytes, ss_x448: bytes, psk: bytes | None, chain: bytes | None,
                     th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = (ss_kem + ss_hqc + ss_x448 + (psk if psk is not None else bytes(32))
           + (chain if chain is not None else bytes(32)))
    assert len(ikm) == 184
    prk = dual_extract20(ikm, th)
    keys = {name: expand20(prk, name, epoch, 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm", "continuity")}
    for name in ("root", "exporter"):
        keys[name] = expand20(prk, name, epoch, 64)
    return keys


def confirmation20(key: bytes, role: str, th: bytes) -> bytes:
    return kmac256(key, th, 32, f"AQS-CS-20 {role} key confirmation v1".encode())


def exporter20(secret: bytes, label: str, ctx: bytes, length: int) -> bytes:
    info = b"\x00" + be32(len(ctx)) + ctx
    return kmac256(secret, info, length, f"AQS-CS-20 exporter {label}".encode())


def key_update20(prev_root: bytes, ss: bytes, th: bytes, epoch: int, phase: int, ek: bytes, ct: bytes) -> dict:
    ut = hashlib.sha3_512(b"AQS-CS-20 key update v1" + th + be32(phase)
                          + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    root = kmac256(ut, prev_root + ss, 64, b"AQS-CS-20 key update v1")
    out = {"root": root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = kmac256(root, be64(epoch) + be32(phase), 32, f"AQS-CS-20 {d} phase".encode())
    return out


def vectors20() -> dict:
    epoch = 20
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_mldsa = identity20(bytes((i * 3 + 2) & 0xFF for i in range(2614)),
                              bytes((i * 7 + 1) & 0xFF for i in range(SLHDSA_SHAKE_256F_PK)))
    client_mldsa = identity20(bytes((i * 5 + 4) & 0xFF for i in range(2614)),
                              bytes((i * 9 + 6) & 0xFF for i in range(SLHDSA_SHAKE_256F_PK)))
    client_x448 = bytes((i * 13 + 5) & 0xFF for i in range(X448_PUBLIC))
    server_x448 = bytes((i * 11 + 3) & 0xFF for i in range(X448_PUBLIC))
    ek = bytes((i * 29 + 3) & 0xFF for i in range(MLKEM1024_EK))
    ct = bytes((i * 31 + 11) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    hqc_pk = bytes((i * 37 + 13) & 0xFF for i in range(HQC256_PK))
    hqc_ct = bytes((i * 41 + 17) & 0xFF for i in range(HQC256_CT))
    ss_kem = bytes(range(0x40, 0x60))
    ss_hqc = bytes(range(0xE0, 0x100))
    ss_x448 = bytes((i * 7 + 1) & 0xFF for i in range(X448_SHARED))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    chain = bytes(range(0x10, 0x30))
    chain_index = 7
    share = share20(server_x448, ct, hqc_ct)
    cid = chain_id20(server_mldsa, client_mldsa)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_share_sha512": hashlib.sha512(share).hexdigest(), "chain_id": hexd(cid)}
    ikm_demo = ss_kem + ss_hqc + ss_x448 + psk + chain
    th_demo = transcript20(ctx, server_mldsa, client_mldsa,
                           offer20(client_x448, ek, hqc_pk, psk_id, chain_index,
                                   chain_binder20(chain, cid, chain_index, ek, client_x448, hqc_pk, psk_id)), share)
    out["m1_salt_keyed_term"] = hexd(kmac256(th_demo, ikm_demo, 64, b"AQS-CS-20 extract v1"))
    out["m1_secret_keyed_term"] = hexd(kmac256(ikm_demo, th_demo, 64, b"AQS-CS-20 dual extract v1"))
    out["m1_dual_extract_prk"] = hexd(dual_extract20(ikm_demo, th_demo))
    modes = (("bootstrap", b"", None, None, 0),
             ("chain", b"", None, chain, chain_index),
             ("chainpsk", psk_id, psk, chain, chain_index))
    for mode, pid, key, chn, idx in modes:
        binder = chain_binder20(chn, cid, idx, ek, client_x448, hqc_pk, pid) if idx else b""
        off = offer20(client_x448, ek, hqc_pk, pid, idx, binder)
        th = transcript20(ctx, server_mldsa, client_mldsa, off, share)
        keys = handshake_keys20(ss_kem, ss_hqc, ss_x448, key, chn, th, epoch)
        if binder:
            out[f"{mode}_chain_binder"] = hexd(binder)
        out[f"{mode}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{mode}_transcript"] = hexd(th)
        out.update({f"{mode}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{mode}_client_confirmation"] = hexd(confirmation20(keys["client-confirm"], "client", th))
        out[f"{mode}_server_confirmation"] = hexd(confirmation20(keys["server-confirm"], "server", th))
        out[f"{mode}_export_test_32"] = hexd(exporter20(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if mode == "chainpsk":
            upd = key_update20(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1,
                               bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK)),
                               bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT)))
            out["chainpsk_phase1_root"] = hexd(upd["root"])
            out["chainpsk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    return {
        "profile": "AQS-CS-20", "spec": "AQS-SPEC-CS17-001 v1.0",
        "note": ("CS-17's components and key schedule with SLH-DSA-SHAKE-256f (FIPS 205) added as a second, "
                 "hash-based signature alongside ML-DSA-87, so authentication rests on two unrelated "
                 "post-quantum problems. Identity inputs use the CS-20 pair encoding. Signatures are not "
                 "vector values: ML-DSA and SLH-DSA are both randomized here, so the signature paths are "
                 "covered by the handshake tests instead."),
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_hqc": hexd(ss_hqc),
                   "ss_x448": hexd(ss_x448), "psk_identity_utf8": "psk-1", "psk": hexd(psk),
                   "chain": hexd(chain), "chain_index": chain_index,
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "hqc_pk_pattern": "(i*37+13)&0xff x7237", "hqc_ct_pattern": "(i*41+17)&0xff x14421",
                   "client_x448_pattern": "(i*13+5)&0xff x56", "server_x448_pattern": "(i*11+3)&0xff x56",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df",
                   "m1_terms": "both dual-extract terms over the chain+PSK transcript, so the XOR can be checked"},
        "outputs": out,
    }



# FIPS 205 Table 2, SLH-DSA-SHA2-256f: 64-byte public key, 49 856-byte signature, security category 5.
# Identical sizes to the Keccak-based variant. SHA2 is chosen because x86 SHA-NI makes it about
# 2.4x faster to sign, and because it keeps SLH-DSA off the permutation that the key schedule,
# ML-KEM and ML-DSA all already depend on.
SLHDSA_SHA2_256F_PK = 64
SLHDSA_SHA2_256F_SIG = 49856


def identity21(composite_spki: bytes, slh_pk: bytes) -> bytes:
    """CS-20 binds a peer's whole identity: the composite MLDSA87-ECDSA-P384-SHA512 SPKI and the raw SLH-DSA public key."""
    assert len(slh_pk) == SLHDSA_SHA2_256F_PK
    return be32(len(composite_spki)) + composite_spki + be32(len(slh_pk)) + slh_pk


DOMAIN21 = (b"AQS-CS-21 transcript ML-KEM-1024 HQC-256 X448 MLDSA87-ECDSA-P384-SHA512 SLH-DSA-SHA2-256f "
            b"PSK continuity dual-extract KMAC v1")
HQC256_PK = 7237
HQC256_CT = 14421
X448_PUBLIC = 56
X448_SHARED = 56


def dual_extract21(ikm: bytes, th: bytes) -> bytes:
    """M1 with KMAC256: PRK = KMAC(TH, IKM, 64, "extract") XOR KMAC(IKM, TH, 64, "dual extract").

    KMAC's customization string supplies the domain separation that CS-16 encoded by prepending a label
    to the message, so the two terms are separated by construction rather than by convention.
    """
    salt_keyed = kmac256(th, ikm, 64, b"AQS-CS-21 extract v1")
    secret_keyed = kmac256(ikm, th, 64, b"AQS-CS-21 dual extract v1")
    return bytes(a ^ b for a, b in zip(salt_keyed, secret_keyed))


def chain_id21(server_composite: bytes, client_composite: bytes) -> bytes:
    data = b"AQS-CS-21 chain id v1" + be32(len(server_composite)) + server_composite + be32(len(client_composite)) + client_composite
    return hashlib.sha256(data).digest()[:16]


def chain_binder21(chain: bytes, cid: bytes, index: int, ek: bytes, x448_pub: bytes, hqc_pk: bytes,
                   psk_id: bytes) -> bytes:
    assert len(chain) == 32 and len(cid) == 16
    msg = (cid + be64(index) + be32(len(ek)) + ek + be32(len(x448_pub)) + x448_pub
           + be32(len(hqc_pk)) + hqc_pk + bytes([0 if len(psk_id) == 0 else 1]) + be32(len(psk_id)) + psk_id)
    return kmac256(chain, msg, 32, b"AQS-CS-21 chain binder v1")


def offer21(x448_pub: bytes, ek: bytes, hqc_pk: bytes, psk_id: bytes, chain_index: int, binder: bytes) -> bytes:
    assert len(x448_pub) == X448_PUBLIC and len(ek) == MLKEM1024_EK and len(hqc_pk) == HQC256_PK
    assert len(psk_id) <= 255 and (chain_index != 0) == (len(binder) == 32)
    return (b"AQH21" + b"\x01" + b"\x15" + be16(len(x448_pub)) + be16(len(ek)) + be16(len(hqc_pk))
            + bytes([len(psk_id)]) + bytes([1 if binder else 0]) + be64(chain_index)
            + x448_pub + ek + hqc_pk + psk_id + binder)


def share21(x448_pub: bytes, ct: bytes, hqc_ct: bytes) -> bytes:
    assert len(x448_pub) == X448_PUBLIC and len(ct) == MLKEM1024_CIPHERTEXT and len(hqc_ct) == HQC256_CT
    return (b"AQR21" + b"\x01" + b"\x15" + be16(len(x448_pub)) + be16(len(ct)) + be16(len(hqc_ct))
            + x448_pub + ct + hqc_ct)


def transcript21(ctx, server_composite, client_composite, off, share) -> bytes:
    """SHA3-512, not SHA-512: Keccak is already a hard dependency through FIPS 203 and FIPS 204."""
    data = DOMAIN21
    for part in (ctx, server_composite, client_composite, off, share):
        data += be32(len(part)) + part
    return hashlib.sha3_512(data).digest()


def expand21(prk: bytes, label: str, epoch: int, length: int) -> bytes:
    return kmac256(prk, be64(epoch), length, b"AQS-CS-21 " + label.encode())


def handshake_keys21(ss_kem: bytes, ss_hqc: bytes, ss_x448: bytes, psk: bytes | None, chain: bytes | None,
                     th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = (ss_kem + ss_hqc + ss_x448 + (psk if psk is not None else bytes(32))
           + (chain if chain is not None else bytes(32)))
    assert len(ikm) == 184
    prk = dual_extract21(ikm, th)
    keys = {name: expand21(prk, name, epoch, 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm", "continuity")}
    for name in ("root", "exporter"):
        keys[name] = expand21(prk, name, epoch, 64)
    return keys


def confirmation21(key: bytes, role: str, th: bytes) -> bytes:
    return kmac256(key, th, 32, f"AQS-CS-21 {role} key confirmation v1".encode())


def exporter21(secret: bytes, label: str, ctx: bytes, length: int) -> bytes:
    info = b"\x00" + be32(len(ctx)) + ctx
    return kmac256(secret, info, length, f"AQS-CS-21 exporter {label}".encode())


def key_update21(prev_root: bytes, ss: bytes, th: bytes, epoch: int, phase: int, ek: bytes, ct: bytes) -> dict:
    ut = hashlib.sha3_512(b"AQS-CS-21 key update v1" + th + be32(phase)
                          + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    root = kmac256(ut, prev_root + ss, 64, b"AQS-CS-21 key update v1")
    out = {"root": root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = kmac256(root, be64(epoch) + be32(phase), 32, f"AQS-CS-21 {d} phase".encode())
    return out


def vectors21() -> dict:
    epoch = 21
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_composite = identity21(bytes((i * 3 + 2) & 0xFF for i in range(2710)),
                              bytes((i * 7 + 1) & 0xFF for i in range(SLHDSA_SHA2_256F_PK)))
    client_composite = identity21(bytes((i * 5 + 4) & 0xFF for i in range(2710)),
                              bytes((i * 9 + 6) & 0xFF for i in range(SLHDSA_SHA2_256F_PK)))
    client_x448 = bytes((i * 13 + 5) & 0xFF for i in range(X448_PUBLIC))
    server_x448 = bytes((i * 11 + 3) & 0xFF for i in range(X448_PUBLIC))
    ek = bytes((i * 29 + 3) & 0xFF for i in range(MLKEM1024_EK))
    ct = bytes((i * 31 + 11) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    hqc_pk = bytes((i * 37 + 13) & 0xFF for i in range(HQC256_PK))
    hqc_ct = bytes((i * 41 + 17) & 0xFF for i in range(HQC256_CT))
    ss_kem = bytes(range(0x40, 0x60))
    ss_hqc = bytes(range(0xE0, 0x100))
    ss_x448 = bytes((i * 7 + 1) & 0xFF for i in range(X448_SHARED))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    chain = bytes(range(0x10, 0x30))
    chain_index = 7
    share = share21(server_x448, ct, hqc_ct)
    cid = chain_id21(server_composite, client_composite)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_share_sha512": hashlib.sha512(share).hexdigest(), "chain_id": hexd(cid)}
    ikm_demo = ss_kem + ss_hqc + ss_x448 + psk + chain
    th_demo = transcript21(ctx, server_composite, client_composite,
                           offer21(client_x448, ek, hqc_pk, psk_id, chain_index,
                                   chain_binder21(chain, cid, chain_index, ek, client_x448, hqc_pk, psk_id)), share)
    out["m1_salt_keyed_term"] = hexd(kmac256(th_demo, ikm_demo, 64, b"AQS-CS-21 extract v1"))
    out["m1_secret_keyed_term"] = hexd(kmac256(ikm_demo, th_demo, 64, b"AQS-CS-21 dual extract v1"))
    out["m1_dual_extract_prk"] = hexd(dual_extract21(ikm_demo, th_demo))
    modes = (("bootstrap", b"", None, None, 0),
             ("chain", b"", None, chain, chain_index),
             ("chainpsk", psk_id, psk, chain, chain_index))
    for mode, pid, key, chn, idx in modes:
        binder = chain_binder21(chn, cid, idx, ek, client_x448, hqc_pk, pid) if idx else b""
        off = offer21(client_x448, ek, hqc_pk, pid, idx, binder)
        th = transcript21(ctx, server_composite, client_composite, off, share)
        keys = handshake_keys21(ss_kem, ss_hqc, ss_x448, key, chn, th, epoch)
        if binder:
            out[f"{mode}_chain_binder"] = hexd(binder)
        out[f"{mode}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{mode}_transcript"] = hexd(th)
        out.update({f"{mode}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{mode}_client_confirmation"] = hexd(confirmation21(keys["client-confirm"], "client", th))
        out[f"{mode}_server_confirmation"] = hexd(confirmation21(keys["server-confirm"], "server", th))
        out[f"{mode}_export_test_32"] = hexd(exporter21(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if mode == "chainpsk":
            upd = key_update21(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1,
                               bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK)),
                               bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT)))
            out["chainpsk_phase1_root"] = hexd(upd["root"])
            out["chainpsk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    return {
        "profile": "AQS-CS-21", "spec": "AQS-SPEC-CS21-001 v1.0",
        "note": ("CS-17's components and key schedule, with TWO signature schemes bound to one transcript: "
                 "the composite MLDSA87-ECDSA-P384-SHA512 and SLH-DSA-SHA2-256f (FIPS 205). Authentication "
                 "therefore rests on a lattice problem, a classical elliptic-curve problem and a hash-based "
                 "one, and all of them must hold. Identity inputs use the CS-20 pair encoding with a composite "
                 "SPKI in place of the bare ML-DSA-87 SPKI, so a lattice-only identity does not parse. "
                 "SLH-DSA-SHA2-256f is chosen over the SHAKE variant for identical signature size and security "
                 "category at about 2.4x the signing speed on x86, and to keep SLH-DSA off the Keccak "
                 "permutation that the key schedule, ML-KEM and ML-DSA already share. Signatures are not "
                 "vector values: ML-DSA, ECDSA and SLH-DSA are all randomized here, so the signature paths are "
                 "covered by the .NET handshake tests instead."),
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_hqc": hexd(ss_hqc),
                   "ss_x448": hexd(ss_x448), "psk_identity_utf8": "psk-1", "psk": hexd(psk),
                   "chain": hexd(chain), "chain_index": chain_index,
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "hqc_pk_pattern": "(i*37+13)&0xff x7237", "hqc_ct_pattern": "(i*41+17)&0xff x14421",
                   "client_x448_pattern": "(i*13+5)&0xff x56", "server_x448_pattern": "(i*11+3)&0xff x56",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df",
                   "m1_terms": "both dual-extract terms over the chain+PSK transcript, so the XOR can be checked"},
        "outputs": out,
    }



DOMAIN18 = b"AQS-CS-18 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity dual-extract KMAC v1"


def dual_extract18(ikm: bytes, th: bytes) -> bytes:
    """CS-16's dual-PRF extract moved to KMAC256. Same M1 property, Keccak instead of SHA-2."""
    salt_keyed = kmac256(th, ikm, 64, b"AQS-CS-18 extract v1")
    secret_keyed = kmac256(ikm, th, 64, b"AQS-CS-18 dual extract v1")
    return bytes(a ^ b for a, b in zip(salt_keyed, secret_keyed))


def chain_id18(server_mldsa: bytes, client_mldsa: bytes) -> bytes:
    data = b"AQS-CS-18 chain id v1" + be32(len(server_mldsa)) + server_mldsa + be32(len(client_mldsa)) + client_mldsa
    return hashlib.sha256(data).digest()[:16]


def chain_binder18(chain: bytes, cid: bytes, index: int, ek: bytes, p256_spki: bytes, psk_id: bytes) -> bytes:
    assert len(chain) == 32 and len(cid) == 16
    msg = (cid + be64(index) + be32(len(ek)) + ek + be32(len(p256_spki)) + p256_spki
           + bytes([0 if len(psk_id) == 0 else 1]) + be32(len(psk_id)) + psk_id)
    return kmac256(chain, msg, 32, b"AQS-CS-18 chain binder v1")


def offer18(p256_spki: bytes, ek: bytes, psk_id: bytes, chain_index: int, binder: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ek) == MLKEM1024_EK and len(psk_id) <= 255
    assert (chain_index != 0) == (len(binder) == 32)
    return (b"AQH18" + b"\x01" + b"\x12" + be16(len(p256_spki)) + be16(len(ek)) + bytes([len(psk_id)])
            + bytes([1 if binder else 0]) + be64(chain_index)
            + p256_spki + ek + psk_id + binder)


def share18(p256_spki: bytes, ct: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ct) == MLKEM1024_CIPHERTEXT
    return b"AQR18" + b"\x01" + b"\x12" + be16(len(p256_spki)) + be16(len(ct)) + p256_spki + ct


def transcript18(ctx, server_mldsa, client_mldsa, off, share) -> bytes:
    data = DOMAIN18
    for part in (ctx, server_mldsa, client_mldsa, off, share):
        data += be32(len(part)) + part
    return hashlib.sha3_512(data).digest()


def expand18(prk: bytes, label: str, epoch: int, length: int) -> bytes:
    return kmac256(prk, be64(epoch), length, b"AQS-CS-18 " + label.encode())


def handshake_keys18(ss_kem: bytes, ss_ecdh: bytes, psk: bytes | None, chain: bytes | None,
                     th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = ss_kem + ss_ecdh + (psk if psk is not None else bytes(32)) + (chain if chain is not None else bytes(32))
    assert len(ikm) == 128
    prk = dual_extract18(ikm, th)
    keys = {name: expand18(prk, name, epoch, 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm", "continuity")}
    for name in ("root", "exporter"):
        keys[name] = expand18(prk, name, epoch, 64)
    return keys


def confirmation18(key: bytes, role: str, th: bytes) -> bytes:
    return kmac256(key, th, 32, f"AQS-CS-18 {role} key confirmation v1".encode())


def exporter18(secret: bytes, label: str, ctx: bytes, length: int) -> bytes:
    return kmac256(secret, b"\x00" + be32(len(ctx)) + ctx, length, f"AQS-CS-18 exporter {label}".encode())


def key_update18(prev_root: bytes, ss: bytes, th: bytes, epoch: int, phase: int, ek: bytes, ct: bytes) -> dict:
    ut = hashlib.sha3_512(b"AQS-CS-18 key update v1" + th + be32(phase)
                          + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    root = kmac256(ut, prev_root + ss, 64, b"AQS-CS-18 key update v1")
    out = {"root": root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = kmac256(root, be64(epoch) + be32(phase), 32, f"AQS-CS-18 {d} phase".encode())
    return out


def vectors18() -> dict:
    epoch = 18
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_mldsa = bytes((i * 3 + 2) & 0xFF for i in range(2614))
    client_mldsa = bytes((i * 5 + 4) & 0xFF for i in range(2614))
    client_p256 = bytes((i * 13 + 5) & 0xFF for i in range(91))
    server_p256 = bytes((i * 11 + 3) & 0xFF for i in range(91))
    ek = bytes((i * 29 + 3) & 0xFF for i in range(MLKEM1024_EK))
    ct = bytes((i * 31 + 11) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    ss_kem, ss_ecdh = bytes(range(0x40, 0x60)), bytes(range(0x80, 0xA0))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    chain = bytes(range(0x10, 0x30))
    chain_index = 7
    share = share18(server_p256, ct)
    cid = chain_id18(server_mldsa, client_mldsa)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_share_sha512": hashlib.sha512(share).hexdigest(), "chain_id": hexd(cid)}
    ikm_demo = ss_kem + ss_ecdh + psk + chain
    th_demo = transcript18(ctx, server_mldsa, client_mldsa,
                           offer18(client_p256, ek, psk_id, chain_index,
                                   chain_binder18(chain, cid, chain_index, ek, client_p256, psk_id)), share)
    out["m1_salt_keyed_term"] = hexd(kmac256(th_demo, ikm_demo, 64, b"AQS-CS-18 extract v1"))
    out["m1_secret_keyed_term"] = hexd(kmac256(ikm_demo, th_demo, 64, b"AQS-CS-18 dual extract v1"))
    out["m1_dual_extract_prk"] = hexd(dual_extract18(ikm_demo, th_demo))
    modes = (("bootstrap", b"", None, None, 0),
             ("chain", b"", None, chain, chain_index),
             ("chainpsk", psk_id, psk, chain, chain_index))
    for mode, pid, key, chn, idx in modes:
        binder = chain_binder18(chn, cid, idx, ek, client_p256, pid) if idx else b""
        off = offer18(client_p256, ek, pid, idx, binder)
        th = transcript18(ctx, server_mldsa, client_mldsa, off, share)
        keys = handshake_keys18(ss_kem, ss_ecdh, key, chn, th, epoch)
        if binder:
            out[f"{mode}_chain_binder"] = hexd(binder)
        out[f"{mode}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{mode}_transcript"] = hexd(th)
        out.update({f"{mode}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{mode}_client_confirmation"] = hexd(confirmation18(keys["client-confirm"], "client", th))
        out[f"{mode}_server_confirmation"] = hexd(confirmation18(keys["server-confirm"], "server", th))
        out[f"{mode}_export_test_32"] = hexd(exporter18(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if mode == "chainpsk":
            upd = key_update18(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1,
                               bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK)),
                               bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT)))
            out["chainpsk_phase1_root"] = hexd(upd["root"])
            out["chainpsk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    return {
        "profile": "AQS-CS-18", "spec": "AQS-SPEC-CS18-001 v1.0",
        "note": ("CS-16's wire format and components with the key schedule moved to KMAC256 and SHA3-512. "
                 "Base-class-library only: no second KEM and no Montgomery curve, because .NET provides neither. "
                 "SPKI, encapsulation-key, ciphertext, PSK, chain and shared-secret inputs are fixed synthetic bytes."),
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_ecdh": hexd(ss_ecdh),
                   "psk_identity_utf8": "psk-1", "psk": hexd(psk),
                   "chain": hexd(chain), "chain_index": chain_index,
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df",
                   "m1_terms": "both dual-extract terms over the chain+PSK transcript, so the XOR can be checked"},
        "outputs": out,
    }


DOMAIN19 = b"AQS-CS-19 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity dual-extract KMAC v1"


def dual_extract19(ikm: bytes, th: bytes) -> bytes:
    """CS-16's dual-PRF extract moved to KMAC256. Same M1 property, Keccak instead of SHA-2."""
    salt_keyed = kmac256(th, ikm, 64, b"AQS-CS-19 extract v1")
    secret_keyed = kmac256(ikm, th, 64, b"AQS-CS-19 dual extract v1")
    return bytes(a ^ b for a, b in zip(salt_keyed, secret_keyed))


def chain_id19(server_mldsa: bytes, client_mldsa: bytes) -> bytes:
    data = b"AQS-CS-19 chain id v1" + be32(len(server_mldsa)) + server_mldsa + be32(len(client_mldsa)) + client_mldsa
    return hashlib.sha256(data).digest()[:16]


def chain_binder19(chain: bytes, cid: bytes, index: int, ek: bytes, p256_spki: bytes, psk_id: bytes) -> bytes:
    assert len(chain) == 32 and len(cid) == 16
    msg = (cid + be64(index) + be32(len(ek)) + ek + be32(len(p256_spki)) + p256_spki
           + bytes([0 if len(psk_id) == 0 else 1]) + be32(len(psk_id)) + psk_id)
    return kmac256(chain, msg, 32, b"AQS-CS-19 chain binder v1")


def offer19(p256_spki: bytes, ek: bytes, psk_id: bytes, chain_index: int, binder: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ek) == MLKEM1024_EK and len(psk_id) <= 255
    assert (chain_index != 0) == (len(binder) == 32)
    return (b"AQH19" + b"\x01" + b"\x13" + be16(len(p256_spki)) + be16(len(ek)) + bytes([len(psk_id)])
            + bytes([1 if binder else 0]) + be64(chain_index)
            + p256_spki + ek + psk_id + binder)


def share19(p256_spki: bytes, ct: bytes) -> bytes:
    assert 32 <= len(p256_spki) <= 512 and len(ct) == MLKEM1024_CIPHERTEXT
    return b"AQR19" + b"\x01" + b"\x13" + be16(len(p256_spki)) + be16(len(ct)) + p256_spki + ct


def transcript19(ctx, server_mldsa, client_mldsa, off, share) -> bytes:
    data = DOMAIN19
    for part in (ctx, server_mldsa, client_mldsa, off, share):
        data += be32(len(part)) + part
    return hashlib.sha3_512(data).digest()


def expand19(prk: bytes, label: str, epoch: int, length: int) -> bytes:
    return kmac256(prk, be64(epoch), length, b"AQS-CS-19 " + label.encode())


def handshake_keys19(ss_kem: bytes, ss_ecdh: bytes, psk: bytes | None, chain: bytes | None,
                     th: bytes, epoch: int) -> dict[str, bytes]:
    ikm = ss_kem + ss_ecdh + (psk if psk is not None else bytes(32)) + (chain if chain is not None else bytes(32))
    assert len(ikm) == 128
    prk = dual_extract19(ikm, th)
    keys = {name: expand19(prk, name, epoch, 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm", "continuity")}
    for name in ("root", "exporter"):
        keys[name] = expand19(prk, name, epoch, 64)
    return keys


def confirmation19(key: bytes, role: str, th: bytes) -> bytes:
    return kmac256(key, th, 32, f"AQS-CS-19 {role} key confirmation v1".encode())


def exporter19(secret: bytes, label: str, ctx: bytes, length: int) -> bytes:
    return kmac256(secret, b"\x00" + be32(len(ctx)) + ctx, length, f"AQS-CS-19 exporter {label}".encode())


def key_update19(prev_root: bytes, ss: bytes, th: bytes, epoch: int, phase: int, ek: bytes, ct: bytes) -> dict:
    ut = hashlib.sha3_512(b"AQS-CS-19 key update v1" + th + be32(phase)
                          + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    root = kmac256(ut, prev_root + ss, 64, b"AQS-CS-19 key update v1")
    out = {"root": root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = kmac256(root, be64(epoch) + be32(phase), 32, f"AQS-CS-19 {d} phase".encode())
    return out


def vectors19() -> dict:
    epoch = 19
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_mldsa = bytes((i * 3 + 2) & 0xFF for i in range(2710))
    client_mldsa = bytes((i * 5 + 4) & 0xFF for i in range(2710))
    client_p256 = bytes((i * 13 + 5) & 0xFF for i in range(91))
    server_p256 = bytes((i * 11 + 3) & 0xFF for i in range(91))
    ek = bytes((i * 29 + 3) & 0xFF for i in range(MLKEM1024_EK))
    ct = bytes((i * 31 + 11) & 0xFF for i in range(MLKEM1024_CIPHERTEXT))
    ss_kem, ss_ecdh = bytes(range(0x40, 0x60)), bytes(range(0x80, 0xA0))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    chain = bytes(range(0x10, 0x30))
    chain_index = 7
    share = share19(server_p256, ct)
    cid = chain_id19(server_mldsa, client_mldsa)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_share_sha512": hashlib.sha512(share).hexdigest(), "chain_id": hexd(cid)}
    ikm_demo = ss_kem + ss_ecdh + psk + chain
    th_demo = transcript19(ctx, server_mldsa, client_mldsa,
                           offer19(client_p256, ek, psk_id, chain_index,
                                   chain_binder19(chain, cid, chain_index, ek, client_p256, psk_id)), share)
    out["m1_salt_keyed_term"] = hexd(kmac256(th_demo, ikm_demo, 64, b"AQS-CS-19 extract v1"))
    out["m1_secret_keyed_term"] = hexd(kmac256(ikm_demo, th_demo, 64, b"AQS-CS-19 dual extract v1"))
    out["m1_dual_extract_prk"] = hexd(dual_extract19(ikm_demo, th_demo))
    modes = (("bootstrap", b"", None, None, 0),
             ("chain", b"", None, chain, chain_index),
             ("chainpsk", psk_id, psk, chain, chain_index))
    for mode, pid, key, chn, idx in modes:
        binder = chain_binder19(chn, cid, idx, ek, client_p256, pid) if idx else b""
        off = offer19(client_p256, ek, pid, idx, binder)
        th = transcript19(ctx, server_mldsa, client_mldsa, off, share)
        keys = handshake_keys19(ss_kem, ss_ecdh, key, chn, th, epoch)
        if binder:
            out[f"{mode}_chain_binder"] = hexd(binder)
        out[f"{mode}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{mode}_transcript"] = hexd(th)
        out.update({f"{mode}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{mode}_client_confirmation"] = hexd(confirmation19(keys["client-confirm"], "client", th))
        out[f"{mode}_server_confirmation"] = hexd(confirmation19(keys["server-confirm"], "server", th))
        out[f"{mode}_export_test_32"] = hexd(exporter19(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if mode == "chainpsk":
            upd = key_update19(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1,
                               bytes((i * 19 + 7) & 0xFF for i in range(MLKEM1024_EK)),
                               bytes((i * 23 + 1) & 0xFF for i in range(MLKEM1024_CIPHERTEXT)))
            out["chainpsk_phase1_root"] = hexd(upd["root"])
            out["chainpsk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    return {
        "profile": "AQS-CS-19", "spec": "AQS-SPEC-CS19-001 v1.0",
        "note": ("CS-18's key schedule and components with composite MLDSA87-ECDSA-P384-SHA512 identities. Only the identity keys and the transcript they bind change, so the SPKI inputs below are 2710 bytes. CS-16's wire format and components with the key schedule moved to KMAC256 and SHA3-512. "
                 "Base-class-library only: no second KEM and no Montgomery curve, because .NET provides neither. "
                 "SPKI, encapsulation-key, ciphertext, PSK, chain and shared-secret inputs are fixed synthetic bytes."),
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_ecdh": hexd(ss_ecdh),
                   "psk_identity_utf8": "psk-1", "psk": hexd(psk),
                   "chain": hexd(chain), "chain_index": chain_index,
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df",
                   "m1_terms": "both dual-extract terms over the chain+PSK transcript, so the XOR can be checked"},
        "outputs": out,
    }


# ---------------------------------------------------------------------------------------------------------------
# AQS-CS-22: CS-17 plus static-KEM authentication (ML-KEM-1024 and HQC-256 identity keys, ML-DSA-87 kept) and a
# chain-authenticated resumed mode. Spec: docs/AQS-CS-22-Specification.md. Also the first independent reference
# for the KMAC256 record layer (seal_frame22), which CS-17 specifies but whose sessions do not use.

DOMAIN22 = (b"AQS-CS-22 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 static-KEM-auth resumption PSK continuity "
            b"dual-extract KMAC v1")
MODE_FULL, MODE_RESUMED = 0, 1


def identity22(mldsa_spki: bytes, static_ek: bytes, static_hqc_pk: bytes) -> bytes:
    assert len(static_ek) == MLKEM1024_EK and len(static_hqc_pk) == HQC256_PK
    return be32(len(mldsa_spki)) + mldsa_spki + be32(len(static_ek)) + static_ek + be32(len(static_hqc_pk)) + static_hqc_pk


def dual_extract22(ikm: bytes, th: bytes) -> bytes:
    salt_keyed = kmac256(th, ikm, 64, b"AQS-CS-22 extract v1")
    secret_keyed = kmac256(ikm, th, 64, b"AQS-CS-22 dual extract v1")
    return bytes(a ^ b for a, b in zip(salt_keyed, secret_keyed))


def chain_id22(server_identity: bytes, client_identity: bytes) -> bytes:
    data = b"AQS-CS-22 chain id v1" + be32(len(server_identity)) + server_identity + be32(len(client_identity)) + client_identity
    return hashlib.sha256(data).digest()[:16]


def chain_binder22(chain: bytes, cid: bytes, index: int, mode: int, ek: bytes, x448_pub: bytes, hqc_pk: bytes,
                   auth_kem_ct: bytes, auth_hqc_ct: bytes, psk_id: bytes) -> bytes:
    assert len(chain) == 32 and len(cid) == 16
    msg = cid + be64(index) + bytes([mode])
    for part in (ek, x448_pub, hqc_pk, auth_kem_ct, auth_hqc_ct):
        msg += be32(len(part)) + part
    msg += bytes([0 if len(psk_id) == 0 else 1]) + be32(len(psk_id)) + psk_id
    return kmac256(chain, msg, 32, b"AQS-CS-22 chain binder v1")


def offer22(mode: int, x448_pub: bytes, ek: bytes, hqc_pk: bytes, auth_kem_ct: bytes, auth_hqc_ct: bytes,
            psk_id: bytes, chain_index: int, binder: bytes) -> bytes:
    full = mode == MODE_FULL
    assert len(x448_pub) == X448_PUBLIC and len(ek) == MLKEM1024_EK and len(hqc_pk) == HQC256_PK
    assert len(auth_kem_ct) == (MLKEM1024_CIPHERTEXT if full else 0) and len(auth_hqc_ct) == (HQC256_CT if full else 0)
    assert len(psk_id) <= 255 and (chain_index != 0) == (len(binder) == 32) and (full or chain_index != 0)
    return (b"AQH22" + b"\x01" + bytes([22, mode]) + be16(len(x448_pub)) + be16(len(ek)) + be16(len(hqc_pk))
            + be16(len(auth_kem_ct)) + be16(len(auth_hqc_ct)) + bytes([len(psk_id), 1 if binder else 0])
            + be64(chain_index) + x448_pub + ek + hqc_pk + auth_kem_ct + auth_hqc_ct + psk_id + binder)


def share22(mode: int, x448_pub: bytes, ct: bytes, hqc_ct: bytes, auth_kem_ct: bytes, auth_hqc_ct: bytes) -> bytes:
    full = mode == MODE_FULL
    assert len(x448_pub) == X448_PUBLIC and len(ct) == MLKEM1024_CIPHERTEXT and len(hqc_ct) == HQC256_CT
    assert len(auth_kem_ct) == (MLKEM1024_CIPHERTEXT if full else 0) and len(auth_hqc_ct) == (HQC256_CT if full else 0)
    return (b"AQR22" + b"\x01" + bytes([22, mode]) + be16(len(x448_pub)) + be16(len(ct)) + be16(len(hqc_ct))
            + be16(len(auth_kem_ct)) + be16(len(auth_hqc_ct)) + x448_pub + ct + hqc_ct + auth_kem_ct + auth_hqc_ct)


def transcript22(ctx, server_identity, client_identity, off, share) -> bytes:
    data = DOMAIN22
    for part in (ctx, server_identity, client_identity, off, share):
        data += be32(len(part)) + part
    return hashlib.sha3_512(data).digest()


def expand22(prk: bytes, label: str, epoch: int, length: int) -> bytes:
    return kmac256(prk, be64(epoch), length, b"AQS-CS-22 " + label.encode())


def handshake_keys22(ss_kem: bytes, ss_hqc: bytes, ss_x448: bytes, psk: bytes | None, chain: bytes | None,
                     auth: tuple[bytes, bytes, bytes, bytes] | None, th: bytes, epoch: int) -> dict[str, bytes]:
    """IKM = CS-17's 184 bytes ‖ ss_auth_server_mlkem ‖ ss_auth_server_hqc ‖ ss_auth_client_mlkem ‖ ss_auth_client_hqc."""
    auth = auth if auth is not None else (bytes(32),) * 4
    ikm = (ss_kem + ss_hqc + ss_x448 + (psk if psk is not None else bytes(32))
           + (chain if chain is not None else bytes(32)) + b"".join(auth))
    assert len(ikm) == 312
    prk = dual_extract22(ikm, th)
    keys = {name: expand22(prk, name, epoch, 32)
            for name in ("client-to-server", "server-to-client", "client-confirm", "server-confirm", "continuity")}
    for name in ("root", "exporter"):
        keys[name] = expand22(prk, name, epoch, 64)
    return keys


def confirmation22(key: bytes, role: str, th: bytes) -> bytes:
    return kmac256(key, th, 32, f"AQS-CS-22 {role} key confirmation v1".encode())


def signature_message22(role: str, th: bytes) -> bytes:
    return f"AQS-CS-22 {role} authentication ML-DSA-87 v1".encode() + th


def exporter22(secret: bytes, label: str, ctx: bytes, length: int) -> bytes:
    info = b"\x00" + be32(len(ctx)) + ctx
    return kmac256(secret, info, length, f"AQS-CS-22 exporter {label}".encode())


def key_update22(prev_root: bytes, ss: bytes, th: bytes, epoch: int, phase: int, ek: bytes, ct: bytes) -> dict:
    ut = hashlib.sha3_512(b"AQS-CS-22 key update v1" + th + be32(phase)
                          + be32(len(ek)) + ek + be32(len(ct)) + ct).digest()
    root = kmac256(ut, prev_root + ss, 64, b"AQS-CS-22 key update v1")
    out = {"root": root}
    for d in ("client-to-server", "server-to-client"):
        out[d] = kmac256(root, be64(epoch) + be32(phase), 32, f"AQS-CS-22 {d} phase".encode())
    return out


def seal_frame22(tk: bytes, th: bytes, epoch: int, phase: int, seq: int, rtype: int,
                 key_id: str, nonce: bytes, plaintext: bytes, user_aad: bytes) -> bytes:
    """The KMAC256 record layer (profile marker 22): KMAC extract keyed by TH, KMAC expand, KMAC commitment."""
    p = b"AQS-CS-22"
    kid = key_id.encode("utf-8")
    header = b"AQSC" + b"\x01\x00" + bytes([22]) + be64(epoch) + be16(len(kid)) + kid + nonce + th
    frame_header = b"AQFE" + be64(seq) + be32(phase) + bytes([rtype])
    frame_aad = frame_header + be32(len(user_aad)) + user_aad
    envelope_aad = header + be64(len(frame_aad)) + frame_aad
    record_aad = p + th + be64(epoch) + be64(len(envelope_aad)) + envelope_aad
    prk = kmac256(th, tk, 64, p + b" record extract v1")
    aead_key = kmac256(prk, be64(epoch), 32, p + b" record key AES-256-GCM-SIV")
    commit_key = kmac256(prk, be64(epoch), 32, p + b" envelope commitment KMAC256")
    body = aes256_gcm_siv_seal(aead_key, nonce, plaintext, record_aad)
    commit = kmac256(commit_key, nonce + be64(len(record_aad)) + record_aad + be64(len(body)) + body, 32,
                     p + b" envelope commitment v1")
    return frame_header + header + body + commit


def vectors22() -> dict:
    epoch = 22
    pat = lambda n, m, a: bytes((i * m + a) & 0xFF for i in range(n))  # noqa: E731
    ctx = context(epoch, 1798000000, 1798000120, bytes(range(96, 128)), "client.example", "server.example")
    server_identity = identity22(pat(2614, 3, 2), pat(MLKEM1024_EK, 61, 7), pat(HQC256_PK, 67, 3))
    client_identity = identity22(pat(2614, 5, 4), pat(MLKEM1024_EK, 71, 9), pat(HQC256_PK, 73, 5))
    client_x448, server_x448 = pat(X448_PUBLIC, 13, 5), pat(X448_PUBLIC, 11, 3)
    ek, ct = pat(MLKEM1024_EK, 29, 3), pat(MLKEM1024_CIPHERTEXT, 31, 11)
    hqc_pk, hqc_ct = pat(HQC256_PK, 37, 13), pat(HQC256_CT, 41, 17)
    s_kem_ct, s_hqc_ct = pat(MLKEM1024_CIPHERTEXT, 43, 19), pat(HQC256_CT, 47, 23)
    c_kem_ct, c_hqc_ct = pat(MLKEM1024_CIPHERTEXT, 53, 29), pat(HQC256_CT, 59, 31)
    ss_kem, ss_hqc, ss_x448 = bytes(range(0x40, 0x60)), bytes(range(0xE0, 0x100)), pat(X448_SHARED, 7, 1)
    auth = (bytes(range(0x00, 0x20)), bytes(range(0x20, 0x40)), bytes(range(0x60, 0x80)), bytes(range(0x80, 0xA0)))
    psk_id, psk = b"psk-1", bytes(range(0xA0, 0xC0))
    chain, chain_index = bytes(range(0x10, 0x30)), 7
    cid = chain_id22(server_identity, client_identity)
    hexd = lambda b: b.hex()  # noqa: E731
    out = {"server_identity_sha512": hashlib.sha512(server_identity).hexdigest(),
           "client_identity_sha512": hashlib.sha512(client_identity).hexdigest(), "chain_id": hexd(cid)}
    cases = (("full_bootstrap", MODE_FULL, b"", None, None, 0),
             ("full_chainpsk", MODE_FULL, psk_id, psk, chain, chain_index),
             ("resumed_chain", MODE_RESUMED, b"", None, chain, chain_index),
             ("resumed_chainpsk", MODE_RESUMED, psk_id, psk, chain, chain_index))
    for name, mode, pid, key, chn, idx in cases:
        full = mode == MODE_FULL
        okem, ohqc = (s_kem_ct, s_hqc_ct) if full else (b"", b"")
        skem, shqc = (c_kem_ct, c_hqc_ct) if full else (b"", b"")
        binder = chain_binder22(chn, cid, idx, mode, ek, client_x448, hqc_pk, okem, ohqc, pid) if idx else b""
        off = offer22(mode, client_x448, ek, hqc_pk, okem, ohqc, pid, idx, binder)
        share = share22(mode, server_x448, ct, hqc_ct, skem, shqc)
        th = transcript22(ctx, server_identity, client_identity, off, share)
        keys = handshake_keys22(ss_kem, ss_hqc, ss_x448, key, chn, auth if full else None, th, epoch)
        if binder:
            out[f"{name}_chain_binder"] = hexd(binder)
        out[f"{name}_offer_sha512"] = hashlib.sha512(off).hexdigest()
        out[f"{name}_share_sha512"] = hashlib.sha512(share).hexdigest()
        out[f"{name}_transcript"] = hexd(th)
        out.update({f"{name}_{k.replace('-', '_')}": hexd(v) for k, v in keys.items()})
        out[f"{name}_client_confirmation"] = hexd(confirmation22(keys["client-confirm"], "client", th))
        out[f"{name}_server_confirmation"] = hexd(confirmation22(keys["server-confirm"], "server", th))
        out[f"{name}_export_test_32"] = hexd(exporter22(keys["exporter"], "EXPORTER-test", b"ctx", 32))
        if full:
            out[f"{name}_server_signature_message_sha512"] = hashlib.sha512(signature_message22("server", th)).hexdigest()
        if name == "full_chainpsk":
            out["full_chainpsk_frame_phase0_seq0"] = hexd(seal_frame22(keys["client-to-server"], th, epoch, 0, 0, 0,
                                                                       "kid-1", bytes(range(0x60, 0x6C)),
                                                                       b"cs22 phase 0", b"aad"))
            upd = key_update22(keys["root"], bytes(range(0xC0, 0xE0)), th, epoch, 1, pat(MLKEM1024_EK, 19, 7),
                               pat(MLKEM1024_CIPHERTEXT, 23, 1))
            out["full_chainpsk_phase1_root"] = hexd(upd["root"])
            out["full_chainpsk_phase1_client_to_server"] = hexd(upd["client-to-server"])
    # Mode separation: the same inputs with the four auth secrets zeroed but the mode left at Full must not
    # reproduce the resumed keys, because the mode byte is in the offer, the share, the binder and TH.
    return {
        "profile": "AQS-CS-22", "spec": "AQS-SPEC-CS22-001 v1.0",
        "note": ("All key, ciphertext and shared-secret inputs are fixed synthetic bytes, not real key material. "
                 "The four static-KEM (auth) secrets are given rather than computed: these vectors pin the "
                 "encodings, the transcript, the 312-byte key schedule and the KMAC256 record layer, not the KEMs."),
        "inputs": {"epoch": epoch, "issued_at": 1798000000, "expires_at": 1798000120,
                   "challenge": hexd(bytes(range(96, 128))), "ss_kem": hexd(ss_kem), "ss_hqc": hexd(ss_hqc),
                   "ss_x448": hexd(ss_x448), "ss_auth_server_mlkem": hexd(auth[0]), "ss_auth_server_hqc": hexd(auth[1]),
                   "ss_auth_client_mlkem": hexd(auth[2]), "ss_auth_client_hqc": hexd(auth[3]),
                   "psk_identity_utf8": "psk-1", "psk": hexd(psk), "chain": hexd(chain), "chain_index": chain_index,
                   "server_identity": "L(spki (i*3+2) x2614) ‖ L(ek (i*61+7) x1568) ‖ L(hqc (i*67+3) x7237)",
                   "client_identity": "L(spki (i*5+4) x2614) ‖ L(ek (i*71+9) x1568) ‖ L(hqc (i*73+5) x7237)",
                   "ek_pattern": "(i*29+3)&0xff x1568", "ct_pattern": "(i*31+11)&0xff x1568",
                   "hqc_pk_pattern": "(i*37+13)&0xff x7237", "hqc_ct_pattern": "(i*41+17)&0xff x14421",
                   "offer_auth_kem_ct": "(i*43+19)&0xff x1568", "offer_auth_hqc_ct": "(i*47+23)&0xff x14421",
                   "share_auth_kem_ct": "(i*53+29)&0xff x1568", "share_auth_hqc_ct": "(i*59+31)&0xff x14421",
                   "client_x448_pattern": "(i*13+5)&0xff x56", "server_x448_pattern": "(i*11+3)&0xff x56",
                   "exporter": {"label": "EXPORTER-test", "context_utf8": "ctx", "length": 32},
                   "frame": "full+chain+PSK, client-to-server, phase 0, seq 0, type 0, key_id kid-1, nonce 60..6b, user AAD 'aad'",
                   "update": "phase 1 with the CS-13 test ek/ct patterns and ss = c0..df"},
        "outputs": out,
    }


if __name__ == "__main__":
    self_test()
    which = (vectors22 if "--cs22" in sys.argv else vectors21 if "--cs21" in sys.argv else vectors20 if "--cs20" in sys.argv else vectors19 if "--cs19" in sys.argv else vectors18 if "--cs18" in sys.argv else vectors17 if "--cs17" in sys.argv else vectors16 if "--cs16" in sys.argv else vectors15 if "--cs15" in sys.argv
             else vectors14 if "--cs14" in sys.argv
             else vectors13 if "--cs13" in sys.argv
             else vectors12 if "--cs12" in sys.argv else vectors)
    args = [a for a in sys.argv[1:] if a not in ("--cs12", "--cs13", "--cs14", "--cs15", "--cs16", "--cs17", "--cs18", "--cs19", "--cs20", "--cs21", "--cs22")]
    text = json.dumps(which(), indent=2) + "\n"
    if len(args) == 2 and args[0] == "--out":
        with open(args[1], "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print(f"self-test passed; wrote {args[1]}")
    else:
        sys.stdout.write(text)
