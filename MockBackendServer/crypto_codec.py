"""
Zero-dependency pure-Python cryptographic codec matching SKYSDK.AESUtils (0x03f410..0x04bec8) [M]:
1. API Packet Codec (sub_03fd00 / sub_044f5c):
   - Key: "x7fG^9!pQ2#Lk@8z" (16 bytes @ 0x07be40) [M]
   - Wire format: HMAC_SHA256(key16, ciphertext) [32 bytes, 0..<32] || AES_128_ECB_PKCS7(key16, plaintext) [32..<end] [M]
2. Remote JS Script Codec (sub_04b590 / sub_04b8ec):
   - Key: "MKLPPSS_" (first 8 bytes of "MKLPPSS_W" @ 0x082120) [M]
   - Cipher: DES-ECB with PKCS7 padding (raw bytes or Base64-encoded) [M]
"""

import base64
import hashlib
import hmac

API_AES_KEY = "x7fG^9!pQ2#Lk@8z"
SCRIPT_DES_KEY = "MKLPPSS_W"

# ---------------------------------------------------------------------------
# Pure-Python AES-128-ECB implementation (FIPS 197)
# ---------------------------------------------------------------------------

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        a = _xtime(a)
        b >>= 1
    return res


def _aes128_expand_key(key16: bytes) -> list[list[int]]:
    w = [list(key16[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    round_keys = []
    for r in range(11):
        rk = []
        for c in range(4):
            rk.extend(w[r * 4 + c])
        round_keys.append(rk)
    return round_keys


def _aes128_encrypt_block(block16: bytes, round_keys: list[list[int]]) -> bytes:
    s = [block16[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, 10):
        s = [_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        ns = [0] * 16
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            ns[i] = _xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3
            ns[i + 1] = a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3
            ns[i + 2] = a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3
            ns[i + 3] = _xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3)
        s = [ns[i] ^ round_keys[r][i] for i in range(16)]
    s = [_SBOX[b] for b in s]
    s = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    return bytes(s[i] ^ round_keys[10][i] for i in range(16))


def _aes128_decrypt_block(block16: bytes, round_keys: list[list[int]]) -> bytes:
    s = [block16[i] ^ round_keys[10][i] for i in range(16)]
    for r in range(9, 0, -1):
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        s = [_INV_SBOX[b] for b in s]
        s = [s[i] ^ round_keys[r][i] for i in range(16)]
        ns = [0] * 16
        for c in range(4):
            i = c * 4
            a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
            ns[i] = _gf_mul(a0, 0x0E) ^ _gf_mul(a1, 0x0B) ^ _gf_mul(a2, 0x0D) ^ _gf_mul(a3, 0x09)
            ns[i + 1] = _gf_mul(a0, 0x09) ^ _gf_mul(a1, 0x0E) ^ _gf_mul(a2, 0x0B) ^ _gf_mul(a3, 0x0D)
            ns[i + 2] = _gf_mul(a0, 0x0D) ^ _gf_mul(a1, 0x09) ^ _gf_mul(a2, 0x0E) ^ _gf_mul(a3, 0x0B)
            ns[i + 3] = _gf_mul(a0, 0x0B) ^ _gf_mul(a1, 0x0D) ^ _gf_mul(a2, 0x09) ^ _gf_mul(a3, 0x0E)
        s = ns
    s = [
        s[0], s[13], s[10], s[7],
        s[4], s[1], s[14], s[11],
        s[8], s[5], s[2], s[15],
        s[12], s[9], s[6], s[3],
    ]
    s = [_INV_SBOX[b] for b in s]
    return bytes(s[i] ^ round_keys[0][i] for i in range(16))


def normalize_key16(key: str = API_AES_KEY) -> bytes:
    """Matches sub_03f8b4 (0x03f8b4..0x03fbc8): 16-byte zero-padded UTF-8 key [M]."""
    raw = key.encode("utf-8")[:16]
    return raw.ljust(16, b"\x00")


def skysdk_encrypt_packet(plaintext: bytes, key: str = API_AES_KEY) -> bytes:
    """
    Matches sub_03fd00 (0x03fd00..0x044804) [M]:
    1. PKCS7 pad plaintext to 16-byte boundary.
    2. Encrypt with AES-128-ECB.
    3. Compute 32-byte HMAC-SHA256(key16, ciphertext).
    4. Return HMAC_32 || Ciphertext.
    """
    key16 = normalize_key16(key)
    rks = _aes128_expand_key(key16)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    ciphertext = b"".join(_aes128_encrypt_block(padded[i : i + 16], rks) for i in range(0, len(padded), 16))
    mac = hmac.new(key16, ciphertext, hashlib.sha256).digest()
    return mac + ciphertext


def skysdk_decrypt_packet(packet: bytes, key: str = API_AES_KEY) -> bytes:
    """
    Matches sub_044f5c (0x044f5c..0x04b504) [M]:
    1. Require len(packet) >= 33 (0x21).
    2. Split mac = packet[0:32], ciphertext = packet[32:].
    3. Verify HMAC-SHA256(key16, ciphertext) == mac.
    4. Decrypt AES-128-ECB and strip PKCS7 padding.
    """
    if len(packet) < 33:
        raise ValueError(f"Packet too short ({len(packet)} < 33 bytes)")
    key16 = normalize_key16(key)
    packet_mac = packet[:32]
    ciphertext = packet[32:]
    if len(ciphertext) % 16 != 0:
        raise ValueError("Ciphertext length is not a multiple of 16")
    expected_mac = hmac.new(key16, ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(packet_mac, expected_mac):
        raise ValueError("HMAC-SHA256 verification failed")
    rks = _aes128_expand_key(key16)
    padded = b"".join(_aes128_decrypt_block(ciphertext[i : i + 16], rks) for i in range(0, len(ciphertext), 16))
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > 16 or padded[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS7 padding")
    return padded[:-pad_len]


# ---------------------------------------------------------------------------
# Pure-Python DES-ECB implementation (FIPS 46-3) for Remote JS Script Codec
# Matches sub_04b590 & sub_04b8ec (key = "MKLPPSS_" @ 0x082120) [M]
# ---------------------------------------------------------------------------

_DES_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
_DES_FP = (
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
)
_DES_E = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11,
    12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
    22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)
_DES_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
_DES_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
_DES_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
    26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
_DES_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_DES_SBOX = (
    (
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    (
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    (
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    (
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    (
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    (
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    (
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    (
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)


def _permute(val: int, width: int, table: tuple[int, ...]) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((val >> (width - pos)) & 1)
    return out


def _des_subkeys(key8: bytes) -> list[int]:
    kval = int.from_bytes(key8[:8], "big")
    pc1 = _permute(kval, 64, _DES_PC1)
    c = (pc1 >> 28) & 0x0FFFFFFF
    d = pc1 & 0x0FFFFFFF
    subkeys = []
    for sh in _DES_SHIFTS:
        c = ((c << sh) | (c >> (28 - sh))) & 0x0FFFFFFF
        d = ((d << sh) | (d >> (28 - sh))) & 0x0FFFFFFF
        subkeys.append(_permute((c << 28) | d, 56, _DES_PC2))
    return subkeys


def _des_block(block8: bytes, subkeys: list[int]) -> bytes:
    bval = int.from_bytes(block8, "big")
    ip = _permute(bval, 64, _DES_IP)
    l = (ip >> 32) & 0xFFFFFFFF
    r = ip & 0xFFFFFFFF
    for sk in subkeys:
        er = _permute(r, 32, _DES_E) ^ sk
        s_out = 0
        for i in range(8):
            chunk = (er >> (42 - i * 6)) & 0x3F
            row = ((chunk >> 4) & 2) | (chunk & 1)
            col = (chunk >> 1) & 0x0F
            s_out = (s_out << 4) | _DES_SBOX[i][row][col]
        f_val = _permute(s_out, 32, _DES_P)
        l, r = r, l ^ f_val
    fp = _permute((r << 32) | l, 64, _DES_FP)
    return fp.to_bytes(8, "big")


def skysdk_encrypt_script_des(js_source: str, key: str = SCRIPT_DES_KEY, as_base64: bool = True) -> bytes:
    """Encrypts a JS script using DES-ECB + PKCS7 (matching sub_04b590 / sub_04b8ec) [M]."""
    raw = js_source.encode("utf-8")
    pad_len = 8 - (len(raw) % 8)
    padded = raw + bytes([pad_len] * pad_len)
    subkeys = _des_subkeys(key.encode("utf-8")[:8])
    cipher = b"".join(_des_block(padded[i : i + 8], subkeys) for i in range(0, len(padded), 8))
    return base64.b64encode(cipher) if as_base64 else cipher


def skysdk_decrypt_script_des(data: bytes, key: str = SCRIPT_DES_KEY) -> str:
    """Matches sub_04b8ec (0x04b8ec..0x04bec8) [M]."""
    try:
        text = data.decode("utf-8")
        prefix = text[:50]
        if "function" in prefix or "window." in prefix or "<script" in prefix:
            return text
        raw_bytes = base64.b64decode(text.strip())
    except Exception:
        raw_bytes = data
    subkeys = list(reversed(_des_subkeys(key.encode("utf-8")[:8])))
    plain = bytearray(b"".join(_des_block(raw_bytes[i : i + 8], subkeys) for i in range(0, len(raw_bytes), 8)))
    # Strip PKCS7 or zero padding (sub_03f59c) [M]
    if plain:
        last = plain[-1]
        if 1 <= last <= 8 and len(plain) >= last and all(b == last for b in plain[-last:]):
            del plain[-last:]
        else:
            while plain and plain[-1] == 0:
                plain.pop()
    return plain.decode("utf-8")
