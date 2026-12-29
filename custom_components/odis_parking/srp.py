"""Client-compatible variant of SRP used by ODIS, based on its login protocol.

The site double-hashes hexadecimal SHA-256 text and uses a custom modulus.
Do not replace it with a conventional SRP library without a compatibility test.
"""
import hashlib
import locale
import os
import platform
import time

USER_AGENT = "ODIS-Parking-HomeAssistant/0.1 (Python)"
N_HEX = ('10db609ae1d3b1c7516f5b9625a862ed20b6f15ac81532fd70a94188f909d111fd9d6f9'
         'f61c1d209214a3e7edbcf8bc41b5da59ae1e4bd3f591ca71a02c52a42')
N = int(N_HEX, 16)
G = 2


class SrpError(Exception):
    """Invalid SRP parameters."""


def H(value: str) -> str:
    """The portal hashes the lowercase hex representation, not the digest bytes."""
    first = hashlib.sha256(value.encode('utf-8')).hexdigest()
    return hashlib.sha256(first.encode('ascii')).hexdigest()


K_MULTIPLIER = int(H(N_HEX + str(G)), 16)


def password_x(salt_hex: str, username: str, password: str) -> int:
    return int(H(str(int(salt_hex, 16)) + H(username + ':' + password)), 16)


def public_a(private_a: int) -> str:
    return format(pow(G, private_a, N), 'x')


def client_proof(A: str, B: str, private_a: int, x: int) -> tuple[str, str, str]:
    if int(A, 16) % N == 0 or int(B, 16) % N == 0:
        raise SrpError("Invalid public SRP parameter")
    u = int(H(A + B), 16)
    if u == 0:
        raise SrpError("Invalid SRP scrambling parameter")
    base = (int(B, 16) - K_MULTIPLIER * pow(G, x, N)) % N
    S = format(pow(base, private_a + u * x, N), 'x')
    M1 = H(A + B + S)
    return M1, H(A + M1 + S), H(S)


def _int32(value) -> int:
    value = int(value) & 0xFFFFFFFF
    return value - 0x100000000 if value >= 0x80000000 else value


def _urshift(value: int, bits: int) -> int:
    return (value & 0xFFFFFFFF) >> bits


def device_hash(text: str) -> str:
    """Match the original JS algorithm, including double rounding and ToInt32."""
    encoded = text.encode('utf-16-le', errors='surrogatepass')
    chars = [int.from_bytes(encoded[i:i+2], 'little') for i in range(0, len(encoded), 2)]
    h1 = _int32(0x6A09E667 ^ len(chars))
    h2 = _int32(0xBB67AE85)
    for c in chars:
        h1 = _int32(float(h1 ^ c) * 0x24BD6D37)
        h2 = _int32(float(h2 ^ c) * 0xAA946B95)
    h1 = _int32(float(h1 ^ _urshift(h1, 17)) * 0xC94B1A67)
    h2 = _int32(float(h2 ^ _urshift(h2, 15)) * 0xA4C67DFA)
    h1 = _int32(h1 ^ _urshift(h2, 13))
    h2 = _int32(h2 ^ _urshift(h1, 16))
    return f'{h2 & 0xFFFFFFFF:08x}{h1 & 0xFFFFFFFF:08x}'


def device_id() -> str:
    # This is a new API client, not an imitation of the user's Safari fingerprint.
    return device_hash('|'.join((USER_AGENT, platform.system(),
                                 (locale.getlocale()[0] or 'en').replace('_', '-'),
                                 time.tzname[0], 'false', str(os.cpu_count() or 0), '0')))
