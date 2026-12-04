"""Ed25519 detached-signature check shared by the knowledge-base updater and the plugin loader.

Each caller passes its own key list: the trust domains are never mixed.

OpenSSL accepts small-order public keys, for which a fixed signature verifies ANY message
(e.g. an all-zero placeholder key with an all-zero signature). Such keys, non-canonical key
encodings and a non-canonical S are rejected here before the library is called.
"""
import base64
from typing import Iterable

_P = 2 ** 255 - 19                                          # field prime
_L = 2 ** 252 + 27742317777372353535851937790883648493      # order of the base point
# y coordinates of the 8 points of order 1, 2, 4 and 8. With the sign bit ignored these five
# values cover all of them; encodings with y >= p are refused separately as non-canonical.
_ORDER_8_Y = int.from_bytes(bytes.fromhex(
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little")
_SMALL_ORDER_Y = frozenset({0, 1, _P - 1, _ORDER_8_Y, _P - _ORDER_8_Y})


def _safe_raw_key(raw: bytes) -> bool:
    if len(raw) != 32:
        return False
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)    # drop the sign bit of x
    return y < _P and y not in _SMALL_ORDER_Y


def is_safe_public_key(key_b64: str) -> bool:
    """True if key_b64 is a 32-byte, canonically encoded Ed25519 key that is not small-order."""
    try:
        return _safe_raw_key(base64.b64decode(key_b64))
    except (ValueError, TypeError):
        return False


def verify_ed25519(data: bytes, sig_b64: bytes, keys: Iterable[str]) -> bool:
    """True if sig_b64 (base64 Ed25519) is a valid signature of `data` by ANY key in `keys`.

    Keys are raw 32-byte public keys, base64. A malformed or unsafe signature or key verifies
    nothing.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        sig = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception:
        return False
    if len(sig) != 64 or int.from_bytes(sig[32:], "little") >= _L:      # non-canonical S
        return False
    for k in keys:
        if not is_safe_public_key(k):
            continue
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(k)).verify(sig, data)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False
