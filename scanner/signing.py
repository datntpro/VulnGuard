"""Ed25519 detached-signature check shared by the knowledge-base updater and the plugin loader.

Each caller passes its own key list: the trust domains are never mixed.
"""
import base64
from typing import Iterable


def verify_ed25519(data: bytes, sig_b64: bytes, keys: Iterable[str]) -> bool:
    """True if sig_b64 (base64 Ed25519) is a valid signature of `data` by ANY key in `keys`.

    Keys are raw 32-byte public keys, base64. A malformed signature or key verifies nothing.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        sig = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception:
        return False
    for k in keys:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(k)).verify(sig, data)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False
