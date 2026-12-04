"""Trusted publisher keys for VulnGuard plugins.

THIS IS THE ONLY PLACE a plugin-signing public key is trusted from. There is no environment
variable, config file or database override.

Format: raw 32-byte Ed25519 PUBLIC key, base64 (44 characters). Never put a private key here.
The list allows rotation: add the new key first, remove the old one later.

These keys are separate from the knowledge-base keys (scanner/knowledge/updater.py,
KB_PUBLIC_KEYS) and must never be shared with them.

The list is EMPTY until the production key is generated, so no plugin can load.
"""
from typing import Tuple

PLUGIN_PUBLIC_KEYS: Tuple[str, ...] = (
    # "<OWNER PLUGIN PUBLIC KEY, base64 raw 32 bytes>",
    # "<STANDBY PUBLIC KEY for rotation>",
)
