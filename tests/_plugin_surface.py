"""OC-6: dump the app's public surface (run in a fresh interpreter, with no plugins).

Used by tests/test_plugin_routes.py, and to (re)generate tests/golden/oc6_public_surface.json:

    python tests/_plugin_surface.py > tests/golden/oc6_public_surface.json
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
V1_FEATURE_KEYS = ("coworker", "docreview", "file_assistant")

_DUMP = r"""
import hashlib, json
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient
from api.main import app

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]

routes = [f"{','.join(sorted(r.methods or [])) or '-'} {r.path}" for r in iter_route_contexts(app.routes)]
spec = app.openapi()
from api.main import features as features_endpoint
body = features_endpoint()
print("SURFACE=" + json.dumps({
    "routes": routes,
    "features": {k: body[k] for k in %r},
    "openapi": {
        "paths": {p: digest(v) for p, v in spec["paths"].items()},
        "components": {n: digest(v) for n, v in spec["components"]["schemas"].items()},
        "rest": digest({k: v for k, v in spec.items() if k not in ("paths", "components")}),
        "whole": digest(spec),
    },
}))
""" % (V1_FEATURE_KEYS,)


def clean_env(tmp: str) -> dict:
    """Environment of a default install: no plugins, no feature or docs overrides."""
    os.makedirs(os.path.join(tmp, "db"), exist_ok=True)
    return {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "PYTHONPATH": str(REPO),
            "DATABASE_URL": f"sqlite:///{tmp}/db/surface.db", "AI_CONFIG_FILE": os.path.join(tmp, "ai.json"),
            "AUTH_ENABLED": "true", "APP_ENV": "development", "DEPLOY_MODE": "native",
            "PYTHONDONTWRITEBYTECODE": "1"}


def surface() -> dict:
    with tempfile.TemporaryDirectory() as tmp:     # cwd without a .env file
        out = subprocess.run([sys.executable, "-c", _DUMP], cwd=tmp, env=clean_env(tmp),
                             capture_output=True, text=True, timeout=180)
    if out.returncode:
        raise RuntimeError(out.stderr[-4000:])
    line = next(l for l in out.stdout.splitlines() if l.startswith("SURFACE="))
    return json.loads(line[len("SURFACE="):])


if __name__ == "__main__":
    print(json.dumps(surface(), indent=1, sort_keys=False))
