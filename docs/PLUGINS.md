# Plugins

VulnGuard can load **first-party plugins signed by VulnGuard**. There is no unsigned or developer mode.

Status: the loader (`api/plugins/host.py`) exists, but the application does not call it yet, and no
publisher key is configured. Nothing is loaded today.

## Trusted key

The only trusted keys are the entries of `PLUGIN_PUBLIC_KEYS` in [`api/plugins/keys.py`](../api/plugins/keys.py):
raw 32-byte Ed25519 **public** keys, base64. The list ships empty. It is separate from the knowledge-base
keys. To rotate, add the new key, publish releases signed with it, then remove the old key.

Malformed, non-canonically encoded and small-order keys (such as an all-zero placeholder) are ignored,
as are signatures with a non-canonical `S`.

To print the value for a key generated offline (PEM private key file `plugin-signing.pem`):

```sh
openssl pkey -in plugin-signing.pem -pubout -outform DER | tail -c 32 | base64
```

Never commit the private key.

## Layout

Set `VG_PLUGINS_DIR`. Unset or empty means no plugins.

```
$VG_PLUGINS_DIR/<id>/<version>/
    vulnguard-plugin.json
    vulnguard-plugin.json.sig     base64 Ed25519 signature of the exact manifest bytes
    ...                           every other file, each listed in the manifest
```

## Manifest

All fields except `min_version` are required; unknown fields and duplicate JSON keys are rejected.

```json
{
  "schema": 1,
  "id": "sample",
  "version": "1.0.0",
  "plugin_api": 1,
  "requires_core": ">=1.0.0,<2.0",
  "publisher": "vulnguard",
  "entry": "main:register",
  "files": {"main.py": "<sha256, lowercase hex>"},
  "permissions": [],
  "provides": {"scanners": [], "routes": [], "nav": [], "ai_providers": [], "report_kinds": []},
  "min_version": "1.0.0"
}
```

| Field | Rule |
|---|---|
| `id` | `^[a-z][a-z0-9_]{1,31}$`, equal to the directory name |
| `version`, `min_version` | `MAJOR.MINOR.PATCH` (no pre-release or build suffix); `version` equals the directory name |
| `requires_core` | comma-separated `==`, `!=`, `<=`, `>=`, `<`, `>`, `~=` on release numbers (no wildcards) |
| `entry` | `module:function`; the module must be in `files` |
| `files` | every file in the directory. Relative `/` paths made of `A-Z a-z 0-9 . _ -`, unique ignoring case; no compiled files |
| `permissions` | recorded only; not enforced |
| `provides` | the ids the plugin is allowed to register; omitted kinds mean none |

Limits: manifest 64 KiB, signature 1 KiB, 2000 files, 16 MiB per file, 64 MiB per plugin, 64 plugins,
16 versions per plugin. Plugins are plain directories; the loader does not read archives.

## Loading

1. Symlinks and special files are rejected.
2. The signature is verified over the raw manifest bytes before they are parsed.
3. The files on disk must be exactly the listed set.
4. Each file is copied into a new private temporary directory while it is hashed. Code is imported only
   from that copy, as the package `vg_plugin_<id>`. `sys.path` is not changed, so a plugin imports its own
   modules relatively (`from .util import x`).
5. The highest version that passes these checks is used. If it then cannot run (wrong `plugin_api` or
   `requires_core`, import error, refused registration), the plugin is disabled; an older version is not tried.
6. `entry(ctx)` is called. A failure disables that plugin and undoes its registrations; the application
   still starts.

`ctx` provides `id`, `version`, `root` (the verified copy), `permissions`, `register_scanner()`,
`register_ai_provider()`, `register_report_kind()` (a `template_dir` must be inside `root`) and
`stage(kind, id, apply)`. Registrations are applied after `entry` returns.

## Rollback protection

The highest version loaded for each id is stored in `storage/plugin_state.json`. A lower version, or one
below the `min_version` of any signed release present, is refused. If the file exists but cannot be read,
**no plugin loads**. If a plugin loads but the file cannot be written, that plugin is disabled.

**Known gap:** if the state file is deleted, the highest signed version present is accepted. A signed
release index is planned to close this. Anyone who can write to `storage/` can reset this state.

## Trust model

A signature means the code comes from VulnGuard; plugin code then runs with the same rights as the
application. There is no sandbox, and `provides` and `permissions` are not a security boundary.
