# Plugins

VulnGuard can load **first-party plugins signed by VulnGuard**. There is no unsigned or developer mode.

> **Signed plugins run in-process with full rights.** The signature is the only security boundary. The
> manifest and registry checks described below catch mistakes and mismatched declarations; **they are not
> a sandbox**.

Status: the application runs the loader (`api/plugins/host.py`) once at start-up, but no publisher key
is configured, so nothing is loaded today. The start-up log says so (`plugins: ...`).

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

Set `VG_PLUGINS_DIR` (environment or `.env`). Unset or empty means no plugins. Changes need a restart.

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

`ctx` provides `id`, `version`, `root` (the verified copy) and `permissions`. Registrations are applied
after `entry` returns. Core compares its registries (scanners, tool labels, AI providers, report kinds,
route mounts, navigation) before and after `entry` and before and after each registration:

- `entry` itself must change none of them;
- each registration must add exactly the one declared entry to its own registry (a scanner adds one class
  and its label) and nothing to the others;
- no existing entry may be removed, replaced or reordered;
- a router must stay under `/api/p/<id>/` and a report template inside the verified copy.

Otherwise the registries are restored and the plugin is disabled. This compares those registries only: it
does not see anything else the code does, and it does not see changes made later, for example by a thread the
plugin started, until the registries are frozen. Once all plugins are loaded the scanner, AI provider, report
kind, route and navigation registries are frozen. A `VG_PLUGINS_DIR` (or plugin directory) that is a
symlink or world-writable is logged as a warning.

## Plugin API

Plugins import `api.plugins.plugin_api` (`PLUGIN_API = 1`) and pass it the `ctx` they were given:

```python
from fastapi import APIRouter
from api.plugins import plugin_api

router = APIRouter()

@router.get("/ping")
def ping():
    return {"pong": True}

def register(ctx):
    plugin_api.register_router(ctx, router)                      # GET /api/p/sample/ping
    plugin_api.register_nav(ctx, "sample", page="home", label="Sample")
```

| Function | Declared in `provides` as |
|---|---|
| `register_scanner(ctx, scan_type, cls, *, tool_name, label)` | `scanners`: `tool_name` |
| `register_router(ctx, router, *, name=ctx.id, min_role=ANALYST, prefix=None)` | `routes`: `name` |
| `register_nav(ctx, nav_id, *, page, label, admin_only=False)` | `nav`: `nav_id` |
| `register_ai_provider(ctx, name, *, family_fn, client_builder, user_allowed=False, secret_fields=())` | `ai_providers`: `name` |
| `register_report_kind(ctx, kind, prepare_fn, template_dir=None)` | `report_kinds`: `kind` |

**Routers.** A router is mounted under `/api/p/<id>/` only (`prefix` may name a path below it), behind the
normal sign-in middleware plus a `min_role` check (`VIEWER`, `ANALYST` or `ADMIN`). A `VIEWER` can never
call a writing method. With `AUTH_ENABLED=false` the caller counts as `ANALYST`. Only plain HTTP path
operations are accepted: no websocket routes, mounts, nested routers or startup/shutdown handlers, and
route paths must be relative (not starting with `/api/`).

**Navigation.** `nav_id` and `page` match `[a-z0-9_-]+` and `nav_id` must not collide with a core entry.
The web UI does not show plugin entries yet.

**Report templates.** `template_dir` must be inside `ctx.root`, contain `report.typ`, hold no symlinks or
hardlinks and, outside `fonts/`, only file types the renderer accepts.

**AI providers.** `name` matches `[a-z][a-z0-9_-]{0,29}` and must not be a top-level key of the AI
configuration (`mode`, `policy`, `privacy`, ...) or end in `_enc`, `_set` or `_hint`. A plugin provider can be selected and configured through
`PUT /api/ai/config` and `PUT /api/ai/settings` (its section is named after it) and, with
`user_allowed=True`, users can store their own key for it under `/api/me/ai-credentials` (`model` only;
auth mode `api_key`). Core does not validate other section fields or restrict the hosts a plugin provider
connects to. If the plugin is removed, its saved configuration and credentials stay (credentials can still be
deleted) but cannot be used, and an administrator can switch to another provider. The web UI and
`/api/ai/models` do not list plugin providers.

**Secrets in provider sections.** A field is a secret if it is `api_key`, is listed in `secret_fields`, or has a
name that looks like one (`...key`, `...token`, `...secret...`, `password`, `credential`, `authorization`, ...),
at any depth of any provider section, built-in ones included. Secrets are stored encrypted as `<field>_enc` and
are never returned: the configuration APIs show `<field>_set: true`. Sending an empty value keeps the stored one;
`clear_<field>: true` removes it. Read one inside `client_builder` with
`plugin_api.get_secret(cfg[name], "<field>")`. List every secret in `secret_fields`; do not rely on the name match.

The name match ignores case and separators. It covers names containing `secret`, `passw`, `passphrase`,
`credential`, `privatekey`, `authorization`, `cookie`, `connectionstring` or `serviceaccountjson`, and names ending
in `key`, `keys`, `token`, `pwd`, `auth`, `bearer` or `dsn` (see `is_secret_name` in `api/services/ai_providers.py`).
Booleans are never encrypted. The same rules apply to unknown keys under `hybrid` and `privacy`.

**Changing where secrets are sent.** A save is refused (`422`, `AI_SECRET_REENTRY`) if it changes a provider's
destination while keeping a stored secret of that section: send every stored secret again, or `clear_<field>: true`,
in the same request. For a plugin provider, core cannot tell which field names the host, so a change to **any**
non-secret field except `model` counts. Do not make a field that decides where the plugin connects a secret (this
includes names such as `dsn` or `connection_string`): changes to secret fields do not count.

## `/api/features`

Besides the module flags (`coworker`, `docreview`, `file_assistant`) it returns:

- `core_version`, `plugin_api`
- `nav`: the core entries, `{id, page, feature, admin_only}`
- `plugins`: `{id, version, status, reason?, nav[]}` per plugin directory; `status` is `loaded` or
  `disabled`, and plugin nav entries are `{id, page, label, admin_only}`

## Rollback protection

The highest version loaded for each id is stored in `storage/plugin_state.json`. A lower version, or one
below the `min_version` of any signed release present, is refused. If the file exists but cannot be read,
**no plugin loads**. If a plugin loads but the file cannot be written, that plugin is disabled.

**Known gap:** if the state file is deleted, the highest signed version present is accepted. A signed
release index is planned to close this. Anyone who can write to `storage/` can reset this state.

## Trust model

A signature means the code comes from VulnGuard; plugin code then runs with the same rights as the
application. There is no sandbox: `provides`, `permissions` and the registry checks are not a security
boundary.
