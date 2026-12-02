# ruleid: hardcoded-password-variable
DB_PASSWORD = "SuperSecretP@ssw0rd123"
# ruleid: hardcoded-password-variable
api_key = "fixture-not-a-real-key-42"
# ok: hardcoded-password-variable
PASSWORD_ENV = "DB_PASSWORD"
# ok: hardcoded-password-variable
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
# ok: hardcoded-password-variable
password = "short"
# ok: hardcoded-password-variable
PASSWORD_HELP = "at least ten characters please"
# field-name / header-name constants hold a NAME, not a secret — must not be flagged
# ok: hardcoded-password-variable
TOKEN_HEADER = "Authorization"
# ok: hardcoded-password-variable
PASSWORD_FIELD = "password_hash"
# ok: hardcoded-password-variable
SECRET_NAME = "db-prod-credentials"
# ok: hardcoded-password-variable
API_KEY_HEADER = "X-Api-Key"
# ok: hardcoded-password-variable
SESSION_TOKEN_COOKIE = "__Host-session"
# ok: hardcoded-password-variable
TOKEN_CACHE_PREFIX = "vg:token:v2:"
# a name-like suffix must not hide a value that looks like a real secret (fake values)
# ruleid: hardcoded-password-variable
API_TOKEN_PREFIX = "sk_live_NotARealKeyFixture"
# ruleid: hardcoded-password-variable
SESSION_SECRET_COOKIE = "Zx9#kQ2!vLm8pR4t"
# ruleid: hardcoded-password-variable
CLIENT_SECRET_NAME = "a8f3k2m9q4w7e1r6"
