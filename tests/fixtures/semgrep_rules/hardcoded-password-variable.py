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
