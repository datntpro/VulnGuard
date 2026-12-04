"""CLA check for pull requests (stdlib only). Rules: CONTRIBUTING.md, "Sign the CLA".

Signatories and the allowlist always come from the base ref. The head copy of the file is read
only to validate a signing pull request. Anything unreadable or unexpected fails the check.
"""
import datetime
import http.client
import json
import os
import subprocess
import sys
import urllib.request

SIGNATORIES_PATH = ".github/cla/signatories.json"
CLA_VERSION = "v1.0"
CLA_SHA256 = {
    "individual": "d9bcbd154d557d579961617123189c08093fc0880360e746e9c60c02f6ba4a28",
    "entity": "cc89b12aabe2a59e93456b4bcb4bed39174f6a1b578d35e06a969a455b3eb54b",
}
SIGN_SENTENCE = f"I have read and agree to the VulnGuard Individual CLA {CLA_VERSION}"
ENTRY_KEYS = {"login", "id", "type", "cla_version", "cla_sha256", "date"}
# Commits made by an AI tool with this email count as the submitter's.
SUBMITTER_EMAILS = {"noreply@anthropic.com"}


class ClaError(Exception):
    pass


def _no_duplicate_keys(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def parse_signatories(text):
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except (TypeError, ValueError, RecursionError):
        raise ClaError("signatories file is not valid JSON") from None
    if not isinstance(data, dict) or set(data) != {"allowlist", "signatories"}:
        raise ClaError("signatories file must have exactly the keys 'allowlist' and 'signatories'")
    for section in data.values():
        if not isinstance(section, list) or not all(
            isinstance(e, dict) and isinstance(e.get("login"), str) and type(e.get("id")) is int
            for e in section
        ):
            raise ClaError("every signatories entry needs a text 'login' and a numeric 'id'")
    return data


def _same_user(entry, user):
    """Both login and numeric id must match."""
    return entry["id"] == user.get("id") and entry["login"].lower() == str(user.get("login", "")).lower()


def _is_current(entry):
    kind = entry.get("type")
    return (isinstance(kind, str) and entry.get("cla_version") == CLA_VERSION
            and CLA_SHA256.get(kind) == entry.get("cla_sha256"))


def is_covered(user, data, role="author"):
    """Allowlist entries with role "committer" (GitHub's web-flow) never cover an author."""
    return (any(_same_user(e, user) and (role == "committer" or e.get("role") != "committer")
                for e in data["allowlist"])
            or any(_same_user(e, user) and _is_current(e) for e in data["signatories"]))


def is_owner(user, data):
    return any(e.get("role") == "owner" and _same_user(e, user) for e in data["allowlist"])


def signing_entry(pr, before, after):
    """Return the entry a valid signing PR adds. `before` is the file at the merge base."""
    if after["allowlist"] != before["allowlist"]:
        raise ClaError("a signing pull request must not change the allowlist")
    remaining = list(after["signatories"])
    for entry in before["signatories"]:
        if entry not in remaining:
            raise ClaError("a signing pull request must not change or remove existing entries")
        remaining.remove(entry)
    if len(remaining) != 1:
        raise ClaError("a signing pull request must add exactly one entry")
    entry = remaining[0]
    if set(entry) != ENTRY_KEYS:
        raise ClaError("the new entry must have exactly these keys: " + ", ".join(sorted(ENTRY_KEYS)))
    if not _same_user(entry, pr["user"]):
        raise ClaError("the new entry's login and id must be those of the pull request author")
    if entry["type"] != "individual":
        raise ClaError("only 'individual' entries can be self-signed; entity entries are added by the owner")
    if entry["cla_version"] != CLA_VERSION or entry["cla_sha256"] != CLA_SHA256["individual"]:
        raise ClaError(f"cla_version / cla_sha256 do not match the Individual CLA {CLA_VERSION}")
    try:
        datetime.datetime.strptime(entry["date"], "%Y-%m-%d")
    except (TypeError, ValueError):
        raise ClaError("date must be YYYY-MM-DD") from None
    if SIGN_SENTENCE not in (pr.get("body") or ""):
        raise ClaError(f'the pull request description must contain: "{SIGN_SENTENCE}"')
    return entry


def _commit_problems(commits, data):
    problems = []
    for commit in commits:
        sha = str(commit.get("sha", ""))[:10]
        for role in ("author", "committer"):
            email = ((commit.get("commit") or {}).get(role) or {}).get("email") or ""
            if email.lower() in SUBMITTER_EMAILS:
                continue  # covered by the submitter, who is checked separately
            user = commit.get(role)
            if not user or not user.get("login"):
                problems.append(f"commit {sha}: the {role} email is not linked to a GitHub account. "
                                "Add the email to your account or rewrite the commit.")
            elif not is_covered(user, data, role):
                problems.append(f"commit {sha}: {role} @{user['login']} has not signed the CLA {CLA_VERSION}")
    return problems


def evaluate(pr, commits, files, base_text, read_signing_texts):
    """Return (errors, notes). `read_signing_texts()` gives (merge-base text, head text)."""
    notes = []
    try:
        data = parse_signatories(base_text)
        if not commits or len(commits) != pr["commits"]:
            raise ClaError("could not list every commit of this pull request (the API returns at most 250)")
        author = pr["user"]
        owner = is_owner(author, data)
        paths = [p for f in files for p in (f.get("filename"), f.get("previous_filename")) if p]
        if not owner and any(
            p.startswith((".github/", "CLA-")) or p == "CONTRIBUTING.md" for p in paths
        ):
            notes.append("owner review required: this pull request changes CLA, contribution or CI files")

        errors = []
        if pr["changed_files"] == 1 and paths == [SIGNATORIES_PATH] and not owner:
            try:
                before_text, after_text = read_signing_texts()
                entry = signing_entry(pr, parse_signatories(before_text), parse_signatories(after_text))
            except ClaError as exc:
                errors.append(f"signing pull request: {exc}")
            else:
                data = {**data, "signatories": data["signatories"] + [entry]}
                notes.append("valid signing pull request")

        if not is_covered(author, data):
            errors.append(f"pull request author @{author['login']} has not signed the CLA {CLA_VERSION}")
        errors += _commit_problems(commits, data)
        return errors, notes
    except ClaError as exc:
        return [str(exc)], notes


def _git(*args):
    proc = subprocess.run(["git", *args], capture_output=True, check=False)
    if proc.returncode != 0:
        raise ClaError(f"git {args[0]} failed: {SIGNATORIES_PATH} or its commit is not available")
    try:
        return proc.stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise ClaError("signatories file is not UTF-8") from None


def _api(path):
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    req = urllib.request.Request(f"{base}{path}", headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
    })
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def _api_list(path, max_pages=30):
    items = []
    for page in range(1, max_pages + 1):
        batch = _api(f"{path}?per_page=100&page={page}")
        items += batch
        if len(batch) < 100:
            break
    return items


def main():
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
        event = json.load(fh)["pull_request"]
    path = f"/repos/{os.environ['GITHUB_REPOSITORY']}/pulls/{int(event['number'])}"
    base = f"origin/{event['base']['ref']}"
    head = event["head"]["sha"]

    def signing_texts():
        merge_base = _git("merge-base", base, head).strip()
        return (_git("show", f"{merge_base}:{SIGNATORIES_PATH}"),
                _git("show", f"{head}:{SIGNATORIES_PATH}"))

    try:
        base_text = _git("show", f"{base}:{SIGNATORIES_PATH}")
        pr = _api(path)
        if pr["head"]["sha"] != head:
            raise ClaError("the pull request head moved while checking; the newer run decides")
        errors, notes = evaluate(
            pr, _api_list(f"{path}/commits"), _api_list(f"{path}/files"), base_text, signing_texts)
    except ClaError as exc:
        errors, notes = [str(exc)], []
    except (OSError, ValueError, http.client.HTTPException) as exc:  # HTTPError/URLError are OSError
        status = f" {exc.code}" if hasattr(exc, "code") else ""
        errors, notes = [f"GitHub API request failed ({type(exc).__name__}{status}); re-run the job"], []

    lines = ["## CLA check: " + ("failed" if errors else "passed")]
    lines += [f"- {e}" for e in errors] + [f"- note: {n}" for n in notes]
    if errors:
        lines.append('\nHow to sign: see "Sign the CLA" in CONTRIBUTING.md.')
    report = "\n".join(lines) + "\n"
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(report)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
