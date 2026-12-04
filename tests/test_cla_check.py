"""OC-0b: CLA check logic on fake API JSON (.github/scripts/cla_check.py)."""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import textwrap
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("cla_check", ROOT / ".github/scripts/cla_check.py")
cla = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cla)

REAL = (ROOT / cla.SIGNATORIES_PATH).read_text(encoding="utf-8")
ALICE = {"login": "alice", "id": 1}
BOB = {"login": "bob", "id": 2}
OWNER = {"login": "datntpro", "id": 12200750}
DEPENDABOT = {"login": "dependabot[bot]", "id": 49699333}
WEB_FLOW = {"login": "web-flow", "id": 19864447}


def entry(user, **over):
    return {**user, "type": "individual", "cla_version": "v1.0",
            "cla_sha256": cla.CLA_SHA256["individual"], "date": "2026-12-04", **over}


def sigs(*entries):
    data = json.loads(REAL)
    data["signatories"] = list(entries)
    return json.dumps(data)


def commit(author, committer=None, email="dev@example.com"):
    return {"sha": "a" * 40, "author": author, "committer": committer or author,
            "commit": {"author": {"email": email}, "committer": {"email": email}}}


def run(author=ALICE, commits=None, files=("api/x.py",), base=None, head=None, before=None, body=""):
    commits = [commit(author)] if commits is None else commits
    pr = {"user": author, "commits": len(commits), "changed_files": len(files), "body": body}
    base = sigs(entry(ALICE)) if base is None else base
    return cla.evaluate(pr, commits, [{"filename": f} for f in files], base,
                        lambda: (base if before is None else before, head))


def signing(author=BOB, new=None, body=cla.SIGN_SENTENCE, files=(cla.SIGNATORIES_PATH,), **kw):
    new = entry(author) if new is None else new
    return run(author=author, files=files, head=sigs(entry(ALICE), new), body=f"> {body}\n", **kw)


def test_signed_author_passes():
    assert run() == ([], [])


def test_unsigned_author_fails():
    errors, _ = run(author=BOB)
    assert any("@bob has not signed" in e for e in errors)


def test_unsigned_co_commit_author_fails():
    errors, _ = run(commits=[commit(ALICE), commit(BOB)])
    assert errors and all("@bob" in e for e in errors)


@pytest.mark.parametrize("over", [{"cla_version": "v0.9"}, {"cla_sha256": "0" * 64}, {"type": "other"}])
def test_old_or_wrong_cla_fails(over):
    assert run(base=sigs(entry(ALICE, **over)))[0]


def test_entity_entry_added_by_owner_passes():
    assert run(base=sigs(entry(ALICE, type="entity", cla_sha256=cla.CLA_SHA256["entity"])))[0] == []


def test_valid_signing_pr_passes():
    errors, notes = signing()
    assert errors == []
    assert "valid signing pull request" in notes
    assert any("owner review required" in n for n in notes)  # note only, does not block


def test_signing_pr_adding_someone_else_fails():
    errors, _ = signing(new=entry({"login": "carol", "id": 3}))
    assert any("pull request author" in e for e in errors)


def test_signed_author_cannot_add_someone_else():
    errors, _ = signing(author=ALICE, new=entry({"login": "carol", "id": 3}))
    assert any("signing pull request" in e for e in errors)


def test_signing_pr_touching_code_gets_normal_check():
    errors, notes = signing(files=(cla.SIGNATORIES_PATH, "api/x.py"))
    assert any("@bob has not signed" in e for e in errors)
    assert "valid signing pull request" not in notes


@pytest.mark.parametrize("new", [
    entry(BOB, id=99),
    entry(BOB, login="robert"),
    entry(BOB, cla_sha256=cla.CLA_SHA256["entity"]),
    entry(BOB, type="entity", cla_sha256=cla.CLA_SHA256["entity"]),
    entry(BOB, cla_version="v0.9"),
    entry(BOB, date="today"),
    entry(BOB, email="bob@example.com"),
])
def test_bad_signing_entry_fails(new):
    assert signing(new=new)[0]


def test_missing_sentence_fails():
    errors, _ = signing(body="I agree")
    assert any("description must contain" in e for e in errors)


@pytest.mark.parametrize("head", [
    sigs(entry(BOB)),  # drops an existing entry
    sigs(entry(ALICE), entry(BOB), entry({"login": "carol", "id": 3})),
    json.dumps({"allowlist": [{**BOB, "role": "owner"}], "signatories": [entry(ALICE), entry(BOB)]}),
    "{not json",
])
def test_other_changes_in_signing_pr_fail(head):
    assert run(author=BOB, files=(cla.SIGNATORIES_PATH,), head=head, body=cla.SIGN_SENTENCE)[0]


def test_signing_pr_does_not_cover_another_commit_author():
    errors, _ = signing(commits=[commit(BOB), commit({"login": "carol", "id": 3})])
    assert errors and all("@carol" in e for e in errors)


def test_entry_only_in_head_is_ignored():
    errors, _ = run(author=BOB, head=sigs(entry(BOB)))
    assert any("@bob has not signed" in e for e in errors)


def test_dependabot_passes():
    # GitHub reports dependabot commits with web-flow as committer.
    assert run(author=DEPENDABOT, commits=[commit(DEPENDABOT, WEB_FLOW)])[0] == []


def test_owner_passes_without_signing_and_may_edit_signatories():
    assert run(author=OWNER, files=(cla.SIGNATORIES_PATH,), head=sigs(entry(BOB))) == ([], [])


@pytest.mark.parametrize("login", [{"login": "claude", "id": 81847}, None])
def test_ai_tool_commit_counts_as_the_submitters(login):
    c = commit(login, email="noreply@anthropic.com")
    assert run(commits=[c])[0] == []
    assert run(author=BOB, commits=[c])[0]


def test_unlinked_commit_email_fails_with_message():
    errors, _ = run(commits=[commit(None)])
    assert errors and all("not linked to a GitHub account" in e for e in errors)


@pytest.mark.parametrize("base", [
    "", "{not json", "[]", "{}", '{"allowlist": [], "signatories": [1]}',
    '{"allowlist": [], "signatories": [{"login": "alice", "id": "1"}]}',
    '{"allowlist": [], "allowlist": [], "signatories": []}',
])
def test_malformed_base_json_fails_closed(base):
    assert run(author=OWNER, base=base)[0]


def test_incomplete_commit_list_fails():
    pr = {"user": ALICE, "commits": 300, "changed_files": 1, "body": ""}
    assert cla.evaluate(pr, [commit(ALICE)], [], sigs(entry(ALICE)), None)[0]
    assert cla.evaluate({**pr, "commits": 0}, [], [], sigs(entry(ALICE)), None)[0]


def test_rename_out_of_github_dir_is_noted():
    pr = {"user": ALICE, "commits": 1, "changed_files": 1, "body": ""}
    files = [{"filename": "x.yml", "previous_filename": ".github/workflows/cla.yml"}]
    _, notes = cla.evaluate(pr, [commit(ALICE)], files, sigs(entry(ALICE)), None)
    assert any("owner review required" in n for n in notes)


@pytest.mark.parametrize("base_missing, expected", [(False, 0), (True, 1)])
def test_main_reads_signatories_from_base_ref(tmp_path, monkeypatch, base_missing, expected):
    event = {"pull_request": {"number": 7, "base": {"ref": "main"}, "head": {"sha": "h1"}}}
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps(event))
    summary = tmp_path / "summary.md"
    for key, value in {"GITHUB_EVENT_PATH": str(event_path), "GITHUB_REPOSITORY": "o/r",
                       "GITHUB_TOKEN": "t", "GITHUB_STEP_SUMMARY": str(summary)}.items():
        monkeypatch.setenv(key, value)
    git_calls = []

    def fake_run(cmd, **_):
        git_calls.append(cmd[1:])
        return type("P", (), {"returncode": int(base_missing), "stdout": sigs(entry(ALICE)).encode()})()

    def fake_api(path):
        if "/commits" in path:
            return [commit(ALICE)]
        if "/files" in path:
            return [{"filename": "api/x.py"}]
        return {"user": ALICE, "commits": 1, "changed_files": 1, "body": "", "head": {"sha": "h1"}}

    monkeypatch.setattr(cla.subprocess, "run", fake_run)
    monkeypatch.setattr(cla, "_api", fake_api)
    assert cla.main() == expected
    assert git_calls == [["show", f"origin/main:{cla.SIGNATORIES_PATH}"]]
    assert ("failed" if expected else "passed") in summary.read_text()


def test_committed_signatories_file_is_valid():
    data = cla.parse_signatories(REAL)
    assert cla.is_owner(OWNER, data)
    assert all(cla.is_covered(e, data) for e in data["signatories"])


@pytest.mark.parametrize("kind", ["individual", "entity"])
def test_recorded_hash_matches_the_cla_text(kind):
    path = ROOT / f"CLA-{kind.upper()}.md"
    if not path.exists():
        pytest.skip("CLA texts not in this tree yet")
    text = path.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(text).hexdigest() == cla.CLA_SHA256[kind]


def test_workflow_is_read_only_and_not_pull_request_target():
    text = (ROOT / ".github/workflows/cla.yml").read_text(encoding="utf-8")
    code = "\n".join(line.split("#")[0] for line in text.splitlines())
    assert "pull_request_target" not in code and "write" not in code and "secrets." not in code
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert next(line.strip() for line in code.splitlines() if "actions/checkout@" in line).split()[-1] in ci


def test_web_flow_is_accepted_as_committer_only():
    assert run(commits=[commit(ALICE, WEB_FLOW)])[0] == []
    errors, _ = run(commits=[commit(WEB_FLOW, ALICE)])
    assert errors and all("author @web-flow" in e for e in errors)
    assert run(author=WEB_FLOW, commits=[commit(ALICE)])[0]


@pytest.mark.parametrize("exc, text", [
    (urllib.error.HTTPError("u", 502, "bad", None, None), "HTTPError 502"),
    (urllib.error.URLError("down"), "URLError"),
    (json.JSONDecodeError("x", "", 0), "JSONDecodeError"),
])
def test_api_failure_writes_a_summary(tmp_path, monkeypatch, exc, text):
    event_path = tmp_path / "event.json"
    event_path.write_text(json.dumps({"pull_request": {"number": 7, "base": {"ref": "main"}, "head": {"sha": "h1"}}}))
    summary = tmp_path / "summary.md"
    for key, value in {"GITHUB_EVENT_PATH": str(event_path), "GITHUB_REPOSITORY": "o/r",
                       "GITHUB_TOKEN": "t", "GITHUB_STEP_SUMMARY": str(summary)}.items():
        monkeypatch.setenv(key, value)

    def boom(path):
        raise exc

    monkeypatch.setattr(cla, "_git", lambda *a: sigs())
    monkeypatch.setattr(cla, "_api", boom)
    assert cla.main() == 1
    assert f"GitHub API request failed ({text})" in summary.read_text()


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("git")) or os.name == "nt", reason="needs bash and git")
@pytest.mark.parametrize("on_base", [True, False])
def test_workflow_runs_the_script_from_the_base_ref(tmp_path, on_base):
    workflow = (ROOT / ".github/workflows/cla.yml").read_text(encoding="utf-8")
    step = textwrap.dedent(workflow.split("        run: |\n", 1)[1])
    repo = tmp_path / "repo"
    script = repo / ".github/scripts/cla_check.py"
    script.parent.mkdir(parents=True)

    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                        "-c", "core.hooksPath=/dev/null", *args], cwd=repo, check=True, capture_output=True)

    git("init", "-q")
    if on_base:
        script.write_text("print('base script')\n")
        git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", "base")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    script.write_text("print('head script')\n")  # what the pull request checkout holds
    env = {**os.environ, "BASE_REF": "main", "RUNNER_TEMP": str(tmp_path),
           "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}
    proc = subprocess.run(["bash", "-e", "-c", step], cwd=repo, env=env, capture_output=True, text=True)
    assert "head script" not in proc.stdout
    if on_base:
        assert (proc.returncode, proc.stdout) == (0, "base script\n")
    else:
        assert proc.returncode == 1
        assert "no CLA check script" in (tmp_path / "summary.md").read_text()
