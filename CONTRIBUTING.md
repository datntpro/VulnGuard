# Contributing to VulnGuard

Thank you for contributing. _(Tiếng Việt: mọi đóng góp từ bên ngoài cần ký CLA trước khi
được merge — xem mục "Sign the CLA".)_

## Setup

See the [README](README.md) for installation and
[`docs/NATIVE_INSTALL.md`](docs/NATIVE_INSTALL.md) for running without Docker.

## Tests

- Put new tests in new files under `tests/` rather than extending existing ones. This
  keeps parallel pull requests from conflicting.
- Run the tests you touched while working, and the full `pytest` suite before opening a
  pull request.
- Add your line to [`CHANGELOG.md`](CHANGELOG.md) under "Unreleased".

## Security issues

Do **not** open a public issue or pull request for a vulnerability. Email
**hi@datnt.work**. If the repository's Security tab offers "Report a vulnerability", you
can use that private advisory form instead.

## Sign the CLA

VulnGuard is dual-licensed (see [`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md)), so
every outside contributor signs a Contributor License Agreement before a pull request is
merged. It is a license grant, not a copyright assignment: you keep the rights to your
work.

| Agreement | Version | SHA-256 of the text |
|---|---|---|
| [`CLA-INDIVIDUAL.md`](CLA-INDIVIDUAL.md) | v1.0 | `d9bcbd154d557d579961617123189c08093fc0880360e746e9c60c02f6ba4a28` |
| [`CLA-ENTITY.md`](CLA-ENTITY.md) | v1.0 | `cc89b12aabe2a59e93456b4bcb4bed39174f6a1b578d35e06a969a455b3eb54b` |

The hash is taken over the file as stored in git (LF line endings):

```bash
git show origin/main:CLA-INDIVIDUAL.md | shasum -a 256
```

Any change to an agreement text gets a new version number and a new hash.

### Individual

1. Open a **separate pull request** that changes only `.github/cla/signatories.json` and
   adds exactly one entry for yourself to the `"signatories"` list:

   ```json
   {
     "login": "your-github-login",
     "id": 1234567,
     "type": "individual",
     "cla_version": "v1.0",
     "cla_sha256": "d9bcbd154d557d579961617123189c08093fc0880360e746e9c60c02f6ba4a28",
     "date": "YYYY-MM-DD"
   }
   ```

   `id` is your numeric GitHub user id (`https://api.github.com/users/<login>`).
2. Put this exact sentence in the pull request description:

   > I have read and agree to the VulnGuard Individual CLA v1.0

Record the login and numeric id only. **Do not add an email address** or other personal
data to the file.

### Entity

If your employer or another entity owns your contributions, an authorized representative
fills in and signs [`CLA-ENTITY.md`](CLA-ENTITY.md) and emails it to **hi@datnt.work**.
The maintainer then adds the GitHub logins listed in Schedule A. The entity's CLA manager
keeps that list up to date.

### Commits by bots and AI tools

Commits made by bots or AI tools in your pull request (for example, co-authored or
authored by an AI assistant) count as yours: the CLA you signed covers them.

### The automated check

The `CLA` check runs on every pull request. It reads the check script and
[`.github/cla/signatories.json`](.github/cla/signatories.json) from the **base branch**, so
an entry counts only after it has been merged. A signing pull request (above) is the one
exception: its new entry counts for that pull request. A pull request that changes only the
signatories file must be a valid signing pull request, unless the maintainer opens it.

To pass:

- The pull request author, and every commit's author and committer, have signed the current
  CLA version or are on the allowlist in that file. Login and numeric id must both match.
- Every commit's author and committer email is linked to a GitHub account. The exception is
  `noreply@anthropic.com`, whose commits are treated as the submitter's. Any other AI tool or
  bot account must be signed or allowlisted. `Co-authored-by` trailers are not checked.
- Commits made on github.com have the committer `web-flow`, which is accepted as committer
  only.

The check also fails if the pull request has more than 250 commits (the GitHub API lists no
more), or if its head changes during a run (the newer run decides). The reason is shown in
the job summary. After signing in a separate pull request, re-run the check on your other
pull request once the signing one is merged.

Known limitation: the check runs on the `pull_request` event with a read-only token, so a
pull request can edit the check's own workflow. Only the maintainer merges, and changes
under `.github/`, to `CLA-*.md` or to this file need the maintainer's review.
