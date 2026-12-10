---
name: release
description: Prepare and perform a release of this repository to PyPI - version bump, changelog, checks, tag, GitHub release. Use for "release this", "cut a new version", "publish version X".
---

<!-- Distributed unchanged to all pySigma ecosystem repos from SigmaHQ/pySigma-meta
     (config/templates/claude/skills/release/SKILL.md). Change it there, not here. -->

# Release this repository

Repo-local `AGENTS.md`/`README.md` take precedence where they differ from this skill.

## How releases work (baseline)

The workflow `.github/workflows/release.yml` is staged:

1. Job `build` verifies that the package version equals the tag (without `v`), tests and builds.
2. Pushing a tag `v<version>` runs `publish-testpypi` (TestPyPI, environment `testpypi`).
3. Publishing a GitHub release for that tag runs `publish-pypi` (PyPI, environment `pypi`).

So the version must be committed on the default branch **before** the tag exists, and the tag
always has the form `v<MAJOR>.<MINOR>.<PATCH>`.

## Safety rules

Tag pushes and GitHub releases are public and irreversible (PyPI versions cannot be reused).
Never push a branch, tag or release without explicit confirmation of the user **for that step**;
approval of one step does not carry over to the next. Without it, stop after the local commit and
print the remaining commands. Release only from the up-to-date default branch, and never with an
unmerged version-bump PR.

## Steps

1. **Verify state.** Clean working tree, default branch, `git pull --ff-only`, CI on the
   default branch green (`gh api repos/<owner>/<repo>/commits/<sha>/check-runs`). Otherwise stop
   and report.
2. **Determine the release type.** Last tag: `git describe --tags --abbrev=0`; changes since:
   `git log <tag>..HEAD --oneline` and the merged PRs. Propose SemVer (a scheme documented in
   the repo wins):
   - patch: fixes, dependency bumps, docs
   - minor: new features, new supported rules/fields/mappings, new Python version
   - major: breaking API/output changes, dropped Python or pySigma major
   Backends: different generated queries are at least minor, mention them in the notes. Let the
   user confirm the version. No changes since the last tag: do not release.
3. **Check dependencies** in `pyproject.toml`:
   - the pySigma constraint is intended; a release never widens or narrows it as a side effect,
   - no path/git/pre-release dependencies,
   - if this repo builds on another ecosystem package (e.g. golangexpr on the Elasticsearch
     backend, the CrowdStrike pipeline on the CrowdStrike backend), that package is already
     released and the constraint admits it. Otherwise release that one first and say so.
4. **Branch and version bump.** Branch `release-<version>` with dots as dashes (e.g.
   `release-1-4-0`). Set the version where the repo keeps it: `poetry version <version>` for
   `[tool.poetry]`, otherwise edit `[project] version`. If it also appears in code or docs
   (`__version__`, `conf.py`), update it; grep for the old version. Touch lock files only if the
   repo commits one and dependencies change.
5. **Notes.** If the repo has a `CHANGELOG*`, add the section in its format. The GitHub release
   body always gets notes in this structure (omit empty sections):

   ```markdown
   ## What's Changed

   ### Breaking Changes
   - Description (#N)

   ### New Features
   - Description (#N)

   ### Bug Fixes
   - Description (#N)

   ### Other Changes
   - Description (#N)

   **Full Changelog**: https://github.com/<owner>/<repo>/compare/<old_tag>...v<version>
   ```

   One concise line per change, linked to its PR; mention `Fixes #N` where a PR closes an issue.
   Source: PR titles and descriptions (`gh pr list --state merged --base <default> --search
   "merged:>=<YYYY-MM-DD>" --json number,title,body,labels --limit 200`). Show the draft to the
   user for review and amendment.
6. **Validate locally** with the repo's own steps (`AGENTS.md`, else `test.yml` and the `build` job
   of `release.yml`): install, formatter check, full tests, then `poetry build` and
   `twine check dist/*`. Check that the artifact version matches. Delete `dist/` afterwards.
7. **Commit** `Release <version>` and stop if the user did not ask to push. On request: push
   the branch and open **one** PR (use the repo's PR template). The user merges after green CI.
8. **Tag (after the bump is merged).** `git checkout <default> && git pull --ff-only`, confirm
   the package version equals the release version, then, with confirmation:
   `git tag -a v<version> -m "v<version>" && git push origin v<version>`.
   Watch the run `Release to PyPI` (`build`, then `publish-testpypi`); verify on test.pypi.org
   and optionally in a fresh venv:
   `pip install -i https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple <pkg>==<version>`.
9. **GitHub release (publishes to PyPI).** With separate confirmation. PR titles and
   descriptions contain quotes, backticks and `$`; never put the notes or text built from them on
   a shell command line, not even in double quotes (the shell would interpret backticks, `$(...)`
   and `$VAR`). Write the approved notes to a temporary file outside the repo with a file-write
   tool (not `echo`, `printf` or a heredoc), then:
   `gh release create v<version> --verify-tag --title v<version> --notes-file <file>`
   (`--prerelease` for pre-releases) and delete the file. Watch `publish-pypi`, then verify on
   pypi.org and with `pip install <pkg>==<version>` in a fresh venv.
10. **Afterwards.** Report links (tag, release, PyPI). Name follow-ups in dependent repos
    (constraint bump, their release, plugin lists) but do not do them unasked.

If a release job fails: never move or re-push a tag blindly. A failure before the PyPI upload
(version check, tests) is fixed on the default branch; the tag is then deleted remotely and
recreated on the fixed commit, only with confirmation. A version that exists on PyPI is final:
publish a new patch version.

## Variants to check, not assume

- Version location: `[tool.poetry]` vs `[project]` (PEP 621). `poetry version` only handles the first.
- Other tooling (ruff, Task, uv) or a different `release.yml`: read the repo's workflow and
  `AGENTS.md`, adapt the commands and say what differed.
- No staged `release.yml` or missing trusted-publishing environments (`testpypi`, `pypi`, and the
  publisher entries on test.pypi.org / pypi.org): report it and do not publish manually. The
  baseline lives in SigmaHQ/pySigma-meta (`config/templates/github/workflows/release.yml`).
- Releasing several repos together: the order matters (core, plugins, sigma-cli); see
  `release-order` in SigmaHQ/pySigma-meta.
