# Testing & CI

## Running tests locally

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

### With coverage

```bash
pytest tests/ -v --cov=src --cov-report=term-missing
coverage report --fail-under=80
```

### Full local check (identical to CI)

```bash
ruff check src tests
ruff format --check src tests
mypy src
pytest tests/ -v --cov=src --cov-report=term-missing
coverage report --fail-under=80
bandit -r src/
pip-audit .
```

---

## Test coverage

The suite covers every scanner, the walker, both reporters, Dependency-Track and CRA clients, and the `check` command. Regression tests include malformed manifests and SARIF, incomplete source scans, lockfile priority, scanner failures, invalid platform responses, and part collisions. The authoritative count and coverage percentage are the live pytest/coverage output, not a hard-coded number in this document.

---

## GitHub Actions workflows

| File | Triggers | Purpose |
| --- | --- | --- |
| `ci.yml` | push / PR → `main` | Lint, type-check, test across Python 3.11–3.15, enforce 80% coverage |
| `security.yml` | push / PR / weekly cron | Bandit static analysis + pip-audit dependency scan; both run and the job fails on findings |
| `publish.yml` | GitHub Release published | Full 5-stage publish pipeline with the same quality gates as CI |
| `docs.yml` | push → `main` / manual | Strict MkDocs build and GitHub Pages deployment |

### Publish pipeline

```
Release published
      │
      ▼
 1. test          lint, format, mypy and pytest on 3.11–3.15  (all must pass)
      │
      ▼
 2. build         python -m build → sdist + wheel, twine check
      │
      ▼
 3. publish-testpypi   → https://test.pypi.org/p/unravel-sbom
      │
      ▼
 4. smoke-test    installs from TestPyPI, runs unravel-sbom --version
                  + scans a minimal package.json, asserts CycloneDX output
      │
      ▼
 5. publish-pypi  → https://pypi.org/p/unravel-sbom  (OIDC trusted publishing)
```

### PyPI trusted publishing setup (no API token required)

This project uses [OIDC trusted publishing](https://docs.pypi.org/trusted-publishers/) — no `PYPI_API_TOKEN` secret needed.

1. Go to **[pypi.org/manage/account/publishing](https://pypi.org/manage/account/publishing/)** (and the same on [test.pypi.org](https://test.pypi.org/manage/account/publishing/)).
2. Add a trusted publisher:
    - **PyPI project name:** `unravel-sbom`
    - **Owner:** `<your-github-username>`
    - **Repository:** `unravel-sbom`
    - **Workflow filename:** `publish.yml`
    - **Environment name:** `pypi` (or `testpypi`)
3. Create matching **Environments** in the GitHub repo settings (`pypi`, `testpypi`).
4. Publish a GitHub Release — the workflow fires automatically.
