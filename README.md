<p align="center">
  <img src="docs/assets/unravel-sbom-mark.svg" alt="unravel-sbom logo" width="96" />
</p>

<h1 align="center">unravel-sbom</h1>

<p align="center"><strong>SBOMs for polyglot projects. One command.</strong></p>

<p align="center">SPDX 3.0.1 + CycloneDX 1.6 · local-first · pre-1.0</p>

<p align="center">
  <a href="https://www.python.org/downloads/"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue?style=flat-square" /></a>
  <a href="https://github.com/daneb255/unravel-sbom/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/daneb255/unravel-sbom/ci.yml?style=flat-square&branch=main" /></a>
  <a href="https://spdx.github.io/spdx-spec/v3.0.1/"><img alt="SPDX 3.0.1" src="https://img.shields.io/badge/SPDX-3.0.1-green?style=flat-square" /></a>
  <a href="https://cyclonedx.org/docs/1.6/"><img alt="CycloneDX 1.6" src="https://img.shields.io/badge/CycloneDX-1.6-orange?style=flat-square" /></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-yellow?style=flat-square" /></a>
</p>

<p align="center">
  <img src="docs/unravel-sbom.gif" alt="unravel-sbom terminal demo" width="900" />
</p>

---

### Installation

```bash
# Current source
git clone https://github.com/daneb255/unravel-sbom.git
cd unravel-sbom
pip install -e .

# Docker
docker build -t unravel-sbom .
docker run --rm -v "$(pwd):/scan" unravel-sbom scan .
```

Python 3.11+ is required. PyPI currently serves **0.1.0**; use source or Docker for the current **0.4.0** codebase.

### Quick start

```bash
# SPDX 3.0.1 (default)
unravel-sbom scan .

# SPDX + CycloneDX
unravel-sbom scan . -f both

# Scan and upload CycloneDX to Dependency-Track
unravel-sbom scan . -f cyclonedx \
  --dtrack-url https://dtrack.example.com \
  --dtrack-key "$DTRACK_API_KEY" \
  --dtrack-project my-app \
  --dtrack-version 1.4.2
```

Commands: `scan` · `check` · `upload` · `dtrack lookup`.

### CI evidence

For a compatible CRA ingest API (`POST /api/v1/ci/ingest`):

```bash
# Reads $CRA_API_KEY
unravel-sbom check . \
  --cra-url https://cra.example.com \
  --cra-version 1.4.2
```

Runs trivy and cppcheck when available, plus opengrep with `--opengrep-config`. Missing tools are skipped; failed tools and incomplete SBOMs are never uploaded as clean results.

### Ecosystems

| Ecosystem | Source files |
| --- | --- |
| npm | `package.json`, `package-lock.json` |
| Python | `requirements.txt`, `pyproject.toml`, `poetry.lock` |
| Go | `go.mod` |
| Rust | `Cargo.toml`, `Cargo.lock` |
| Java / Kotlin | `pom.xml`, Gradle build files, `gradle.lockfile` |
| Ruby | `Gemfile`, `Gemfile.lock` |
| .NET | Project files, `packages.config`, `packages.lock.json` |
| C / C++ | `conanfile.*`, `CMakeLists.txt`, Makefiles |
| ROS / ROS2 | `package.xml`, `CMakeLists.txt` |

### Output & limits

- **SPDX 3.0.1 JSON-LD** — PURLs, licenses and dependency relationships with BSI logical-component mapping; set `--creator-email` or `--creator-url` for creator identity.
- **CycloneDX 1.6 JSON** — for Dependency-Track, Grype, FOSSA, sw360 and Syft.
- **Source manifests only** — no installed-environment or binary-artifact analysis.
- **Go** — selected-version resolution currently uses `go.mod`; `go.sum` support is pending.
- **No invented data** — unknown versions stay unknown; CVE/VEX findings stay in your scanner or platform.
- **Secrets** — use HTTPS and environment variables for API keys.

### Docs

[Full documentation](https://daneb255.github.io/unravel-sbom/) · [CLI reference](docs/cli-reference.md) · [Output formats](docs/output-formats.md) · [Architecture](docs/architecture.md) · [Testing](docs/testing.md) · [Roadmap](docs/roadmap.md)

### Development

```bash
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
mypy src
pytest tests/ --cov=src --cov-report=term-missing
coverage report --fail-under=80
bandit -r src/
pip-audit .
```

### Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). New ecosystem? Add a scanner, fixtures and tests. Bug reports and false positives are welcome in [Issues](https://github.com/daneb255/unravel-sbom/issues).

### License

[MIT](LICENSE) © 2024 Daniel Bitzer. Inspired by [unblob](https://github.com/onekey-sec/unblob) (MIT).
