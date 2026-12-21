# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-21

### Added

- `unravel-sbom check --part NAME`: reports to the platform as one part of the product, so several jobs or repositories for one release no longer overwrite each other.
- `unravel-sbom check --image REF`: trivy scans a built container image (vulnerabilities and a CycloneDX SBOM of its packages). Each image is its own part.
- `unravel-sbom check`: trivy also checks Dockerfiles and compose files for misconfigurations (reported as `sast`).

### Changed

- Python 3.10 (EOL) is no longer supported; the package requires Python 3.11+ and CI/release tests cover 3.11–3.15.
- Updated `click` to 8.5.1, removed the no-longer-needed `tomli` dependency, and modernized package license metadata.
- Updated GitHub Actions, strengthened release gates, made security scans run to completion, and synchronized the documentation with the actual CLI and project configuration.

### Fixed

- `check` no longer uploads an incomplete source SBOM after parser errors; malformed SARIF and CRA responses are handled as errors instead of crashing.
- Ambiguous source/image part collisions are rejected, and long image references no longer collapse to the same truncated part name.
- Requirements option lines such as `-e .` no longer become phantom packages; Gradle and NuGet lockfiles take priority over conflicting manifest versions.
- Removed the production `assert` that made the scheduled Bandit security workflow fail and skipped pip-audit.
- Unknown package versions are no longer fabricated from file timestamps or emitted as `@unknown`; SPDX uses `NOASSERTION`, while CycloneDX omits the optional version and PURL version.

## [0.3.0] - 2026-10-14

### Added

- npm: the SHA-512 (or SHA-384/256) from the lockfile `integrity` field is written as `hashes` (CycloneDX) and `verifiedUsing` (SPDX 3). SHA-1 is skipped.
- `unravel-sbom check`: a scanner run with rule timeouts or `executionSuccessful=false` is an error and is not uploaded.
- `unravel-sbom check`: writes the SBOM, runs trivy, opengrep and cppcheck when installed, and uploads the results to a CRA platform in one step. A failed tool is never uploaded as "no findings".

### Fixed

- purl of scoped npm packages dropped the `@` (`pkg:npm/types/node`). It is now `pkg:npm/%40types/node` as the purl spec requires.

## [0.2.0] - 2026-08-25

### Added

- **SPDX 3.0.1 (JSON-LD)** output with BSI Technical Guideline TR-03183-2 logical-component mapping (Cyber Resilience Act SBOM requirements).
- **6 New Package Manager Ecosystems**:
  - **Go modules** (`go.mod`, `go.sum`) with `pkg:golang` PURLs.
  - **Cargo / Rust** (`Cargo.toml`, `Cargo.lock`) with `pkg:cargo` PURLs and `depends_on` graph extraction.
  - **Maven / Java** (`pom.xml`) with safe XML parsing, XML namespace stripping, and property interpolation.
  - **Gradle / Kotlin** (`build.gradle`, `build.gradle.kts`, `gradle.lockfile`) with Groovy & Kotlin DSL parsing.
  - **RubyGems / Ruby** (`Gemfile`, `Gemfile.lock`) with `specs` dependency tree resolution.
  - **NuGet / .NET** (`*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config`, `packages.lock.json`).
- `--creator-email` and `--creator-url` CLI options (and `UNRAVEL_CREATOR_EMAIL`, `UNRAVEL_CREATOR_URL` environment variables) to configure creator identity.
- Multi-stage `Dockerfile` and `.dockerignore` for running `unravel-sbom` in containers.
- Dependency graph parsing: `depends_on` relationships extracted in `PoetryLockScanner`, `PackageLockScanner`, `CargoLockScanner`, `GemfileLockScanner`, and `NuGetScanner` to build `dependsOn` graph edges in SPDX 3.0.1.
- Comprehensive FAQ section and search engine optimizations in `README.md`.

### Changed

- Migrated default SPDX output format from SPDX 2.3 JSON to SPDX 3.0.1 JSON-LD.
- Upgraded library dependencies (`click==8.4.2`, `defusedxml==0.7.1`, `toml==0.10.2`, `tomli==2.4.1`, `packageurl-python==0.17.6`).
- Updated version metadata to `0.2.0` across the project.

## [0.1.0] - 2026-05-15

### Added

- `scan` command: walk a project directory and generate an SBOM in SPDX v2.3 or CycloneDX 1.6 format
- `upload` command: upload an existing SBOM file to a Dependency-Track instance
- `dtrack` command group with `lookup` subcommand for querying Dependency-Track project metadata
- Ecosystem scanners: Python/PyPI, npm, CMake, Conan, Makefile, ROS
- SPDX v2.3 reporter (JSON output)
- CycloneDX 1.6 reporter (JSON output)
- Dependency-Track upload integration
- Progress indicator and verbose/debug logging via `--verbose` flag
- MkDocs Material documentation site with GitHub Pages deployment
- CI/CD pipeline (lint, type-check, tests, security scan, publish to PyPI)
