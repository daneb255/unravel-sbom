# Roadmap

## v0.2 — Ecosystem coverage

- [x] **CMake** — shipped in v0.1
- [x] **Go modules** — `go.mod` / `go.sum`
- [x] **Cargo (Rust)** — `Cargo.toml` / `Cargo.lock`
- [x] **Maven (Java)** — `pom.xml`
- [x] **Gradle** — `build.gradle` / `build.gradle.kts`
- [x] **RubyGems** — `Gemfile` / `Gemfile.lock`
- [x] **NuGet (.NET)** — `*.csproj` / `packages.config` / `packages.lock.json`

## v0.3 — Richer metadata & CI evidence

- [x] **npm lockfile integrity hashes** — SHA-512/384/256 in CycloneDX and SPDX, shipped in v0.3
- [x] **CRA `check` command** — SBOM and scanner evidence upload, shipped in v0.3
- [ ] **License resolution via PyPI / npm registry APIs** (opt-in, `--resolve-licenses`)
- [ ] **Hash population for additional ecosystems** — deterministic artifact checksums beyond npm
- [ ] **CPE generation** alongside PURLs for NVD lookups
- [ ] **Supplier inference** from registry metadata

## v0.4 — Integration & output formats

- [x] **CycloneDX 1.6 output** — shipped in v0.1
- [x] **Dependency-Track upload** — shipped in v0.1
- [ ] **SPDX tag-value (`.spdx`) format** output
- [ ] **GitHub Actions / GitLab CI official action**
- [ ] **Pre-commit hook** support

## v0.5 — Analysis

- [ ] **Vulnerability overlay** — cross-reference packages against OSV and NVD
- [ ] **License policy enforcement** — fail the scan if disallowed licenses are detected
- [ ] **Diff mode** — compare two SBOMs and report added/removed/changed components
- [ ] **SBOM merging** — combine multiple SBOMs from sub-projects into one document

## Long-term

- [ ] **Plugin system** — third-party scanners installable as Python packages
- [ ] **Language server protocol (LSP) integration** — inline SBOM hints in editors
- [ ] **Firmware / container layer scanning** — deeper unblob-style extraction
