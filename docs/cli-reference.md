# CLI Reference

> [!NOTE]
> This reference tracks source version **0.4.0**. PyPI currently serves **0.1.0**; check your installed version with `unravel-sbom --version`.

`unravel-sbom` uses a sub-command structure:

```
unravel-sbom scan     — scan a directory and write an SBOM
unravel-sbom check    — collect and upload SBOM/scanner evidence to a CRA platform
unravel-sbom upload   — upload an existing CycloneDX BOM to Dependency-Track
unravel-sbom dtrack   — Dependency-Track project management utilities
```

---

## `unravel-sbom check`

```
Usage: unravel-sbom check [OPTIONS] SOURCE
```

Scan **SOURCE**, write a CycloneDX 1.6 SBOM, run installed evidence tools, and upload the results to a CRA platform (`POST /api/v1/ci/ingest`). Dependency-Track options are the same as for `scan`.

### Options

| Option | Default | Description |
| --- | --- | --- |
| `--cra-url URL` | `$CRA_URL` | CRA platform base URL; required unless `--dry-run` is used. |
| `--cra-key KEY` | `$CRA_API_KEY` | CRA API key; required unless `--dry-run` is used. |
| `--cra-version TEXT` | `$CRA_VERSION` | Release version in the platform; required unless `--dry-run` is used. |
| `--output-dir DIRECTORY` | `unravel-check` | Directory for the SBOM and scanner reports. |
| `--skip [trivy\|opengrep\|cppcheck]` | — | Skip a tool; repeatable. |
| `--opengrep-config PATH` | — | Opengrep rules file or directory; without it opengrep is skipped. |
| `--part NAME` | whole product | Product part for this source tree; letters, digits, `.`, `_`, `-`, at most 50 characters. Available in 0.4.0. |
| `--image REF` | — | Additionally scan a container image with trivy; repeatable and reported as a separate part. Available in 0.4.0. |
| `--dry-run` | off | Run everything but upload nothing. |
| `--fail-on-findings` | off | Exit 1 when the platform reports findings. |
| `-v, --verbose` | off | Enable debug logging. |

Trivy Dockerfile and compose misconfiguration scans are also included in **0.4.0** and reported as `sast`.

Missing tools are skipped. Failed tools, invalid SARIF, and malformed platform responses are never treated as clean results. If source files cannot be parsed, the incomplete source SBOM is written for debugging but not uploaded.

Exit codes: **0** success; **1** upload/protocol failure or findings with `--fail-on-findings`; **2** invalid CLI usage, ambiguous part collision, incomplete source scan, or failed evidence tool. If several apply, **2 takes precedence over 1**.

---

## `unravel-sbom scan`

```
Usage: unravel-sbom scan [OPTIONS] SOURCE
```

Scan **SOURCE** directory and write an SBOM — optionally upload to Dependency-Track.

### Options

| Option | Default | Description |
| --- | --- | --- |
| `-o, --output FILE` | `<dir>.spdx.json` or `<dir>.cdx.json` | Output file path. Ignored when `--format=both`. |
| `-f, --format [spdx\|cyclonedx\|both]` | `spdx` | Output format. |
| `--name TEXT` | `SBOM-<dir>` | Document/BOM name. |
| `--max-depth INTEGER` | unlimited | Maximum directory recursion depth. |
| `--creator-email EMAIL` | `$UNRAVEL_CREATOR_EMAIL` | Email identifying the SBOM creator (BSI TR-03183-2). |
| `--creator-url URL` | `$UNRAVEL_CREATOR_URL` | URL identifying the SBOM creator. |
| `--dtrack-url URL` | `$DTRACK_URL` | Dependency-Track base URL. |
| `--dtrack-key KEY` | `$DTRACK_API_KEY` | Dependency-Track API key. |
| `--dtrack-project NAME` | directory name | Project name in Dependency-Track. |
| `--dtrack-version TEXT` | `latest` | Project version string. |
| `--dtrack-uuid UUID` | — | Target project by UUID instead of name+version. |
| `--dtrack-autocreate / --no-dtrack-autocreate` | on | Auto-create the project if it doesn't exist. |
| `--dtrack-wait` | off | Poll until Dependency-Track finishes processing. |
| `--dtrack-timeout SECS` | `30` | HTTP timeout for Dependency-Track requests. |
| `-v, --verbose` | off | Enable debug logging. |
| `-h, --help` | — | Show help and exit. |

---

## `unravel-sbom upload`

```
Usage: unravel-sbom upload [OPTIONS] BOM_FILE
```

Upload an existing CycloneDX **BOM_FILE** to Dependency-Track.

### Required options

- `--dtrack-url URL` (or `$DTRACK_URL`)
- `--dtrack-key KEY` (or `$DTRACK_API_KEY`)

### All options

| Option | Default | Description |
| --- | --- | --- |
| `--dtrack-url URL` | `$DTRACK_URL` | Dependency-Track base URL. **(required)** |
| `--dtrack-key KEY` | `$DTRACK_API_KEY` | API key. **(required)** |
| `--dtrack-project NAME` | BOM filename stem | Project name. |
| `--dtrack-version TEXT` | `latest` | Project version. |
| `--dtrack-uuid UUID` | — | Target project by UUID. |
| `--dtrack-autocreate / --no-dtrack-autocreate` | on | Auto-create project. |
| `--dtrack-wait` | off | Poll until processing is complete. |
| `--dtrack-timeout SECS` | `30` | HTTP timeout. |
| `-v, --verbose` | off | Enable debug logging. |

---

## `unravel-sbom dtrack lookup`

```
Usage: unravel-sbom dtrack lookup [OPTIONS] PROJECT_NAME PROJECT_VERSION
```

Look up a project by name and version and print its metadata as JSON.

### Options

| Option | Description |
| --- | --- |
| `--url URL` | Dependency-Track base URL (`$DTRACK_URL`). **(required)** |
| `--key KEY` | API key (`$DTRACK_API_KEY`). **(required)** |
| `-v, --verbose` | Enable debug logging. |
