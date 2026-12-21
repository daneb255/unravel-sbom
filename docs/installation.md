# Installation

## Requirements

- Python **3.11** or later
- No Docker, no extra runtimes

## From PyPI

```bash
pip install unravel-sbom
```

## From Source

```bash
git clone https://github.com/daneb255/unravel-sbom.git
cd unravel-sbom
pip install -e .
```

## Development Install

Includes linting, type-checking, and testing tools:

```bash
pip install -e ".[dev]"
```

## Verify

```bash
unravel-sbom --version
```

## Dependencies

| Package | Purpose |
| --- | --- |
| `click == 8.5.1` | CLI framework |
| `packageurl-python == 0.17.6` | PURL generation |
| `defusedxml == 0.7.1` | Safe XML parsing (XXE prevention) |

TOML parsing uses Python's standard-library `tomllib`; no separate TOML package is required.
