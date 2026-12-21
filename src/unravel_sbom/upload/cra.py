"""Upload client for the CRA platform ingest API (POST /api/v1/ci/ingest)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

_INGEST = "/api/v1/ci/ingest"


class CraError(RuntimeError):
    """Raised when the platform rejects an upload or cannot be reached."""

    def __init__(self, status: int, detail: str) -> None:
        self.status = status
        self.detail = detail
        super().__init__(f"CRA platform error {status}: {detail}")


def _multipart(field: str, filename: str, content: bytes) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    safe = filename.replace('"', "_").replace("\r", "_").replace("\n", "_")
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{safe}"\r\n'
        "Content-Type: application/json\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    return head + content + tail, f"multipart/form-data; boundary={boundary}"


def _decode_answer(raw: bytes) -> dict[str, Any]:
    try:
        answer = json.loads(raw)
    except ValueError as exc:
        raise CraError(0, "invalid response: not valid JSON") from exc
    if not isinstance(answer, dict):
        raise CraError(0, "invalid response: expected a JSON object")
    if not isinstance(answer.get("ergebnis"), str) or not isinstance(
        answer.get("zusammenfassung"), str
    ):
        raise CraError(0, "invalid response: ergebnis and zusammenfassung are required")
    changes = answer.get("status_aenderungen", [])
    required = {"control_id", "von", "nach"}
    if not isinstance(changes, list) or any(
        not isinstance(change, dict) or not required <= change.keys()
        for change in changes
    ):
        raise CraError(0, "invalid response: malformed status_aenderungen")
    return answer


def ingest(
    base_url: str,
    api_key: str,
    source: str,
    version: str,
    file: Path,
    *,
    commit: str = "",
    pipeline_url: str = "",
    part: str = "",
    timeout: int = 120,
) -> dict[str, Any]:
    """Upload one result file (sbom, secrets, sast or vulnscan) and return the platform's answer.

    part: which part of the product the file is about (backend, frontend, an image ...). Results of
    different parts of the same release do not replace each other; the same part replaces itself."""
    if not base_url.startswith(("http://", "https://")):
        raise CraError(0, f"URL must start with http:// or https://: {base_url!r}")
    params = {
        "quelle": source,
        "version": version,
        "commit": commit,
        "url": pipeline_url,
    }
    if part:
        params["teil"] = part
    query = urllib.parse.urlencode(params)
    try:
        content = file.read_bytes()
    except OSError as exc:
        raise CraError(0, f"cannot read {file}: {exc}") from exc
    body, content_type = _multipart("datei", file.name, content)
    req = urllib.request.Request(  # nosec B310 - scheme checked above
        f"{base_url.rstrip('/')}{_INGEST}?{query}",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": content_type,
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            return _decode_answer(resp.read())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            payload = json.loads(raw)
        except ValueError:
            detail = raw
        else:
            detail = payload.get("detail", raw) if isinstance(payload, dict) else raw
        raise CraError(exc.code, str(detail)) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CraError(0, f"cannot reach {base_url}: {exc}") from exc
