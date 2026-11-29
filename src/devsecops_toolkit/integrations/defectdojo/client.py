from __future__ import annotations

import json
import mimetypes
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


@dataclass
class DefectDojoError(Exception):
    kind: str
    message: str
    status: int | None = None
    body: str | None = None

    def __str__(self) -> str:
        base = f"{self.kind}: {self.message}"
        if self.status is not None:
            base += f" (HTTP {self.status})"
        return base


class _RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class DefectDojoClient:
    def __init__(self, base_url: str, token: str, *, timeout: int = 60):
        address = urlsplit(base_url)
        local_http = address.scheme == "http" and address.hostname in {"127.0.0.1", "localhost", "::1"}
        if not address.hostname or (address.scheme != "https" and not local_http):
            raise ValueError("DefectDojo requires HTTPS or a loopback HTTP address")
        self.opener = build_opener(_RejectRedirect())
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def import_scan(self, *, file_path: Path, fields: dict[str, Any]) -> dict[str, Any]:
        return self._multipart("/api/v2/import-scan/", file_path, fields)

    def reimport_scan(self, *, file_path: Path, fields: dict[str, Any]) -> dict[str, Any]:
        return self._multipart("/api/v2/reimport-scan/", file_path, fields)

    def get_test(self, test_id: int) -> dict[str, Any]:
        return self._json("GET", f"/api/v2/tests/{test_id}/")

    def count_findings(self, test_id: int) -> int:
        data = self._json("GET", f"/api/v2/findings/?test={test_id}&limit=1")
        return int(data.get("count") or 0)

    def _json(self, method: str, path: str, payload: dict | None = None) -> dict[str, Any]:
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        request = Request(
            self.base_url + path,
            data=body,
            method=method,
            headers={
                "Authorization": f"Token {self.token}",
                "Accept": "application/json",
                **({"Content-Type": "application/json"} if body is not None else {}),
            },
        )
        return self._send(request)

    def _multipart(self, path: str, file_path: Path, fields: dict[str, Any]) -> dict[str, Any]:
        boundary = f"----toolkit{uuid.uuid4().hex}"
        chunks: list[bytes] = []
        for key, value in fields.items():
            if value is None:
                continue
            chunks.append(f"--{boundary}\r\n".encode())
            chunks.append(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode())
            chunks.append(f"{value}\r\n".encode())
        content_type = mimetypes.guess_type(str(file_path))[0] or "application/json"
        file_bytes = file_path.read_bytes()
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(
            (
                f'Content-Disposition: form-data; name="file"; filename="{file_path.name}"\r\n'
                f"Content-Type: {content_type}\r\n\r\n"
            ).encode()
        )
        chunks.append(file_bytes)
        chunks.append(b"\r\n")
        chunks.append(f"--{boundary}--\r\n".encode())
        request = Request(
            self.base_url + path,
            data=b"".join(chunks),
            method="POST",
            headers={
                "Authorization": f"Token {self.token}",
                "Accept": "application/json",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
        )
        return self._send(request)

    def _send(self, request: Request) -> dict[str, Any]:
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
                if not raw.strip():
                    return {}
                data = json.loads(raw)
                return data if isinstance(data, dict) else {"data": data}
        except HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            kind = "http_error"
            if exc.code in {401, 403}:
                kind = "auth_error"
            elif exc.code == 400:
                kind = "rejected_report"
            raise DefectDojoError(kind=kind, message="DefectDojo request failed", status=exc.code, body=body) from exc
        except URLError as exc:
            raise DefectDojoError(kind="unavailable", message=str(exc.reason)) from exc
        except json.JSONDecodeError as exc:
            raise DefectDojoError(kind="rejected_report", message=f"invalid JSON response: {exc}") from exc
