"""Where GitHub data comes from: the live REST API, a recording of it, or a replay file.

Every read goes through :class:`Source.get`, which returns a :class:`Response`
instead of raising on HTTP errors. A 403 or 404 is data here: it tells the
analyzer that a setting "cannot be read", which is reported as such rather
than guessed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

USER_AGENT = "whocanpublish (+https://github.com/Prime-agentai/whocanpublish)"


class SourceError(RuntimeError):
    """The data source itself failed (network down, bad replay file), not a 4xx."""


@dataclass(frozen=True)
class Response:
    status: int
    body: Any  # parsed JSON, raw text for ``raw=True`` reads, or None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class Source(Protocol):
    def get(self, path: str, *, raw: bool = False) -> Response: ...


def _token_from_env() -> str | None:
    for name in ("WHOCANPUBLISH_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    gh = shutil.which("gh")
    if gh is None:
        return None
    try:
        out = subprocess.run(
            [gh, "auth", "token"], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    token = out.stdout.strip()
    return token if out.returncode == 0 and token else None


class HttpSource:
    """Read-only GitHub REST client (GET only; no write call exists in this package)."""

    def __init__(self, token: str | None = None, api_url: str | None = None, timeout: float = 30.0):
        self.token = token if token is not None else _token_from_env()
        base = api_url or os.environ.get("GITHUB_API_URL") or "https://api.github.com"
        self.api_url = base.rstrip("/")
        self.timeout = timeout

    def get(self, path: str, *, raw: bool = False) -> Response:
        url = f"{self.api_url}/{path.lstrip('/')}"
        headers = {
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
            "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                status = int(resp.status)
                data = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as err:
            status = int(err.code)
            data = err.read().decode("utf-8", errors="replace")
            if status == 403 and "rate limit" in data.lower():
                raise SourceError(
                    "GitHub API rate limit hit; set GH_TOKEN (or log in with `gh`) and retry"
                ) from err
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            raise SourceError(f"cannot reach {self.api_url}: {err}") from err
        if raw and 200 <= status < 300:
            return Response(status, data)
        if not data:
            return Response(status, None)
        try:
            return Response(status, json.loads(data))
        except json.JSONDecodeError:
            return Response(status, data)


class RecordingSource:
    """Wraps another source and keeps every response so it can be saved as a replay file."""

    def __init__(self, inner: Source):
        self.inner = inner
        self.recorded: dict[str, dict[str, Any]] = {}

    def get(self, path: str, *, raw: bool = False) -> Response:
        resp = self.inner.get(path, raw=raw)
        self.recorded[_key(path, raw)] = {"status": resp.status, "body": resp.body}
        return resp

    def save(self, file: Path) -> None:
        file.write_text(json.dumps(self.recorded, indent=1, sort_keys=True) + "\n", encoding="utf-8")


class ReplaySource:
    """Answers from a JSON file of ``{"GET <path>": {"status": int, "body": ...}}``.

    A path that is not in the file answers 404, so a hand-written fixture only
    needs the endpoints that exist.
    """

    def __init__(self, file: Path):
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as err:
            raise SourceError(f"cannot read replay file {file}: {err}") from err
        if not isinstance(data, dict):
            raise SourceError(f"replay file {file} must hold a JSON object")
        self.data: dict[str, Any] = data
        self.misses: list[str] = []

    @classmethod
    def from_data(cls, data: dict[str, Any]) -> "ReplaySource":
        self = cls.__new__(cls)
        self.data = data
        self.misses = []
        return self

    def get(self, path: str, *, raw: bool = False) -> Response:
        entry = self.data.get(_key(path, raw))
        if entry is None:
            self.misses.append(path)
            return Response(404, {"message": "Not Found (not in replay file)"})
        return Response(int(entry.get("status", 200)), entry.get("body"))


def _key(path: str, raw: bool) -> str:
    return f"{'RAW' if raw else 'GET'} {path.lstrip('/')}"
