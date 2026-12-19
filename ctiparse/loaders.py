"""Load report text from a URL, PDF, HTML, Markdown or plain-text file."""

from __future__ import annotations

import io
import re
from pathlib import Path

import requests

MAX_BYTES = 25 * 1024 * 1024  # refuse reports larger than 25 MB


def _html_to_text(html: str) -> str:
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "nav", "footer", "header", "aside", "noscript"]):
        tag.decompose()
    text = soup.get_text("\n")
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def _pdf_to_text(data: bytes) -> str:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    return "\n\n".join((page.extract_text() or "") for page in reader.pages)


def load(source: str, timeout: int = 30) -> tuple[str, str]:
    """Return (text, source_label)."""
    if re.match(r"^https?://", source, re.I):
        resp = requests.get(
            source,
            timeout=timeout,
            stream=True,
            headers={"User-Agent": "ctiparse/0.1 (+github.com/saijoshnav/cti-report-parser)"},
        )
        resp.raise_for_status()
        if int(resp.headers.get("content-length") or 0) > MAX_BYTES:
            raise ValueError(f"report is larger than {MAX_BYTES // 2**20} MB")
        body = bytearray()
        for chunk in resp.iter_content(64 * 1024):
            body += chunk
            if len(body) > MAX_BYTES:
                raise ValueError(f"report is larger than {MAX_BYTES // 2**20} MB")
        ctype = resp.headers.get("content-type", "")
        if "pdf" in ctype or source.lower().endswith(".pdf"):
            return _pdf_to_text(bytes(body)), source
        return _html_to_text(body.decode(resp.encoding or "utf-8", errors="replace")), source

    path = Path(source)
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"report is larger than {MAX_BYTES // 2**20} MB")
    if path.suffix.lower() == ".pdf":
        return _pdf_to_text(path.read_bytes()), path.name
    raw = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() in (".html", ".htm"):
        return _html_to_text(raw), path.name
    return raw, path.name
