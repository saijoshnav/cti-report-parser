"""Deterministic IOC extraction. Regex finds candidates; the LLM never invents indicators.

Handles the defanging styles common in vendor reports and filters the usual false
positives: filenames that look like domains, vendor / reference domains, private IPs
and version strings that look like IPs.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field

_DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)| dot )"
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"

RX = {
    # Brackets are allowed inside (defanged "[.]") and trimmed from the end afterwards.
    "url": re.compile(r"\b(?:h[xt]{2}ps?|ftp)(?:://|\[://\]|\[:\]//)[^\s\"'<>|`]+", re.I),
    "ipv4": re.compile(
        rf"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:{_DOT}(?:25[0-5]|2[0-4]\d|1?\d?\d)){{3}}(?![\d.]|\[\.\]\d)",
        re.I,
    ),
    "domain": re.compile(rf"\b(?:{_LABEL}{_DOT})+[a-z][a-z0-9-]{{1,62}}\b", re.I),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
    "sha1": re.compile(r"\b[a-f0-9]{40}\b", re.I),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "email": re.compile(rf"\b[a-z0-9._%+-]+(?:@|\[@\]|\[at\]){_LABEL}(?:{_DOT}{_LABEL})+\b", re.I),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "attack_technique": re.compile(r"\bT1\d{3}(?:\.\d{3})?\b"),
}

# Extensions that make "loader.dll" or "invoice.pdf" look like domains.
FILE_EXTS = {
    "exe",
    "dll",
    "sys",
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "hta",
    "lnk",
    "scr",
    "msi",
    "jar",
    "py",
    "sh",
    "elf",
    "bin",
    "dat",
    "tmp",
    "log",
    "txt",
    "ini",
    "cfg",
    "json",
    "xml",
    "yml",
    "yaml",
    "html",
    "htm",
    "php",
    "asp",
    "aspx",
    "jsp",
    "doc",
    "docx",
    "docm",
    "xls",
    "xlsx",
    "xlsm",
    "ppt",
    "pptx",
    "pdf",
    "rtf",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "rar",
    "7z",
    "gz",
    "tar",
    "cab",
    "db",
    "sqlite",
    "plist",
}

# Domains that appear in almost every report as references, not as attacker infrastructure.
REFERENCE_DOMAINS = {
    "microsoft.com",
    "windows.com",
    "office.com",
    "live.com",
    "google.com",
    "gstatic.com",
    "github.com",
    "githubusercontent.com",
    "virustotal.com",
    "mitre.org",
    "attack.mitre.org",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "youtube.com",
    "apple.com",
    "amazon.com",
    "amazonaws.com",
    "cloudflare.com",
    "w3.org",
    "schema.org",
    "cisa.gov",
    "nist.gov",
    "example.com",
    "example.org",
    "example.net",
    "wikipedia.org",
    "abuse.ch",
    "shodan.io",
    "censys.io",
    "crt.sh",
    "medium.com",
    "mozilla.org",
}


def refang(s: str) -> str:
    s = re.sub(r"^h[xt]{2}p", "http", s, flags=re.I)
    s = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)| dot ", ".", s, flags=re.I)
    s = s.replace("[://]", "://").replace("[:]//", "://").replace("[:]", ":")
    s = re.sub(r"\[@\]|\[at\]", "@", s, flags=re.I)
    s = s.rstrip(".,;:")
    # Trailing ")" or "]" from surrounding prose or markdown, unless balanced inside the value
    while s and s[-1] in ")]" and s.count(s[-1]) > s.count("(" if s[-1] == ")" else "["):
        s = s[:-1].rstrip(".,;:")
    # Scheme and host are case-insensitive: "HXXPS://Evil[.]COM/x" -> "https://evil.com/x"
    m = re.match(r"^([a-z][a-z0-9+.-]*)://([^/?#]*)(.*)$", s, re.I)
    if m:
        s = f"{m.group(1).lower()}://{m.group(2).lower()}{m.group(3)}"
    return s


def _registered(domain: str) -> str:
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def _is_reference(domain: str, extra: set[str]) -> bool:
    d = domain.lower()
    allow = REFERENCE_DOMAINS | extra
    return d in allow or _registered(d) in allow or any(d.endswith("." + a) for a in allow)


_TEST_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _public_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    # Test suite sets this so fixtures can use RFC 5737 ranges instead of real hosts.
    if os.getenv("CTIPARSE_ALLOW_TEST_NETS") == "1" and any(ip in n for n in _TEST_NETS):
        return True
    return ip.is_global


@dataclass
class Indicator:
    value: str
    type: str
    count: int = 1
    defanged_in_source: bool = False
    contexts: list[str] = field(default_factory=list)  # surrounding text, for the LLM to judge

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "type": self.type,
            "count": self.count,
            "defanged_in_source": self.defanged_in_source,
        }


def _context(text: str, start: int, end: int, width: int = 120) -> str:
    return " ".join(text[max(0, start - width) : end + width].split())


def extract(
    text: str, extra_allowlist: set[str] | None = None, keep_reference_domains: bool = False
) -> list[Indicator]:
    """Return unique indicators in order of first appearance."""
    extra = {d.lower() for d in (extra_allowlist or set())}
    found: dict[tuple[str, str], Indicator] = {}
    # One byte per character of the report: 1 = already claimed by an earlier, longer match.
    # Checking a span is linear in its length, so huge reports stay fast.
    claimed = bytearray(len(text))

    def overlaps(a: int, b: int) -> bool:
        return 1 in claimed[a:b]

    def claim(a: int, b: int) -> None:
        claimed[a:b] = b"\x01" * (b - a)

    def add(kind: str, raw: str, start: int, end: int) -> None:
        val = refang(raw)
        if kind in ("cve", "attack_technique"):
            val = val.upper()
        elif kind != "url":
            val = val.lower()
        key = (kind, val)
        defanged = val != raw.rstrip(".,;:")
        if key in found:
            found[key].count += 1
            if len(found[key].contexts) < 3:
                found[key].contexts.append(_context(text, start, end))
            return
        found[key] = Indicator(
            value=key[1], type=kind, defanged_in_source=defanged, contexts=[_context(text, start, end)]
        )

    # Order matters: URLs and emails first so their hosts aren't double-counted as domains,
    # and SHA-256 before SHA-1 before MD5.
    for kind in ("url", "email", "sha256", "sha1", "md5", "cve", "attack_technique", "ipv4", "domain"):
        for m in RX[kind].finditer(text):
            a, b = m.span()
            if overlaps(a, b):
                continue
            raw = m.group(0)
            val = refang(raw)
            if kind == "ipv4":
                if not _public_ip(val):
                    continue
                # "version 10.2.3.4" style strings
                # Whole words only, so "server 52.10.20.30" is not mistaken for "ver 52.10.20.30"
                if re.search(r"\b(?:version|ver|v|build)\.?\s*$", text[max(0, a - 12) : a], re.I):
                    continue
            if kind == "domain":
                low = val.lower()
                if low.rsplit(".", 1)[-1] in FILE_EXTS:
                    continue
                if not keep_reference_domains and _is_reference(low, extra):
                    claim(a, b)
                    continue
                if re.fullmatch(r"[\d.]+", low):
                    continue
            if kind == "url" and not keep_reference_domains:
                host = re.sub(r"^[a-z]+://", "", val, flags=re.I).split("/")[0].split(":")[0]
                if _is_reference(host, extra):
                    claim(a, b)
                    continue
            if kind in ("cve",):
                val = val.upper()
            claim(a, b)
            add(kind, raw if kind != "cve" else val, a, b)
    return list(found.values())
