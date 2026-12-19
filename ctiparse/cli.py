"""ctiparse: turn a threat report (URL, PDF, HTML, text) into structured intelligence."""

from __future__ import annotations

import argparse
import logging
import re
import sys
from pathlib import Path

from . import extract, llm, loaders, report

log = logging.getLogger("ctiparse")


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60] or "report"


def main(argv: list[str] | None = None, client=None) -> int:
    p = argparse.ArgumentParser(prog="ctiparse", description=__doc__)
    p.add_argument("source", help="URL or path to a .pdf / .html / .md / .txt report")
    p.add_argument("--out", default="out", help="output directory")
    p.add_argument("--no-llm", action="store_true", help="regex extraction only (no API key needed)")
    p.add_argument("--model", default=llm.DEFAULT_MODEL)
    p.add_argument(
        "--allow",
        action="append",
        default=[],
        help="extra benign domain to ignore, e.g. the publishing vendor's domain; repeatable",
    )
    p.add_argument(
        "--no-exclude",
        action="store_true",
        help="keep indicators the LLM labels as victim or benign reference in the IOC export",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    a = p.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if a.verbose else logging.INFO, format="%(levelname)s %(name)s: %(message)s"
    )

    try:
        text, label = loaders.load(a.source)
    except Exception as exc:  # missing file, unreachable URL, HTTP error, corrupt PDF
        log.error("could not read %s: %s", a.source, exc)
        return 2
    inds = extract.extract(text, extra_allowlist=set(a.allow))
    log.info("extracted %d candidate indicators from %s (%d chars)", len(inds), label, len(text))

    analysis = None
    if not a.no_llm:
        try:
            analysis = llm.analyze(text, inds, client=client, model=a.model)
            log.info(
                "LLM: %d techniques, %d actors",
                len(analysis.get("techniques", [])),
                len(analysis.get("threat_actors", [])),
            )
        except Exception as exc:
            log.error("LLM analysis failed, continuing with regex results only: %s", exc)

    allow_exclusions = not a.no_exclude
    if analysis and allow_exclusions and llm.injection_suspected(text):
        log.warning(
            "report contains text that looks like a prompt-injection attempt; "
            "LLM exclusions disabled, every extracted indicator is kept"
        )
        allow_exclusions = False
    r = report.build(label, inds, analysis, allow_exclusions=allow_exclusions)
    for e in r["excluded_indicators"]:
        log.warning("excluded %s as %s per LLM: %s", e["value"], e["role"], e.get("note") or "no note")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    base = out / _slug(Path(label).stem if not label.startswith("http") else label)
    (base.with_suffix(".json")).write_text(report.to_json(r), encoding="utf-8")
    (base.with_suffix(".md")).write_text(report.to_markdown(r), encoding="utf-8")
    Path(f"{base}.navigator.json").write_text(report.to_navigator_layer(r), encoding="utf-8")
    log.info(
        "wrote %s.{json,md,navigator.json}: %d IOCs, %d excluded",
        base,
        len(r["iocs"]),
        len(r["excluded_indicators"]),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
