# ctiparse: LLM-Powered Threat Report Parser

[![CI](https://github.com/saijoshnav/cti-report-parser/actions/workflows/ci.yml/badge.svg)](https://github.com/saijoshnav/cti-report-parser/actions/workflows/ci.yml)

Turns a vendor threat report (URL, PDF, HTML or text) into structured intelligence in seconds: **IOCs, MITRE ATT&CK techniques, threat actors, malware, targeting and detection ideas**, exported as JSON, Markdown and an **ATT&CK Navigator layer**.

The design rule is simple: **regex finds the indicators, the LLM judges them, and nothing the LLM says survives without evidence from the report.**

```
report (URL / PDF / HTML / txt)
        │
        ▼
  ┌──────────────┐   candidates + surrounding context   ┌──────────────────────────┐
  │ regex extract │ ───────────────────────────────────▶ │ LLM (forced tool call,    │
  │ refang, filter│                                      │ JSON schema)              │
  └──────────────┘                                      │ actors, malware, TTPs,    │
        │                                               │ verdict per indicator     │
        │                                               └────────────┬─────────────┘
        │                                                            ▼
        │                                               ┌──────────────────────────┐
        │                                               │ grounding check           │
        │                                               │ - valid ATT&CK ID format  │
        │                                               │ - evidence quote must be  │
        │                                               │   verbatim in the report  │
        │                                               │ - verdicts only for       │
        │                                               │   extracted indicators    │
        │                                               └────────────┬─────────────┘
        ▼                                                            ▼
               report.json · report.md · report.navigator.json
                         │
                         └──▶ iocpipe --file report.json   (enrich, score, push to SIEM / Suricata)
```

## Why this design

LLMs are good at reading a 30-page report and telling you *which* of 40 domains are attacker infrastructure and which are the victim's, the vendor's or a reference link. They are bad at copying a 64-character hash without a typo, and they will occasionally cite an ATT&CK technique the report never describes. So:

- **Indicators come only from regex.** The model sees the candidates with surrounding context and labels each one (`attacker_infrastructure`, `malware_artifact`, `victim`, `benign_reference`, `unclear`). It cannot add new ones, and verdicts for values that weren't extracted are discarded.
- **Every technique needs a verbatim quote.** Claims whose evidence isn't found in the report (after normalizing whitespace and quotes) are dropped and logged, as are malformed IDs and duplicates.
- **Victims and references are excluded from the IOC export**, so a victim's server doesn't end up on a blocklist.
- **Works without an API key.** `--no-llm` runs regex extraction only. If the API call fails, the run continues with regex results.

## What the extractor handles

- Defanging: `hxxp`, `hxtp`, `[.]`, `(.)`, `{.}`, `[dot]`, `[://]`, `[@]`, `[at]`
- IPv4, domains, URLs, emails, MD5 / SHA-1 / SHA-256 (longest match wins, so a SHA-256 is never also read as an MD5), CVEs, ATT&CK IDs mentioned in the text
- False-positive filters: filenames that look like domains (`loader.dll`, `config.json`), vendor and reference domains (MITRE, GitHub, Microsoft, and any you add with `--allow`), private and reserved IPs, version strings like `10.0.19041.1`, trailing markdown and prose punctuation

## Quick start

```bash
pip install -e ".[dev]"
export ANTHROPIC_API_KEY=...

ctiparse https://vendor.example/blog/apt-report --allow vendor.example --out out/
ctiparse report.pdf --out out/
ctiparse report.txt --no-llm          # regex only
```

Outputs for `report.pdf`:

| File | Use |
| --- | --- |
| `report.json` | Full structured result. Its `iocs` list is accepted directly by [iocpipe](https://github.com/saijoshnav/ioc-enrichment-pipeline) |
| `report.md` | Analyst-readable brief: summary, actors, technique table with evidence, detection ideas, indicators |
| `report.navigator.json` | Load into [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to see coverage, or diff against your detection coverage layer |

Feed the indicators into the enrichment pipeline:

```bash
ctiparse report.pdf --out out/
iocpipe --sources "" --file out/report.json --enrich virustotal --format stix,suricata
```

See [`examples/`](examples/) for output from the bundled sample report (fictional actor, documentation-range IPs).

## Security

Threat reports come from third parties and may be written to attack the tools that read them.

- **Prompt injection:** the report is wrapped as untrusted data and the model is told never to follow instructions inside it. The model cannot add indicators, and technique claims need a verbatim quote. If a report contains common injection phrases (for example "ignore previous instructions"), all LLM exclusions are switched off and every extracted indicator is kept.
- **Nothing is hidden silently:** every indicator the model labels victim or benign reference is logged with its reason and kept in `excluded_indicators`. Use `--no-exclude` to keep them all in the IOC export.
- **Resource limits:** downloads are streamed and refused above 25 MB, the same cap applies to local files, and network requests time out after 30 seconds.
- **Secrets:** `ANTHROPIC_API_KEY` is read from the environment only and never logged.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` | | Required unless `--no-llm` |
| `CTIPARSE_MODEL` | `claude-sonnet-5-5` | Model used for analysis (`--model` overrides) |

Flags: `--no-llm` (regex only), `--model`, `--allow DOMAIN` (repeatable), `--no-exclude`, `--out DIR`, `-v`.

## Tests

```bash
pytest -q
ruff check .
```

The suite runs offline. The LLM is replaced by a fake client that deliberately returns a hallucinated technique, a malformed ID, a duplicate and a verdict for an indicator that was never extracted, and the tests check that grounding removes all four.

## Roadmap

- Chunked analysis for reports longer than the context budget
- STIX 2.1 report object with relationships (actor uses malware, malware uses technique)
- Sigma rule drafts from detection opportunities, validated with `sigma-cli`
- Batch mode over an RSS feed of vendor blogs

## License

MIT
