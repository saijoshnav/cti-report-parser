# CINDER LYNX targets ML platform engineers with trojanized PyPI packages

*Fictional sample report used for testing. All actors, domains and addresses are invented;
IP addresses come from RFC 5737 documentation ranges.*

## Key findings

CINDER LYNX, also tracked as Ember Kitten, is a suspected state-sponsored group that has
targeted AI research labs and cloud providers since 2025. In this campaign the group sent
spear-phishing messages on LinkedIn to machine learning engineers, offering a paid
"benchmark review" and linking to a GitHub repository at https://github.com/legit-org/benchmarks
that was not involved.

The lure instructed victims to install a trojanized package named `torch-bench-utils` from PyPI.
The package's setup.py executed a Python downloader that fetched a second stage from
hxxps://cdn-pkg-mirror[.]example-bad[.]com/v2/stage2.bin and ran it in memory.

The second stage, which we call LYNXLOADER, establishes persistence through a systemd user
service and beacons over HTTPS to 203.0.113[.]77 and api-telemetry[.]example-bad[.]com every
300 seconds. It steals AWS credentials from ~/.aws/credentials and Hugging Face tokens from
~/.cache/huggingface/token, then exfiltrates them over the existing C2 channel.

The actor also exploited CVE-2026-12345 in an exposed Jupyter server to gain initial access
to one victim. A victim's server at 198.51.100.20 was observed communicating with the C2.

## Indicators

| Type | Value |
| --- | --- |
| SHA-256 (stage2.bin) | 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 |
| MD5 (setup.py) | 5d41402abc4b2a76b9719d911017c592 |
| Domain | cdn-pkg-mirror[.]example-bad[.]com |
| Domain | api-telemetry[.]example-bad[.]com |
| IP | 203.0.113[.]77 |
| Email (lure sender) | recruiting[@]example-bad[.]com |

Files dropped: loader.dll, config.json, lynx.sh. The loader checks for version 10.0.19041.1
of Windows before running its Windows variant. Reference: see T1195.002 and
https://attack.mitre.org/techniques/T1195/002/ for supply chain compromise.

Internal sinkhole: 10.20.30.40.
