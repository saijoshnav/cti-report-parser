from ctiparse.extract import extract, refang


def _by_type(inds):
    out = {}
    for i in inds:
        out.setdefault(i.type, set()).add(i.value)
    return out


def test_refang():
    assert refang("hxxps://a[.]b(.)c/x") == "https://a.b.c/x"
    assert refang("user[@]evil[.]com") == "user@evil.com"
    assert refang("evil[dot]com,") == "evil.com"


def test_extracts_and_refangs_all_types(report_text):
    t = _by_type(extract(report_text))
    assert "https://cdn-pkg-mirror.example-bad.com/v2/stage2.bin" in t["url"]
    assert {"cdn-pkg-mirror.example-bad.com", "api-telemetry.example-bad.com"} <= t["domain"]
    assert t["ipv4"] == {"203.0.113.77", "198.51.100.20"}
    assert t["sha256"] == {"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}
    assert t["md5"] == {"5d41402abc4b2a76b9719d911017c592"}
    assert t["email"] == {"recruiting@example-bad.com"}
    assert t["cve"] == {"CVE-2026-12345"}
    assert t["attack_technique"] == {"T1195.002"}


def test_filters_false_positives(report_text):
    values = {i.value for i in extract(report_text)}
    # filenames
    assert not {"loader.dll", "config.json", "lynx.sh", "setup.py"} & values
    # reference domains and URLs
    assert not any("github.com" in v or "mitre.org" in v for v in values)
    # private IP and a Windows build string
    assert "10.20.30.40" not in values
    assert "10.0.19041.1" not in values
    # the host of an extracted URL or email is not double-counted from the same span
    assert sum(v == "example-bad.com" for v in values) == 0


def test_counts_repeats_and_keeps_context(report_text):
    inds = {i.value: i for i in extract(report_text)}
    ip = inds["203.0.113.77"]
    assert ip.count == 2 and ip.defanged_in_source
    assert "beacons" in ip.contexts[0]


def test_sha1_not_split_into_md5():
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    t = _by_type(extract(f"hash {sha1} seen"))
    assert t == {"sha1": {sha1}}


def test_extra_allowlist():
    vals = {
        i.value
        for i in extract(
            "published by vendor.example-sec.com about evil.example-bad.com",
            extra_allowlist={"example-sec.com"},
        )
    }
    assert vals == {"evil.example-bad.com"}


def test_uppercase_defanged_url_normalized():
    vals = {i.value for i in extract("C2 at HXXPS://Evil-Login[.]Example-Bad[.]com/Auth?X=1 seen")}
    assert vals == {"https://evil-login.example-bad.com/Auth?X=1"}


def test_version_filter_uses_whole_words():
    vals = {
        i.value
        for i in extract(
            "Victim mail server 52.10.20.30 was hit. Requires version 52.10.20.31 or v 52.10.20.32."
        )
    }
    assert vals == {"52.10.20.30"}


def test_large_report_is_fast(report_text):
    import time

    big = (report_text + "\n\n") * 1500  # ~3 MB
    t = time.time()
    inds = extract(big)
    assert time.time() - t < 5
    assert {i.value for i in inds} == {i.value for i in extract(report_text)}
