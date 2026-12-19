import json
from types import SimpleNamespace

from ctiparse import llm, report
from ctiparse.cli import main
from ctiparse.extract import extract

from .conftest import FIX


def fake_analysis():
    return {
        "title": "CINDER LYNX trojanized PyPI campaign",
        "summary": "A suspected state-sponsored actor targets ML engineers with a trojanized PyPI package.",
        "threat_actors": [
            {"name": "CINDER LYNX", "aliases": ["Ember Kitten"], "attribution_confidence": "moderate"}
        ],
        "malware": ["LYNXLOADER"],
        "targeted_sectors": ["AI research", "Cloud"],
        "techniques": [
            {
                "technique_id": "T1195.002",
                "name": "Compromise Software Supply Chain",
                "tactic": "Initial Access",
                "evidence": "install a trojanized package named",
            },
            {
                "technique_id": "t1543.002",
                "name": "Systemd Service",
                "tactic": "Persistence",
                "evidence": "persistence through a systemd user\nservice",
            },  # case + whitespace
            {
                "technique_id": "T1552.001",
                "name": "Credentials In Files",
                "tactic": "Credential Access",
                "evidence": "It steals AWS credentials from ~/.aws/credentials",
            },
            {
                "technique_id": "T1059.001",
                "name": "PowerShell",
                "tactic": "Execution",
                "evidence": "ran an encoded PowerShell command",
            },  # not in report
            {"technique_id": "T9999", "name": "Bogus", "evidence": "beacons over HTTPS"},  # bad ID
            {"technique_id": "T1195.002", "name": "dup", "evidence": "install a trojanized package named"},
        ],
        "indicator_verdicts": [
            {"value": "203.0.113.77", "role": "attacker_infrastructure"},
            {"value": "198.51.100.20", "role": "victim", "note": "victim server"},
            {"value": "api-telemetry.example-bad.com", "role": "attacker_infrastructure"},
            {"value": "made-up.example-bad.com", "role": "attacker_infrastructure"},  # never extracted
        ],
        "detection_opportunities": ["Alert on pip installs that spawn network connections from setup.py"],
    }


class FakeClient:
    def __init__(self, payload):
        self.payload, self.calls = payload, []
        self.messages = self

    def create(self, **kw):
        self.calls.append(kw)
        return SimpleNamespace(content=[SimpleNamespace(type="tool_use", input=self.payload)])


def test_grounding_drops_hallucinated_and_invalid(report_text):
    inds = extract(report_text)
    r = llm.ground(fake_analysis(), report_text, inds)
    ids = [t["technique_id"] for t in r["techniques"]]
    assert ids == ["T1195.002", "T1543.002", "T1552.001"]
    assert len(r["_dropped_techniques"]) == 3
    assert "made-up.example-bad.com" not in {v["value"] for v in r["indicator_verdicts"]}


def test_analyze_uses_forced_tool_and_prompt(report_text):
    inds = extract(report_text)
    client = FakeClient(fake_analysis())
    llm.analyze(report_text, inds, client=client, model="test-model")
    call = client.calls[0]
    assert call["tool_choice"] == {"type": "tool", "name": "record_analysis"}
    assert call["model"] == "test-model"
    prompt = call["messages"][0]["content"]
    assert "<report>" in prompt and "203.0.113.77" in prompt


def test_report_excludes_victims_and_feeds_pipeline_format(report_text):
    inds = extract(report_text)
    r = report.build("sample", inds, llm.ground(fake_analysis(), report_text, inds))
    values = {i["value"] for i in r["iocs"]}
    assert "198.51.100.20" not in values
    assert r["excluded_indicators"][0]["value"] == "198.51.100.20"
    c2 = next(i for i in r["iocs"] if i["value"] == "203.0.113.77")
    assert c2["confidence"] == 80 and "CINDER LYNX" in c2["tags"]
    # CVEs / technique IDs aren't IOCs
    assert not values & {"CVE-2026-12345", "T1195.002"}
    assert r["cves"] == ["CVE-2026-12345"]


def test_navigator_layer_and_markdown(report_text):
    inds = extract(report_text)
    r = report.build("sample", inds, llm.ground(fake_analysis(), report_text, inds))
    layer = json.loads(report.to_navigator_layer(r))
    assert layer["domain"] == "enterprise-attack"
    assert {t["techniqueID"] for t in layer["techniques"]} == {"T1195.002", "T1543.002", "T1552.001"}
    md = report.to_markdown(r)
    assert "| T1543.002 |" in md and "Ember Kitten" in md


def test_cli_no_llm(tmp_path):
    assert main([str(FIX / "sample_report.md"), "--no-llm", "--out", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "sample-report.json").read_text())
    assert data["llm_used"] is False
    assert {"203.0.113.77", "recruiting@example-bad.com"} <= {i["value"] for i in data["iocs"]}
    assert (tmp_path / "sample-report.navigator.json").exists()


def test_cli_with_fake_llm(tmp_path):
    assert (
        main([str(FIX / "sample_report.md"), "--out", str(tmp_path)], client=FakeClient(fake_analysis())) == 0
    )
    data = json.loads((tmp_path / "sample-report.json").read_text())
    assert data["llm_used"] and data["threat_actors"][0]["name"] == "CINDER LYNX"


def test_cli_survives_llm_failure(tmp_path):
    class Broken:
        messages = property(lambda self: (_ for _ in ()).throw(RuntimeError("no key")))

    assert main([str(FIX / "sample_report.md"), "--out", str(tmp_path)], client=Broken()) == 0
    assert json.loads((tmp_path / "sample-report.json").read_text())["llm_used"] is False


def test_cli_unreadable_inputs_exit_cleanly(tmp_path):
    assert main([str(tmp_path / "missing.pdf"), "--no-llm", "--out", str(tmp_path)]) == 2
    bad = tmp_path / "bad.pdf"
    bad.write_bytes(b"%PDF-1.4 garbage")
    assert main([str(bad), "--no-llm", "--out", str(tmp_path)]) == 2
