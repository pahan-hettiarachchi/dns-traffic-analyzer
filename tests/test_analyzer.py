import json

import pytest
from scapy.all import wrpcap

from dnsanalyzer.capture import Query, read_queries
from dnsanalyzer.cli import main
from dnsanalyzer.detectors import analyze, score_domain
from dnsanalyzer.features import entropy, split_domain
from scripts.generate_sample import build_packets


@pytest.fixture
def demo_pcap(tmp_path):
    path = tmp_path / "demo.pcap"
    wrpcap(str(path), build_packets())
    return path


def test_entropy():
    assert entropy("aaaa") == 0
    assert entropy("abcd") == 2


def test_split_domain():
    assert split_domain("a.b.example.com") == ("a.b", "example.com")
    assert split_domain("www.bbc.co.uk") == ("www", "bbc.co.uk")


@pytest.mark.parametrize("label", ["wikipedia", "stackoverflow", "microsoftonline"])
def test_normal_names_score_low(label):
    assert score_domain(label)[0] < 60


def test_random_name_scores_high():
    assert score_domain("xq7zk2vbn9wpl4tj")[0] >= 60


def test_nxdomain_is_recorded(demo_pcap):
    queries = read_queries(demo_pcap)
    assert len(queries) == 165
    assert sum(q.nxdomain for q in queries) == 25


def test_demo_capture_findings(demo_pcap):
    findings = analyze(read_queries(demo_pcap))
    tunnels = [f for f in findings if f.kind == "tunneling"]
    assert [f.target for f in tunnels] == ["tunnel-demo.test"]
    assert any(f.kind == "dga-burst" and f.target == "10.0.0.30" for f in findings)
    assert not any("10.0.0.10" in f.clients for f in findings)


def test_allowlist_suppresses_domain():
    queries = [Query(0, "10.0.0.5", "xq7zk2vbn9wpl4tj.com", "A")]
    assert analyze(queries)
    assert not analyze(queries, allowlist={"xq7zk2vbn9wpl4tj.com"})


def test_cli_json_report(demo_pcap, tmp_path):
    out = tmp_path / "report.json"
    assert main([str(demo_pcap), "--json", str(out)]) == 1
    assert json.loads(out.read_text())["queries"] == 165


def test_cli_missing_file():
    assert main(["no-such-file.pcap"]) == 2
