# DNS Traffic Analyzer

[![CI](https://github.com/pahan-hettiarachchi/dns-traffic-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/pahan-hettiarachchi/dns-traffic-analyzer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/built%20with-Scapy-yellow)
![Ruff](https://img.shields.io/badge/lint-ruff-purple)
![Security](https://img.shields.io/badge/focus-blue%20team-informational)
![License](https://img.shields.io/badge/license-MIT-green)

A command-line tool that reads a packet capture and flags signs of **DNS tunneling**
and **algorithmically generated domains (DGA)**, two techniques malware uses to
hide command-and-control traffic and leak data.

### Demo video
https://github.com/user-attachments/assets/de828096-4f25-43c5-a316-6130c0437f3e

## Screenshots

![DNS Traffic Analyzer Screenshot 1](screenshots/Screenshot%202026-12-27%20233545.png) ![DNS Traffic Analyzer Screenshot 2](screenshots/Screenshot%202026-12-27%20233852.png)![DNS Traffic Analyzer Screenshot 2](screenshots/Screenshot%202026-12-27%20233852.png)

![DNS Traffic Analyzer Screenshot 3](screenshots/Screenshot%202026-12-27%20233912.png) ![DNS Traffic Analyzer Screenshot 4](screenshots/Screenshot%202026-12-27%20233951.png)


## Features

- Live web dashboard for replayed or real-time traffic
- Reads `.pcap` and `.pcapng` files (nothing is sent on the network)
- Explains every alert with the reasons behind its score
- Detects bursts of failed lookups (NXDOMAIN) from a single host
- Allowlist for trusted domains, and JSON output for other tools
- Includes a synthetic traffic generator, so no real malware is needed

## How it works

```mermaid
flowchart LR
    A[pcap file] --> B[Extract queries and responses]
    B --> C[Tunneling detector]
    B --> D[DGA detector]
    C --> E[Scored findings]
    D --> E
```

| Detector | Signals |
|---|---|
| Tunneling (per domain, 10+ queries) | subdomain length, entropy, unique subdomain count, TXT/NULL share |
| DGA (per domain) | letter-pair likelihood, entropy, vowel ratio, digit mix, length, NXDOMAIN |
| DGA burst (per host) | 10 or more different non-existent domains |

## Quick start

```bash
git clone https://github.com/pahan-hettiarachchi/dns-traffic-analyzer.git
cd dns-traffic-analyzer
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m scripts.generate_sample
python -m dnsanalyzer samples/demo.pcap --json report.json
```

## Example output (shortened)

```text
Analyzed 165 DNS queries, 27 finding(s)

[100] TUNNELING  tunnel-demo.test
      clients: 10.0.0.20  queries: 40
      why: long subdomains (avg 49 chars); high subdomain entropy (avg 4.48); ...
[ 85] DGA-BURST  10.0.0.30
      clients: 10.0.0.30  queries: 25
      why: 25 different non-existent domains requested
```

## Live dashboard

```bash
python -m scripts.generate_sample
python -m dnsanalyzer.dashboard --replay samples/demo.pcap
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). The page refreshes every second with query rates,
query types, alerts and the latest lookups. The demo takes about a minute:
normal browsing first, then tunneling, then random domains.

To watch your own traffic:

```bash
sudo .venv/bin/python -m dnsanalyzer.dashboard --live    # Linux / macOS
python -m dnsanalyzer.dashboard --live                   # Windows, as Administrator
```

Windows needs [Npcap](https://npcap.com/). Use `--iface NAME` to pick an interface.
The dashboard is only reachable from your own computer, and it analyzes the most
recent 5,000 queries.

## Options

| Option | Meaning |
|---|---|
| `--json FILE` | Write a JSON report |
| `--allowlist FILE` | Skip trusted domains (see `allowlist.example.txt`) |
| `--threshold N` | Minimum score to report (default 60) |

Exit codes: `0` nothing found, `1` findings, `2` error.

## Development

```bash
pip install -r requirements-dev.txt
pytest
ruff check .
```

## Limitations

- These are heuristics. A finding means "investigate", not "infected".
- Real domains can be flagged, for example `msftconnecttest.com`.
- Dictionary-word DGAs and slow, low-volume tunnels can slip through.
- The language model is trained on a small, English-only word list.
- Only UDP DNS is read. TCP, DNS over HTTPS and DNS over TLS are not.
- Only a few two-part suffixes are known, not the full Public Suffix List.
- Tested on synthetic traffic, so no real-world accuracy figure is claimed.

## Roadmap

- [ ] Train the model on a public top-domain list
- [ ] Use the full Public Suffix List
- [ ] TCP DNS support
- [ ] Time-window and beaconing analysis

## Responsible use

Only analyze traffic you own or have permission to inspect. Captures can contain
private data, so `.gitignore` keeps them out of the repository.

## License

[MIT](LICENSE)
