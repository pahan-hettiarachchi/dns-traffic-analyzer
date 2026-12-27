"""Create a synthetic pcap with normal, tunneling-like and DGA-like DNS traffic.

Nothing is sent on the network; packets are only written to a file.
"""

import base64
import random
import sys
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, UDP, Ether, wrpcap

SERVER = "10.0.0.1"
NORMAL = ["www.google.com", "github.com", "api.github.com", "www.wikipedia.org",
          "mail.google.com", "www.python.org", "cdn.jsdelivr.net",
          "login.microsoftonline.com", "www.bbc.co.uk", "www.youtube.com"]


def exchange(client, name, qtype, rcode, when, rng):
    """Build one query and its response."""
    port, qid = rng.randint(20000, 60000), rng.randint(0, 65535)
    macs = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}
    query = (Ether(**macs) / IP(src=client, dst=SERVER) / UDP(sport=port, dport=53)
             / DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype)))
    reply = (Ether(**macs) / IP(src=SERVER, dst=client) / UDP(sport=53, dport=port)
             / DNS(id=qid, qr=1, rcode=rcode, qd=DNSQR(qname=name, qtype=qtype)))
    query.time, reply.time = when, when + 0.02
    return [query, reply]


def build_packets(seed=42):
    rng = random.Random(seed)
    packets, now = [], 1_700_000_000.0

    for _ in range(100):  # everyday browsing
        now += 0.5
        packets += exchange("10.0.0.10", rng.choice(NORMAL), "A", 0, now, rng)

    for _ in range(40):  # tunneling: encoded data in subdomains, TXT queries
        now += 0.1
        data = base64.b32encode(rng.randbytes(30)).decode().rstrip("=").lower()
        packets += exchange("10.0.0.20", f"{data}.t.tunnel-demo.test", "TXT", 0,
                            now, rng)

    for _ in range(25):  # DGA: random names that mostly do not exist
        now += 0.3
        label = "".join(rng.choices("bcdfghjklmnpqrstvwxz0123456789aeiou", k=16))
        packets += exchange("10.0.0.30", f"{label}.test", "A", 3, now, rng)

    return packets


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "samples/demo.pcap")
    out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(out), build_packets())
    print(f"Wrote {out}")
