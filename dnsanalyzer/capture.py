"""Read DNS queries and responses from a pcap or pcapng file."""

from dataclasses import dataclass

from scapy.all import DNS, IP, UDP, IPv6, PcapReader

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 10: "NULL", 12: "PTR", 15: "MX",
          16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


@dataclass
class Query:
    time: float
    client: str
    name: str
    qtype: str
    nxdomain: bool = False


class QueryTracker:
    """Turn DNS packets into Query objects and match them with responses."""

    def __init__(self, max_pending=10_000):
        self.max_pending = max_pending
        self.pending = {}  # (client, port, dns id, name) -> Query

    def feed(self, pkt):
        """Return a new Query for a question packet, otherwise None."""
        if not pkt.haslayer(DNS):
            return None
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        udp = pkt.getlayer(UDP)
        dns = pkt[DNS]
        if ip is None or udp is None or not dns.qd:
            return None
        if 53 not in (udp.sport, udp.dport):
            return None

        question = dns.qd[0]
        name = question.qname.decode("ascii", "replace").rstrip(".").lower()
        if not name:
            return None

        if dns.qr == 1:
            query = self.pending.pop((ip.dst, udp.dport, dns.id, name), None)
            if query and dns.rcode == 3:
                query.nxdomain = True
            return None

        key = (ip.src, udp.sport, dns.id, name)
        previous = self.pending.get(key)
        if previous and abs(float(pkt.time) - previous.time) < 0.01:
            return None  # same packet seen twice, as on loopback interfaces
        query = Query(float(pkt.time), ip.src, name,
                      QTYPES.get(question.qtype, str(question.qtype)))
        self.pending[key] = query
        if len(self.pending) > self.max_pending:  # drop the oldest unanswered
            del self.pending[next(iter(self.pending))]
        return query


def read_queries(path):
    """Return one Query per DNS question, marked if the answer was NXDOMAIN."""
    tracker = QueryTracker(max_pending=1_000_000)
    with PcapReader(str(path)) as packets:
        return [query for pkt in packets if (query := tracker.feed(pkt))]
