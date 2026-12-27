"""Live web dashboard: watch queries and findings as packets arrive."""

import argparse
import json
import sys
import threading
import time
from collections import Counter, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scapy.all import AsyncSniffer, PcapReader

from .capture import QueryTracker
from .cli import load_allowlist
from .detectors import analyze

PAGE = Path(__file__).with_name("dashboard.html")


class Monitor:
    """Thread-safe store of recent queries."""

    def __init__(self, allowlist=frozenset(), threshold=60, window=5000):
        self.allowlist = allowlist
        self.threshold = threshold
        self.queries = deque(maxlen=window)
        self.times = deque()  # arrival times, for the rate chart
        self.total = 0
        self.status = "starting"
        self.lock = threading.Lock()
        self.tracker = QueryTracker()

    def feed(self, pkt):
        with self.lock:
            query = self.tracker.feed(pkt)
            if query:
                self.queries.append(query)
                self.times.append(time.monotonic())
                self.total += 1

    def snapshot(self):
        with self.lock:
            now = time.monotonic()
            while self.times and now - self.times[0] >= 60:
                self.times.popleft()
            rate = [0] * 60
            for t in self.times:
                rate[59 - int(now - t)] += 1
            queries = list(self.queries)
            total, status = self.total, self.status

        findings = analyze(queries, self.allowlist, self.threshold)
        return {
            "status": status,
            "total": total,
            "clients": len({q.client for q in queries}),
            "nxdomain": sum(q.nxdomain for q in queries),
            "rate": rate,
            "types": Counter(q.qtype for q in queries).most_common(6),
            "findings": [f.to_dict() for f in findings[:100]],
            "recent": [vars(q).copy() for q in queries[-15:][::-1]],
        }


def replay(monitor, path, speed):
    """Feed a capture file to the monitor, keeping its original timing."""
    monitor.status = f"replaying {Path(path).name}"
    previous = None
    with PcapReader(str(path)) as packets:
        for pkt in packets:
            stamp = float(pkt.time)
            if previous is not None:
                time.sleep(min(max(stamp - previous, 0) / speed, 2))
            previous = stamp
            monitor.feed(pkt)
    monitor.status = "replay finished"


def make_server(monitor, port):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            # Refuse other host names, which blocks DNS rebinding attacks.
            host = self.headers.get("Host", "").rsplit(":", 1)[0]
            if host not in ("127.0.0.1", "localhost"):
                self.send_error(403)
            elif self.path == "/":
                self.reply(PAGE.read_bytes(), "text/html; charset=utf-8")
            elif self.path == "/data":
                body = json.dumps(monitor.snapshot()).encode()
                self.reply(body, "application/json")
            else:
                self.send_error(404)

        def reply(self, body, content_type):
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass  # keep the terminal quiet

    # Local machine only: the page shows private browsing data.
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dnsanalyzer.dashboard", description="Live DNS dashboard.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--replay", metavar="PCAP", help="play back a capture file")
    source.add_argument("--live", action="store_true",
                        help="sniff the network (needs admin/root)")
    parser.add_argument("--iface", help="interface for --live")
    parser.add_argument("--speed", type=float, default=1.0, help="replay speed")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--allowlist", metavar="FILE")
    parser.add_argument("--threshold", type=int, default=60)
    args = parser.parse_args(argv)
    if args.speed <= 0:
        parser.error("--speed must be greater than 0")
    if args.replay and not Path(args.replay).is_file():
        parser.error(f"file not found: {args.replay}")

    monitor = Monitor(load_allowlist(args.allowlist), args.threshold)
    server = make_server(monitor, args.port)

    if args.live:
        # No BPF filter: it would require libpcap. QueryTracker picks out DNS.
        sniffer = AsyncSniffer(iface=args.iface, prn=monitor.feed, store=False)
        sniffer.start()
        time.sleep(1)
        if not sniffer.thread.is_alive():
            server.server_close()
            print(f"error: live capture failed: {sniffer.exception}\n"
                  "Run as admin/root; on Windows install Npcap.", file=sys.stderr)
            return 2
        monitor.status = "live capture"
    else:
        threading.Thread(target=replay, args=(monitor, args.replay, args.speed),
                         daemon=True).start()

    print(f"Dashboard: http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
