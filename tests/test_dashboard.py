import json
import threading
import urllib.error
import urllib.request

import pytest

from dnsanalyzer.dashboard import Monitor, make_server
from scripts.generate_sample import build_packets


def filled_monitor():
    monitor = Monitor()
    for pkt in build_packets():
        monitor.feed(pkt)
    return monitor


def test_snapshot():
    data = filled_monitor().snapshot()
    assert data["total"] == 165
    assert data["nxdomain"] == 25
    assert sum(data["rate"]) == 165
    assert any(f["kind"] == "tunneling" for f in data["findings"])


def test_server_serves_data_and_rejects_foreign_host():
    server = make_server(filled_monitor(), 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/data"
    try:
        with urllib.request.urlopen(url) as response:
            assert json.load(response)["total"] == 165
        request = urllib.request.Request(url, headers={"Host": "evil.example"})
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request)
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
