"""repsheet-feeds: threat feeds served by a local HTTP server -> Valkey ->
nginx."""

import http.server
import subprocess
import threading
import time

import pytest
import requests

from conftest import free_port, metrics, wait_for
from test_passive import Proc, binary, decision

SPAMHAUS = "feed:spamhaus-drop"
TOR = "feed:tor-exits"


def drop_list(networks, end=True):
    lines = ["; Spamhaus DROP List - test", *(f"{n} ; SBL{i}" for i, n in enumerate(networks))]
    if end:
        lines.append("; EOF")
    return "\n".join(lines) + "\n"


# Enough entries to pass the feeds' sanity minimums (500 and 300).
DROP = [f"45.{i // 250}.{i % 250}.0/24" for i in range(600)]
TOR_IPS = [f"46.{i // 250}.{i % 250}.1" for i in range(400)]


class Feeds:
    """A web server with one file per path, and the feeds program."""

    def __init__(self, server, tmp):
        self.server, self.tmp = server, tmp
        self.files = {}
        files = self.files

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = files.get(self.path)
                if body is None:
                    self.send_error(404)
                    return
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def args(self, *extra, drop=True, tor=False):
        return [
            "--redis", f"redis://127.0.0.1:{self.server.port}",
            "--spamhaus-drop", "block" if drop else "off",
            "--spamhaus-drop-urls", f"{self.base}/drop.txt,{self.base}/dropv6.txt",
            "--tor-exits", "mark" if tor else "off",
            "--tor-exits-urls", f"{self.base}/tor",
            *extra,
        ]

    def once(self, *extra, **kw):
        p = subprocess.run([binary("feeds"), "--once", *self.args(*extra, **kw)],
                           capture_output=True, text=True, timeout=60)
        return p

    def stop(self):
        self.httpd.shutdown()


@pytest.fixture
def feeds(server, r, tmp_path):
    f = Feeds(server, tmp_path)
    f.files["/drop.txt"] = drop_list(DROP)
    f.files["/dropv6.txt"] = drop_list(["2a14:c380:12::/48"])
    f.files["/tor"] = "\n".join(TOR_IPS) + "\n"
    yield f
    f.stop()


def owned(r, feed):
    return r.smembers(f"repsheet-feeds:{feed}")


def changes(r):
    return r.xlen("{repsheet}:changes")


class TestFeeds:
    def test_loads_drop_as_network_blocks(self, feeds, r):
        p = feeds.once()
        assert p.returncode == 0, p.stderr
        d = decision(r, "45.0.7.0/24")
        assert (d["status"], d["by"], d["reason"]) == ("block", SPAMHAUS, "Spamhaus DROP SBL7")
        # TTL is three refreshes (12h by default).
        remaining = int(d["expires"]) - time.time() * 1000
        assert 36 * 3600_000 - 60_000 < remaining <= 36 * 3600_000
        assert decision(r, "2a14:c380:12::/48")["status"] == "block"
        assert len(owned(r, "spamhaus-drop")) == 601
        # A network decision covers the addresses in it.
        assert r.execute_command("REPSHEET.CHECK", "45.0.7.99")[0] == "block"
        assert "601 entries" in p.stderr and "601 added" in p.stderr

    def test_tor_exits_are_marked(self, feeds, r):
        p = feeds.once(drop=False, tor=True)
        assert p.returncode == 0, p.stderr
        d = decision(r, "46.0.3.1")
        assert (d["status"], d["by"], d["reason"]) == ("mark", TOR, "Tor exit")
        # 3 hourly refreshes would be 3h; the TTL floor is 24h.
        remaining = int(d["expires"]) - time.time() * 1000
        assert 24 * 3600_000 - 60_000 < remaining <= 24 * 3600_000
        assert len(owned(r, "tor-exits")) == 400
        assert decision(r, "45.0.7.0/24") is None

    def test_min_ttl(self, feeds, r):
        assert feeds.once("--min-ttl", "40h").returncode == 0
        remaining = int(decision(r, "45.0.7.0/24")["expires"]) - time.time() * 1000
        assert 40 * 3600_000 - 60_000 < remaining <= 40 * 3600_000

    def test_a_second_run_writes_nothing(self, feeds, r):
        assert feeds.once().returncode == 0
        before = changes(r)
        p = feeds.once()
        assert p.returncode == 0, p.stderr
        assert changes(r) == before
        assert "0 added, 0 renewed, 0 cleared" in p.stderr

    def test_dropped_entries_are_cleared(self, feeds, r):
        assert feeds.once().returncode == 0
        feeds.files["/drop.txt"] = drop_list(DROP[1:])
        p = feeds.once()
        assert p.returncode == 0, p.stderr
        assert "1 cleared" in p.stderr
        assert decision(r, "45.0.0.0/24") is None
        assert "45.0.0.0/24" not in owned(r, "spamhaus-drop")
        assert decision(r, "45.0.1.0/24")["status"] == "block"

    @pytest.mark.parametrize("broken", ["no end marker", "too short", "shrank"])
    def test_removals_held_when_a_download_looks_broken(self, feeds, r, broken):
        big = [f"44.{i // 250}.{i % 250}.0/24" for i in range(1200)]
        if broken == "shrank":
            feeds.files["/drop.txt"] = drop_list(big)
        assert feeds.once().returncode == 0
        first = sorted(owned(r, "spamhaus-drop"))
        if broken == "no end marker":
            feeds.files["/drop.txt"] = drop_list(DROP[1:], end=False)
            why = "no end marker"
        elif broken == "too short":
            feeds.files["/drop.txt"] = drop_list(DROP[:100])
            why = "expected at least 500"
        else:
            feeds.files["/drop.txt"] = drop_list(big[:550])  # enough, but under half
            why = "down from 1201"
        p = feeds.once()
        assert p.returncode == 0, p.stderr
        assert "removals held back" in p.stderr and why in p.stderr, p.stderr
        assert sorted(owned(r, "spamhaus-drop")) == first
        for actor in first[:3] + first[-3:]:
            assert decision(r, actor)["status"] == "block", actor

    def test_failed_download_changes_nothing(self, feeds, r):
        assert feeds.once().returncode == 0
        before = changes(r)
        del feeds.files["/dropv6.txt"]
        p = feeds.once()
        assert p.returncode == 1
        assert "404" in p.stderr
        assert changes(r) == before

    def test_other_authors_decisions_are_left_alone(self, feeds, r):
        r.execute_command("REPSHEET.ALLOW", "45.0.1.0/24", "REASON", "customer", "BY", "ops")
        r.execute_command("REPSHEET.MARK", "45.0.2.0/24", "REASON", "watch", "BY", "ops")
        p = feeds.once()
        assert p.returncode == 0, p.stderr
        assert "2 left to other authors" in p.stderr
        assert decision(r, "45.0.1.0/24")["status"] == "allow"
        assert decision(r, "45.0.2.0/24")["by"] == "ops"
        assert "45.0.1.0/24" not in owned(r, "spamhaus-drop")
        # Nor cleared when the feed drops them.
        feeds.files["/drop.txt"] = drop_list([n for n in DROP if n != "45.0.2.0/24"])
        assert feeds.once().returncode == 0
        assert decision(r, "45.0.2.0/24")["by"] == "ops"

    def test_an_operator_replacing_a_feed_decision_takes_it_over(self, feeds, r):
        assert feeds.once().returncode == 0
        r.execute_command("REPSHEET.ALLOW", "45.0.3.0/24", "REASON", "false positive", "BY", "ops")
        assert feeds.once().returncode == 0
        assert decision(r, "45.0.3.0/24")["status"] == "allow"
        assert "45.0.3.0/24" not in owned(r, "spamhaus-drop")

    def test_guardrails(self, feeds, r, tmp_path):
        bot = tmp_path / "bingbot.json"
        bot.write_text('{"prefixes":[{"ipv4Prefix":"45.1.5.0/26"}]}')
        feeds.files["/dropv6.txt"] = drop_list(["10.0.0.0/8", "127.0.0.1", "3.0.0.0/7",
                                                "2001:db8::/32", "2a00::/12"])
        p = feeds.once("--protect", str(bot))
        assert p.returncode == 0, p.stderr
        assert "3 reserved, 2 too broad, 1 protected" in p.stderr
        for actor in ("10.0.0.0/8", "127.0.0.1", "3.0.0.0/7", "2001:db8::/32", "2a00::/12",
                      "45.1.5.0/24"):
            assert decision(r, actor) is None, actor
        assert decision(r, "45.1.6.0/24")["status"] == "block"

    def test_nginx_enforces_feed_decisions(self, feeds, r, nginx_factory):
        n = nginx_factory("""
            repsheet_redis {redis};
            repsheet_sync_interval 100ms;
            repsheet on;
            set_real_ip_from 127.0.0.1;
            real_ip_header X-Real-IP;
            server {
                listen 127.0.0.1:{port};
                # Static, so Repsheet's access phase runs (a `return` would
                # answer before it).
                location / { }
                location = /metrics { repsheet off; repsheet_metrics; }
            }
        """)
        wait_for(lambda: metrics(n).get("repsheet_sync_up") == 1, message="sync")
        assert feeds.once(tor=True).returncode == 0
        wait_for(lambda: n.get("/", headers={"X-Real-IP": "45.0.9.200"}).status_code == 403,
                 message="DROP block to sync")
        assert n.get("/", headers={"X-Real-IP": "46.0.0.1"}).status_code != 403  # marked
        assert n.get("/", headers={"X-Real-IP": "47.0.0.1"}).status_code != 403
        assert metrics(n)['repsheet_requests_total{decision="mark"}'] == 1

    def test_daemon_metrics(self, feeds, r):
        port = free_port()
        proc = Proc(feeds.tmp, "feeds", feeds.args(tor=True), metrics_port=port)
        try:
            wait_for(lambda: proc.metric(
                'repsheet_feeds_decisions{feed="tor-exits",action="mark"}') == 400,
                timeout=15, message="tor decisions")
            m = proc.metrics()
            assert m['repsheet_feeds_entries{feed="spamhaus-drop",action="block"}'] == 601
            assert m['repsheet_feeds_added_total{feed="spamhaus-drop",action="block"}'] == 601
            assert m['repsheet_feeds_last_success_timestamp_seconds{feed="tor-exits",action="mark"}'] > 0
        finally:
            proc.stop()

    def test_bad_flags_are_rejected(self, feeds):
        for flags in (["--spamhaus-drop", "allow"], ["--tor-exits-refresh", "10s"],
                      ["--protect", "/no/such/file"], ["--min-prefix-v4", "33"],
                      ["--spamhaus-drop", "off"]):
            p = subprocess.run([binary("feeds"), "--once", *flags], capture_output=True,
                               text=True, timeout=30)
            assert p.returncode != 0, flags
