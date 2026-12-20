"""Exercise durable blocklist snapshots through real DNS and management HTTP."""
import http.client
import json
from pathlib import Path
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote

BINARY = (Path(sys.argv[1]) if len(sys.argv) > 1 else Path("zig-out/bin/VoidDNS")).resolve()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run():
    with tempfile.TemporaryDirectory(prefix="voiddns-lists-") as directory:
        base = Path(directory)
        key = base / "api.key"
        key.write_text("lists-integration-key")
        key.chmod(0o600)
        first, second = base / "first.txt", base / "second.txt"
        first.write_text("common.test\nfirst.test\n")
        second.write_text("common.test\nsecond.test\n")
        dns_port, api_port = free_port(), free_port()
        document = {
            "schema_version": 2,
            "api": {"listen": {"address": "127.0.0.1", "port": api_port}, "key_file": str(key), "file_root": str(base)},
            "ui": {},
            "dns": {"listen": {"address": "127.0.0.1", "port": dns_port}},
            "upstream": {"servers": [{"address": "127.0.0.1", "port": free_port()}], "timeout_ms": 50},
            "blocks": {"lists": [
                {"id": "first", "source": {"kind": "file", "value": "first.txt"}, "format": "domains"},
                {"id": "second", "source": {"kind": "file", "value": "second.txt"}, "format": "domains"},
                {"id": "missing", "source": {"kind": "file", "value": "missing.txt"}, "format": "domains"},
            ]},
        }
        config = base / "config.json"
        config.write_text(json.dumps(document))
        database, lists = base / "history.sqlite3", base / "lists.sqlite3"
        proc = None
        upstream = None

        def api(path, method="GET", body=None, etag=None, authenticated=True):
            conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5)
            headers = {"X-API-Key": "lists-integration-key"} if authenticated else {}
            if etag:
                headers["If-Match"] = etag
            if body is not None:
                headers["Content-Type"] = "application/json"
            conn.request(method, "/api/v1" + path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            result = response.status, dict(response.getheaders()), json.loads(response.read())
            conn.close()
            return result

        def start():
            nonlocal proc
            with open(base / "stderr.log", "ab") as log:
                proc = subprocess.Popen([str(BINARY), "--config", str(config), "--database", str(database), "--lists-database", str(lists), "--control-stdin"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=log)
            for _ in range(200):
                assert proc.poll() is None, (base / "stderr.log").read_text()
                try:
                    if api("/status")[0] == 200:
                        return
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(0.025)
            raise AssertionError("startup timeout")

        def stop():
            proc.communicate(b"quit\n", timeout=15)
            assert proc.returncode == 0, (base / "stderr.log").read_text()

        def source(id):
            status, _, data = api("/blocklists/" + id)
            assert status == 200, data
            return data

        def mutate(path, method="POST", body=None):
            _, headers, _ = api("/status")
            etag = next(v for k, v in headers.items() if k.lower() == "etag")
            status, _, operation = api(path, method, body, etag)
            await_operation(status, operation)

        def await_operation(status, operation):
            assert status == 202, operation
            for _ in range(200):
                _, _, result = api("/operations/" + str(operation["operation"]["id"]))
                if result["status"] != "running":
                    assert result["status"] == "succeeded", result
                    return
                time.sleep(0.025)
            raise AssertionError("operation timeout")

        def answer(name, tcp=False, qtype=1):
            wire = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"
            packet = struct.pack("!6H", 321, 0x100, 1, 0, 0, 0) + wire + struct.pack("!HH", qtype, 1)
            if tcp:
                with socket.create_connection(("127.0.0.1", dns_port), timeout=2) as sock:
                    sock.sendall(struct.pack("!H", len(packet)) + packet)
                    def receive(count):
                        result = b""
                        while len(result) < count:
                            chunk = sock.recv(count - len(result))
                            assert chunk, "incomplete TCP DNS response"
                            result += chunk
                        return result
                    return receive(struct.unpack("!H", receive(2))[0])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2)
                sock.sendto(packet, ("127.0.0.1", dns_port))
                return sock.recv(65535)

        def blocked(name, tcp=False):
            response = answer(name, tcp)
            return struct.unpack("!H", response[6:8])[0] == 1 and response[-4:] == b"\0\0\0\0"

        def imported(name):
            status, _, result = api("/policy/check?name=" + name)
            assert status == 200, result
            return result["imported_block"]

        def browse(id="first", query=""):
            status, _, result = api("/blocklists/" + id + "/domains" + ("?" + query if query else ""))
            assert status == 200, result
            return result

        def matches(*names):
            status, _, result = api("/blocklists/matches", "POST", {"domains": list(names)})
            assert status == 200, result
            return result

        try:
            start()
            mutate("/blocklists/refresh")
            assert source("first")["status"]["state"] == "active"
            assert source("missing")["status"]["state"] == "unavailable"
            # Refresh configuration exists only at blocks.refresh, never on a source.
            assert "refresh" not in source("first")
            _, headers, _ = api("/status")
            etag = next(v for k, v in headers.items() if k.lower() == "etag")
            granular = {"id": "granular", "enabled": False, "source": {"kind": "file", "value": "first.txt"}, "format": "domains", "refresh": {"interval_seconds": 60}}
            assert api("/blocklists", "POST", granular, etag)[0] == 400
            invalid_document = json.loads(json.dumps(document))
            invalid_document["blocks"]["lists"][0]["refresh"] = {}
            assert api("/config/validate", "POST", invalid_document)[0] == 400
            assert blocked("first.test") and blocked("common.test")
            assert json.loads(config.read_text())["blocks"]["lists"][2].get("enabled", True)
            assert api("/blocklists/first/domains", authenticated=False)[0] == 401
            assert api("/blocklists/matches", "POST", {"domains": []}, authenticated=False)[0] == 401
            page = browse(query="limit=1")
            assert page["items"] == ["common.test"] and page["next_cursor"]
            assert page["snapshot"]["kind"] == "active" and page["snapshot"]["active"]
            assert browse(query="limit=1&after=" + quote(page["next_cursor"], safe=""))["items"] == ["first.test"]
            assert browse(query="domain=FIRST.test.")["items"] == ["first.test"]
            assert browse(query="prefix=COM")["items"] == ["common.test"]
            assert browse(query="prefix=FIRST.")["items"] == ["first.test"]
            assert browse(query="prefix=first-")["items"] == []
            assert browse(query="domain=absent.test")["items"] == []
            assert browse(query="snapshot=saved")["snapshot"]["active"]
            membership = matches("COMMON.test.", "common.test", "absent.test")
            assert [s["id"] for s in membership["sources"]] == ["first", "second"]
            assert membership["matches"] == [
                {"domain": "common.test", "source_ids": ["first", "second"], "rules": [
                    {"source_id": "first", "domain": "common.test", "match_kind": "exact"},
                    {"source_id": "second", "domain": "common.test", "match_kind": "exact"},
                ]},
                {"domain": "absent.test", "source_ids": [], "rules": []},
            ]
            assert matches()["matches"] == [] and matches()["sources"] == []
            assert len(matches(*(["COMMON.test."] * 100))["matches"]) == 1
            with sqlite3.connect(lists) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("UPDATE lists SET domain_count=999 WHERE id='first'")
                # The HTTP reader must not use the writer connection or mutex.
                assert browse(query="snapshot=saved")["snapshot"]["domain_count"] == 2
                assert blocked("first.test")
                db.rollback()
            policy = api("/policy/check?name=COMMON.test.")[2]
            assert [s["id"] for s in policy["matching_sources"]] == ["first", "second"]
            assert policy["membership_generation"] == membership["generation"]
            for query in ("limit=0", "limit=101", "limit=-1", "limit=+1", "limit=1&limit=2", "domain=a.test&prefix=a", "domain=*.test", "prefix=a..", "prefix=%C3%A9", "prefix=", "snapshot=other"):
                assert api("/blocklists/first/domains?" + query)[0] == 400, query
            assert api("/blocklists/matches", "POST", {"domains": ["a.test"] * 101})[0] == 400
            assert api("/blocklists/matches", "POST", {"domains": ["*.test"]})[0] == 400
            assert api("/blocklists/matches", "POST", {"domains": ["127.0.0.1"]})[0] == 400
            assert api("/blocklists/matches", "POST", {"domains": [], "extra": True})[0] == 400
            assert api("/blocklists/matches", "POST", {"domains": [123]})[0] == 400
            assert api("/blocklists/matches", "POST", {"domains": ["a" * 64 + ".test"]})[0] == 400
            for query in ("", "snapshot=saved"):
                status, _, error = api("/blocklists/missing/domains?" + query)
                assert status == 404 and error["error"]["message"] == "SnapshotUnavailable"
            for query in ("snapshot=saved", "prefix=first"):
                assert api("/blocklists/first/domains?" + query + "&after=" + quote(page["next_cursor"], safe=""))[0] == 409
            assert api("/blocklists/second/domains?after=" + quote(page["next_cursor"], safe=""))[0] == 409
            first.write_text("common.test\nfirst.test\nnew.test\n")
            mutate("/blocklists/first/refresh")
            assert api("/blocklists/first/domains?after=" + quote(page["next_cursor"], safe=""))[0] == 409
            assert matches("common.test")["generation"] > membership["generation"]
            # A durable commit can precede publication. Saved reads must not
            # claim this content is the active snapshot used by DNS.
            with sqlite3.connect(lists) as db:
                db.execute("DELETE FROM list_domains WHERE list_id='first'")
                db.execute("INSERT INTO domains(name) VALUES('saved-only.test')")
                db.execute("INSERT INTO list_domains(list_id,domain_id,name) SELECT 'first',id,name FROM domains WHERE name='saved-only.test'")
                db.execute("UPDATE lists SET version=lower(hex(randomblob(16))),domain_count=1 WHERE id='first'")
            saved_page = browse(query="snapshot=saved")
            assert saved_page["items"] == ["saved-only.test"] and not saved_page["snapshot"]["active"]
            active_page = browse(query="snapshot=active")
            assert active_page["items"] == ["common.test", "first.test", "new.test"]
            status, _, active_preview = api("/blocklists/first/preview?enabled=false")
            assert status == 200 and active_preview["snapshot"] == {
                "kind": "active", "version": active_page["snapshot"]["version"],
            }, active_preview
            assert matches("saved-only.test")["matches"][0]["source_ids"] == []
            assert blocked("first.test")
            mutate("/blocklists/first/refresh")
            # Disabled definitions retain compatible saved data, never active membership.
            document["blocks"]["lists"][0]["enabled"] = False
            document["allows"] = {"domains": ["common.test"]}
            config.write_text(json.dumps(document))
            mutate("/config/reload")
            disabled = browse()
            assert disabled["snapshot"]["kind"] == "saved" and not disabled["snapshot"]["active"]
            assert disabled["items"] == ["common.test", "first.test", "new.test"]
            assert api("/blocklists/first/domains?snapshot=active")[0] == 404
            policy = api("/policy/check?name=common.test")[2]
            assert policy["reason"] == "explicit_allow" and policy["imported_block"]
            assert [s["id"] for s in policy["matching_sources"]] == ["second"]
            assert matches("common.test")["matches"][0]["source_ids"] == ["second"]
            document["blocks"]["lists"][0]["enabled"] = True
            del document["allows"]
            config.write_text(json.dumps(document))
            mutate("/config/reload")
            document["blocks"]["lists"].append({"id": "matches", "enabled": False, "source": {"kind": "file", "value": "missing.txt"}, "format": "domains"})
            config.write_text(json.dumps(document))
            mutate("/config/reload")
            assert source("matches")["status"]["state"] == "unavailable"
            assert api("/blocklists/matches", "PUT", {})[0] == 428
            mutate("/blocklists/matches", "DELETE")
            assert matches("common.test")["matches"][0]["source_ids"] == ["first", "second"]
            stop()
            # Downgrade the durable fixture to the old schema, then restart with
            # missing sources: migration must retain the last successful content.
            with sqlite3.connect(lists) as db:
                db.execute("PRAGMA foreign_keys=OFF")
                db.execute("ALTER TABLE lists RENAME TO lists_v2")
                db.execute("CREATE TABLE lists(id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind='block'),fingerprint TEXT NOT NULL,last_success_at_ms INTEGER NOT NULL)")
                db.execute("INSERT INTO lists SELECT id,kind,fingerprint,last_success_at_ms FROM lists_v2")
                db.execute("ALTER TABLE list_domains RENAME TO list_domains_v2")
                db.execute("CREATE TABLE list_domains(list_id TEXT NOT NULL REFERENCES lists(id) ON DELETE CASCADE,domain_id INTEGER NOT NULL REFERENCES domains(id),PRIMARY KEY(list_id,domain_id)) WITHOUT ROWID")
                db.execute("INSERT INTO list_domains SELECT list_id,domain_id FROM list_domains_v2")
                db.execute("DROP TABLE list_domains_v2")
                db.execute("DROP TABLE lists_v2")
                db.execute("PRAGMA user_version=1")
            first.unlink()
            second.unlink()
            start()
            with sqlite3.connect(lists) as db:
                assert db.execute("PRAGMA user_version").fetchone()[0] == 3
            # Warm restart serves migrated SQLite snapshots immediately without source I/O.
            health = source("first")["status"]
            assert health["state"] == "active" and health["domain_count"] == 3
            assert blocked("first.test") and blocked("second.test")
            assert browse()["snapshot"]["active"] and browse(query="snapshot=saved")["snapshot"]["active"]
            mutate("/blocklists/refresh")
            health = source("first")["status"]
            assert health["state"] == "degraded" and health["domain_count"] == 3 and health["last_error"]
            degraded = matches("common.test")
            assert [s["status"]["state"] for s in degraded["sources"]] == ["degraded", "degraded"]
            assert blocked("common.test")
            first.write_text("")
            mutate("/blocklists/first/refresh")
            assert source("first")["status"]["domain_count"] == 0
            assert browse()["items"] == [] and browse()["snapshot"]["domain_count"] == 0
            assert matches("first.test")["matches"][0]["source_ids"] == []
            assert not imported("first.test") and blocked("common.test")
            mutate("/blocklists/second", "DELETE")
            assert not imported("common.test")
            # Recreate successful content, then ensure a changed definition cannot reuse it.
            first.write_text("restored.test\n")
            mutate("/blocklists/first/refresh")
            assert blocked("restored.test")
            stop()
            saved = json.loads(config.read_text())
            saved["blocks"]["lists"][0]["source"]["value"] = "different-missing.txt"
            config.write_text(json.dumps(saved))
            start()
            assert source("first")["status"]["state"] == "unavailable"
            assert not imported("restored.test")
            assert api("/blocklists/first/domains?snapshot=saved")[0] == 404
            stop()
            with sqlite3.connect(lists) as db:
                assert db.execute("SELECT count(*) FROM lists WHERE id='second'").fetchone()[0] == 0
            assert lists.stat().st_mode & 0o077 == 0
            # Exercise real timer admission, disabled snapshots, backoff and recovery.
            first.write_text("scheduled-old.test\n")
            saved["blocks"] = {
                "refresh": {"interval_seconds": 2, "jitter_percent": 0, "retry_initial_seconds": 2, "retry_max_seconds": 8},
                "lists": [{"id": "first", "enabled": False, "source": {"kind": "file", "value": "first.txt"}, "format": "domains"}],
            }
            config.write_text(json.dumps(saved))
            start()

            def await_source(predicate):
                deadline = time.monotonic() + 12
                while time.monotonic() < deadline:
                    current = source("first")["status"]
                    if predicate(current):
                        return current
                    time.sleep(0.05)
                raise AssertionError(("scheduled refresh timeout", current))

            initial = await_source(lambda status: status["snapshot_domain_count"] == 1 and status["last_attempt_at_ms"] is not None)
            assert initial["active_domain_count"] == 0
            assert initial["next_refresh_at_ms"]
            first.write_text("scheduled-new.test\nshared.test\n")
            updated = await_source(lambda s: s["snapshot_domain_count"] == 2)
            assert updated["last_success_at_ms"] > initial["last_success_at_ms"]
            assert not imported("scheduled-new.test")
            assert browse()["items"] == ["scheduled-new.test", "shared.test"]
            assert matches("scheduled-new.test")["sources"] == []
            first.write_text("||invalid.test^\n")
            failed = await_source(lambda s: s["consecutive_failures"] >= 1)
            assert failed["state"] == "degraded" and failed["last_success_at_ms"] == updated["last_success_at_ms"]
            assert failed["next_refresh_at_ms"] > failed["last_completed_at_ms"]
            assert browse()["items"] == ["scheduled-new.test", "shared.test"]
            first.write_text("recovered.test\n")
            recovered = await_source(lambda s: s["consecutive_failures"] == 0 and s["last_success_at_ms"] > updated["last_success_at_ms"])
            assert recovered["snapshot_domain_count"] == 1 and not imported("recovered.test")
            # Manual-only stops timer refreshes without disabling manual refresh.
            saved["blocks"]["refresh"]["enabled"] = False
            config.write_text(json.dumps(saved))
            mutate("/config/reload")
            assert source("first")["status"]["next_refresh_at_ms"] is None
            first.write_text("manual-only.test\n")
            time.sleep(3)
            assert browse()["items"] == ["recovered.test"]
            mutate("/blocklists/first/refresh")
            assert browse()["items"] == ["manual-only.test"] and not imported("manual-only.test")
            # Re-enable policy participation; publication exposes the complete set.
            saved["blocks"]["lists"][0]["enabled"] = True
            config.write_text(json.dumps(saved))
            mutate("/config/reload")
            assert blocked("manual-only.test")
            saved["blocks"]["refresh"]["enabled"] = True
            config.write_text(json.dumps(saved))
            mutate("/config/reload")
            first.write_text("enabled-timer.test\n")
            await_source(lambda s: s["active_domain_count"] == 1 and s["last_success_at_ms"] > recovered["last_success_at_ms"] and imported("enabled-timer.test"))
            assert blocked("enabled-timer.test") and not imported("manual-only.test")
            stop()
            # Explicit opt-in suffix rules survive refresh, disable/re-enable,
            # restart fallback and coexist with exact memberships of the same name.
            suffix = base / "suffix.txt"
            suffix.write_text("PARENT.test.\nnested.parent.test\ncommon.test\n")
            first.write_text("parent.test\n")
            saved = json.loads(config.read_text())
            saved["blocks"] = {"refresh": {"enabled": False}, "lists": [
                {"id": "first", "source": {"kind": "file", "value": "first.txt"}, "format": "domains"},
            ]}
            class Upstream(socketserver.BaseRequestHandler):
                def handle(self):
                    packet, sock = self.request
                    response = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:]
                    response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\xc0\x00\x02\x01"
                    sock.sendto(response, self.client_address)
            upstream = socketserver.ThreadingUDPServer(("127.0.0.1", 0), Upstream)
            threading.Thread(target=upstream.serve_forever, daemon=True).start()
            saved["upstream"] = {"servers": [{"address": "127.0.0.1", "port": upstream.server_address[1]}], "timeout_ms": 1000}
            config.write_text(json.dumps(saved))
            start()
            mutate("/blocklists/first/refresh")
            assert not blocked("child.parent.test")
            mutate("/blocklists", "POST", {
                "id": "suffix", "source": {"kind": "file", "value": "suffix.txt"},
                "format": "wildcard_domains",
            })
            assert source("suffix")["format"] == "wildcard_domains"
            assert browse("suffix")["items"] == ["common.test", "nested.parent.test", "parent.test"]
            assert browse("suffix")["snapshot"]["match_kind"] == "suffix"
            assert browse("first")["snapshot"]["match_kind"] == "exact"
            assert browse("suffix", "domain=child.parent.test")["items"] == []
            for name in ("parent.test", "child.parent.test", "deep.child.parent.test", "CHILD.PARENT.test"):
                assert blocked(name), name
            assert blocked("child.parent.test", tcp=True)
            for name in ("badparent.test", "parent.test.evil"):
                assert not blocked(name) and not imported(name), name
                assert answer(name)[-4:] == b"\xc0\x00\x02\x01", name
            match = matches("deep.nested.parent.test")["matches"][0]
            assert match["source_ids"] == ["suffix"]
            assert match["rules"] == [{"source_id": "suffix", "domain": "nested.parent.test", "match_kind": "suffix"}]
            policy = api("/policy/check?name=child.parent.test")[2]
            assert not policy["exact"] and policy["reason"] == "imported_blocklist"
            assert policy["matching_sources"][0]["matched_domain"] == "parent.test"
            assert policy["matching_sources"][0]["match_kind"] == "suffix"
            assert matches("parent.test")["matches"][0]["source_ids"] == ["first", "suffix"]
            # Allows and local records keep their existing precedence and remain exact.
            mutate("/domains", "POST", {"domain": "allowed.parent.test", "action": "allow"})
            assert api("/policy/check?name=allowed.parent.test")[2]["reason"] == "explicit_allow"
            assert not blocked("allowed.parent.test") and blocked("child.allowed.parent.test")
            mutate("/records", "POST", {"name": "local.parent.test", "type": "A", "addresses": ["192.0.2.123"]})
            assert api("/policy/check?name=local.parent.test")[2]["reason"] == "local_record"
            assert blocked("child.local.parent.test")
            mutate("/domains", "POST", {"domain": "local.parent.test", "action": "block"})
            assert blocked("local.parent.test")
            # Malformed refresh must keep the complete last-known-good suffix set.
            suffix.write_text("new.test\n*.invalid.test\n")
            mutate("/blocklists/suffix/refresh")
            assert source("suffix")["status"]["state"] == "degraded"
            assert blocked("child.parent.test") and not imported("new.test")
            stop()
            suffix.unlink()
            start()
            assert source("suffix")["status"]["state"] == "active"
            assert blocked("child.parent.test")
            assert browse("suffix", "snapshot=saved")["snapshot"]["match_kind"] == "suffix"
            mutate("/blocklists/suffix/refresh")
            assert source("suffix")["status"]["state"] == "degraded"
            assert blocked("child.parent.test")
            # Disabling removes only suffix contributions; exact rows still work.
            suffix_definition = {
                "id": "suffix", "enabled": False,
                "source": {"kind": "file", "value": "suffix.txt"}, "format": "wildcard_domains",
            }
            mutate("/blocklists/suffix", "PUT", suffix_definition)
            assert blocked("parent.test") and not imported("child.parent.test")
            assert matches("parent.test")["matches"][0]["source_ids"] == ["first"]
            assert browse("suffix")["snapshot"]["match_kind"] == "suffix"
            suffix_definition["enabled"] = True
            mutate("/blocklists/suffix", "PUT", suffix_definition)
            assert blocked("child.parent.test")
            mutate("/blocklists/first", "DELETE")
            assert blocked("parent.test")
            suffix.write_text("")
            mutate("/blocklists/suffix/refresh")
            assert not imported("parent.test") and not imported("child.parent.test")
            assert browse("suffix")["items"] == [] and browse("suffix")["snapshot"]["match_kind"] == "suffix"
            # A format change cannot reinterpret incompatible saved snapshots.
            suffix_definition["format"] = "domains"
            suffix.unlink()
            mutate("/blocklists/suffix", "PUT", suffix_definition)
            assert source("suffix")["status"]["state"] == "unavailable"
            assert api("/blocklists/suffix/domains?snapshot=saved")[0] == 404
            stop()

            # Isolate preview from earlier DNS traffic and seed historical rows
            # at fixed relative times, including tied timestamps at the scan cap.
            database = base / "preview-history.sqlite3"
            lists = base / "preview-lists.sqlite3"
            first.write_text("parent.test\n")
            suffix.write_text("parent.test\nnested.parent.test\n")
            empty = base / "empty.txt"
            empty.write_text("")
            suffix_definition["format"] = "wildcard_domains"
            saved["records"] = [{"name": "local.parent.test", "type": "A", "addresses": ["192.0.2.123"]}]
            saved["allows"] = {"domains": ["allowed.parent.test", "both.parent.test"]}
            saved["blocks"] = {
                "refresh": {"enabled": False},
                "domains": ["both.parent.test"],
                "lists": [
                    {"id": "exact", "source": {"kind": "file", "value": "first.txt"}, "format": "domains"},
                    suffix_definition,
                    {"id": "empty", "source": {"kind": "file", "value": "empty.txt"}, "format": "domains"},
                    {"id": "no-saved", "enabled": False, "source": {"kind": "file", "value": "missing.txt"}, "format": "domains"},
                    {"id": "no-active", "source": {"kind": "file", "value": "missing.txt"}, "format": "domains"},
                ],
            }
            config.write_text(json.dumps(saved))
            start()
            mutate("/blocklists/refresh")

            def preview(id="suffix", enabled=False, window=None):
                path = f"/blocklists/{id}/preview?enabled={str(enabled).lower()}"
                if window:
                    path += "&window=" + window
                status, headers, result = api(path)
                assert status == 200, (status, result)
                headers = {k.lower(): v for k, v in headers.items()}
                assert headers["etag"] and headers["cache-control"] == "no-store"
                assert result["source_id"] == id and result["enabled"] is enabled
                assert result["to_ms"] - result["from_ms"] == (7 if window == "7d" else 1) * 86_400_000
                return headers["etag"], result

            assert api("/blocklists/suffix/preview?enabled=false", authenticated=False)[0] == 401
            for id, enabled in (("no-saved", "true"), ("no-active", "false")):
                status, _, error = api(f"/blocklists/{id}/preview?enabled={enabled}")
                assert status == 409 and error["error"]["message"] == "SnapshotUnavailable", error
            _, no_history = preview()
            assert no_history["evaluated_queries"] == 0 and not no_history["history_limited"], no_history
            assert no_history["affected_domains"] == 0 and no_history["domains"] == [], no_history

            now = int(time.time() * 1000)
            recent = now - 60_000

            def history(db, rows):
                # The resolution is deliberately not the current policy decision.
                db.executemany(
                    "INSERT INTO requests(client_id,received_at_ms,domain,query_type,query_class,"
                    "transport,resolution,duration_us) VALUES(?,?,?,?,1,'udp',?,0)",
                    rows,
                )

            with sqlite3.connect(database) as db:
                db.executemany(
                    "INSERT INTO clients(id,ip_address,first_seen_at_ms,last_seen_at_ms) VALUES(?,?,?,?)",
                    [(1, "192.0.2.11", recent, recent), (2, "192.0.2.12", recent, recent)],
                )
                history(db, [
                    (1, recent, name, 1, "forwarded") for name in (
                        "parent.test", "deep.nested.parent.test", "deep.nested.parent.test",
                        "child.parent.test", "allowed.parent.test", "both.parent.test",
                        "local.parent.test", "unrelated.test",
                    )
                ])
                history(db, [
                    (2, recent, "deep.nested.parent.test", 1, "cached"),
                    (1, recent, "local.parent.test", 28, "local"),
                    (1, now - 2 * 86_400_000, "old.parent.test", 1, "blocked"),
                    (1, recent, "rejected.parent.test", 1, "rejected"),
                    (1, recent, None, 1, "forwarded"),
                    (1, recent, "missing-type.parent.test", None, "forwarded"),
                ])

            _, zero = preview("empty")
            assert zero["snapshot"]["kind"] == "active" and zero["snapshot"]["version"]
            assert zero["evaluated_queries"] == 10 and zero["newly_unblocked_queries"] == 0, zero
            assert zero["affected_clients"] == zero["affected_domains"] == 0 and zero["domains"] == [], zero
            stale_tag, disable = preview()
            assert disable["snapshot"]["kind"] == "active" and disable["snapshot"]["version"]
            assert disable["evaluated_queries"] == 10 and not disable["history_limited"], disable
            assert (disable["newly_blocked_queries"], disable["newly_unblocked_queries"]) == (0, 5), disable
            assert (disable["affected_clients"], disable["affected_domains"]) == (2, 3), disable
            expected_domains = [
                {"domain": name, "newly_blocked_queries": 0, "newly_unblocked_queries": count, "affected_clients": clients}
                for name, count, clients in (
                    ("deep.nested.parent.test", 3, 2), ("child.parent.test", 1, 1), ("local.parent.test", 1, 1),
                )
            ]
            assert disable["domains"] == expected_domains, disable
            _, week = preview(window="7d")
            assert week["evaluated_queries"] == 11 and week["newly_unblocked_queries"] == 6, week
            assert [r["domain"] for r in week["domains"]] == [r["domain"] for r in expected_domains] + ["old.parent.test"], week

            suffix.write_text("parent.test\nnested.parent.test\nrefresh-only.test\n")
            mutate("/blocklists/suffix/refresh")
            disabled_suffix = dict(suffix_definition, enabled=False)
            assert api("/blocklists/suffix", "PUT", disabled_suffix, stale_tag)[0] == 412
            fresh_tag, refreshed = preview()
            assert fresh_tag != stale_tag and refreshed["snapshot"] != disable["snapshot"], refreshed
            status, _, operation = api("/blocklists/suffix", "PUT", disabled_suffix, fresh_tag)
            await_operation(status, operation)
            saved_after_disable = browse("suffix", "snapshot=saved")["snapshot"]
            suffix.unlink()
            _, enable = preview(enabled=True)
            assert enable["snapshot"] == {
                "kind": "saved", "version": saved_after_disable["version"],
            }, enable
            assert enable["evaluated_queries"] == 10 and not enable["history_limited"], enable
            assert (enable["newly_blocked_queries"], enable["newly_unblocked_queries"]) == (5, 0), enable
            assert (enable["affected_clients"], enable["affected_domains"]) == (2, 3), enable
            assert enable["domains"] == [
                dict(row, newly_blocked_queries=row["newly_unblocked_queries"], newly_unblocked_queries=0)
                for row in expected_domains
            ], enable

            empty_definition = {"id": "empty", "enabled": False, "source": {"kind": "file", "value": "empty.txt"}, "format": "domains"}
            mutate("/blocklists/empty", "PUT", empty_definition)
            _, empty_enable = preview("empty", enabled=True)
            assert empty_enable["snapshot"]["kind"] == "saved" and empty_enable["snapshot"]["version"]
            assert empty_enable["evaluated_queries"] == 10 and empty_enable["newly_blocked_queries"] == 0, empty_enable
            assert empty_enable["affected_domains"] == 0 and empty_enable["domains"] == [], empty_enable

            # Both excluded hits would change the count if either sort key were
            # ignored. Insert the older timestamp last to separate time from ID.
            newest = recent + 1
            with sqlite3.connect(database) as db:
                history(db, [(1, newest, "tied-out.parent.test", 1, "forwarded")])
                history(db, ((1, newest, f"d{i:02}.parent.test", 1, "forwarded") for i in reversed(range(52))))
                history(db, [(2, newest, "d51.parent.test", 1, "forwarded")])
                history(db, ((1, newest, "unrelated.test", 1, "forwarded") for _ in range(20_000 - 53)))
                history(db, [(1, recent, "older-out.parent.test", 1, "forwarded")])
            capped_tag, capped = preview(enabled=True)
            assert capped["evaluated_queries"] == 20_000 and capped["history_limited"], capped
            assert capped["newly_blocked_queries"] == 53 and capped["affected_domains"] == 52, capped
            assert capped["affected_clients"] == 2, capped
            assert [row["domain"] for row in capped["domains"]] == ["d51.parent.test"] + [
                f"d{i:02}.parent.test" for i in range(49)
            ], capped

            # Read-only previews must leave both the file and live answers alone.
            config_before = config.read_bytes()
            assert not blocked("child.parent.test") and blocked("parent.test")
            unchanged_tag, _ = preview(enabled=True)
            assert unchanged_tag == capped_tag and config.read_bytes() == config_before
            assert not blocked("child.parent.test") and blocked("parent.test")
            status, _, operation = api("/blocklists/suffix", "PUT", suffix_definition, unchanged_tag)
            await_operation(status, operation)
            assert blocked("child.parent.test")
            config_before = config.read_bytes()
            preview()
            assert config.read_bytes() == config_before
            assert blocked("child.parent.test") and blocked("parent.test")
            assert answer("local.parent.test")[-4:] == b"\xc0\x00\x02\x7b"
            local_aaaa = answer("local.parent.test", qtype=28)
            assert struct.unpack_from("!H", local_aaaa, 6)[0] == 1 and local_aaaa[-16:] == bytes(16)
            assert blocked("both.parent.test") and not blocked("allowed.parent.test")
            stop()
            print("List integration passed: persistence, DNS policy, snapshot browsing, refresh, and read-only previews.")
        finally:
            if proc and proc.poll() is None:
                proc.kill()
                proc.wait()
            if upstream is not None:
                upstream.shutdown()
                upstream.server_close()


if __name__ == "__main__":
    run()
