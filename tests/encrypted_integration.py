"""Loopback DoT and DoH checks. No system trust changes or public DNS needed."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time


HOST = "resolver.test"
IP = "127.0.0.1"
QUESTION = b"\x04home\x04test\0\0\x01\0\x01"
ANSWER = b"\xc0\x0c" + struct.pack("!HHIH4B", 1, 1, 60, 4, 192, 0, 2, 10)


def response(query, ident, wrong_question=False):
    assert query == struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + QUESTION, query
    question = QUESTION.replace(b"home", b"away") if wrong_question else QUESTION
    return query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question + ANSWER


def read_exact(stream, size):
    data = stream.read(size)
    assert len(data) == size, (len(data), size)
    return data


def client_finished(conn):
    while conn.recv(4096):
        pass


def serve(listener, tls, transport, port, name, mode, ids):
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(4)
        if mode == "handshake-timeout":
            client_finished(conn)
            return
        try:
            secured = tls.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, ConnectionResetError):
            if mode not in {"wrong-name", "untrusted"}:
                raise
            return
        assert mode not in {"wrong-name", "untrusted"}, "unexpected authenticated handshake"
        with secured, secured.makefile("rb") as stream:
            for ident in ids:
                if transport == "dot":
                    size = struct.unpack("!H", read_exact(stream, 2))[0]
                    answer = response(read_exact(stream, size), ident, mode == "wrong-question")
                    if mode == "read-timeout":
                        client_finished(secured)
                        return
                    frame = struct.pack("!H", len(answer)) + answer
                    for segment in (frame[:1], frame[1:9], frame[9:]):
                        secured.sendall(segment)
                    continue

                assert stream.readline() == b"POST /dns-query?source=test HTTP/1.1\r\n"
                headers = {}
                while (line := stream.readline()) != b"\r\n":
                    header, value = line.split(b":", 1)
                    headers[header.lower()] = value.strip()
                assert headers[b"host"] == f"{name}:{port}".encode()
                for key in (b"accept", b"content-type"):
                    assert headers[key] == b"application/dns-message"
                answer = response(read_exact(stream, int(headers[b"content-length"])), 0)
                if mode == "read-timeout":
                    client_finished(secured)
                    return
                if mode == "redirect":
                    secured.sendall(b"HTTP/1.1 302 Found\r\nLocation: https://redirect.test/dns-query\r\nContent-Length: 0\r\n\r\n")
                    return
                if mode == "wrong-id":
                    answer = b"\x00\x17" + answer[2:]
                media_type = "text/plain" if mode == "media-type" else "application/dns-message"
                head = f"HTTP/1.1 200 OK\r\nContent-Type: {media_type}\r\n".encode()
                if mode in {"chunked", "oversized-chunked"}:
                    if mode == "oversized-chunked":
                        answer = b"x" * 65536
                    chunks = [answer[:13], answer[13:]]
                    wire = b"".join(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n" for chunk in chunks)
                    secured.sendall(head + b"Transfer-Encoding: chunked\r\n\r\n" + wire + b"0\r\n\r\n")
                    continue
                size = 65536 if mode == "oversized" else len(answer)
                secured.sendall(head + f"Content-Length: {size}\r\n\r\n".encode())
                if mode != "oversized":
                    secured.sendall(answer)


def check(probe, base, tls, transport, mode, expected, ids=(123,)):
    seen_names = []
    tls.set_servername_callback(lambda _conn, server_name, _ctx: seen_names.append(server_name))
    with socket.socket() as listener, socket.socket(type=socket.SOCK_DGRAM) as udp:
        listener.bind((IP, 0))
        listener.listen()
        listener.settimeout(4)
        port = listener.getsockname()[1]
        udp.bind((IP, port))
        udp.setblocking(False)
        name = "wrong.test" if mode == "wrong-name" else HOST
        endpoint = (
            {"transport": "dot", "address": IP, "port": port, "tls_name": name + "."}
            if transport == "dot"
            else {"transport": "doh", "bootstrap_address": IP, "url": f"https://{name}:{port}/dns-query?source=test"}
        )
        path = base / "voiddns.json"
        path.write_text(json.dumps({
            "schema_version": 2, "api": {"enabled": False}, "ui": {"enabled": False},
            "upstream": {"servers": [endpoint], "timeout_ms": 300 if mode.endswith("timeout") else 2000},
        }))
        trust = "-" if mode == "untrusted" else str(base / "test.pem")
        with ThreadPoolExecutor(max_workers=1) as executor:
            server = executor.submit(serve, listener, tls, transport, port, name, mode, ids)
            result = subprocess.run([probe, str(path), trust, *map(str, ids)], timeout=5, capture_output=True, text=True)
            server.result(timeout=5)
        assert result.returncode == 0 and result.stdout.splitlines() == expected, (transport, mode, result)
        assert seen_names == ([] if mode == "handshake-timeout" else [name]), (mode, seen_names)
        try:
            datagram = udp.recv(65535)
        except BlockingIOError:
            pass
        else:
            raise AssertionError(("plaintext traffic", transport, mode, datagram))


def settings_roundtrip(app, base):
    key = base / "api.key"
    key.write_text("test-key")
    key.chmod(0o600)
    with socket.socket() as dns, socket.socket() as api, socket.socket() as upstream:
        for sock in (dns, api, upstream):
            sock.bind((IP, 0))
        dns_port, api_port, upstream_port = (s.getsockname()[1] for s in (dns, api, upstream))
        dns.close()
        api.close()
        upstream.listen()
        upstream.settimeout(4)
        endpoint = {"transport": "dot", "address": IP, "port": upstream_port, "tls_name": HOST}
        doh = {"transport": "doh", "url": f"https://{HOST}/dns-query", "bootstrap_address": IP}
        config = base / "voiddns.json"
        config.write_text(json.dumps({
            "schema_version": 2, "api": {"listen": {"port": api_port}, "key_file": key.name},
            "ui": {"enabled": False}, "dns": {"listen": {"port": dns_port}},
            "upstream": {"servers": [endpoint], "timeout_ms": 1000},
            "blocks": {"domains": ["sink.test"]},
        }))

        def api_request(path, method="GET", body=None, etag=None):
            conn = http.client.HTTPConnection(IP, api_port, timeout=3)
            try:
                headers = {"X-API-Key": "test-key", "Content-Type": "application/json"}
                if etag:
                    headers["If-Match"] = etag
                conn.request(method, f"/api/v1/{path}", json.dumps(body) if body is not None else None, headers)
                response = conn.getresponse()
                return response.status, response.getheader("ETag"), json.loads(response.read())
            finally:
                conn.close()

        with subprocess.Popen([
            app, "--config", str(config), "--database", str(base / "history.sqlite3"), "--control-stdin",
        ], stdin=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                for _ in range(100):
                    assert process.poll() is None
                    try:
                        status, revision, settings = api_request("settings")
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.02)
                else:
                    raise AssertionError("settings endpoint did not become ready")
                assert status == 200 and settings["upstream"]["servers"] == [endpoint], settings

                settings["upstream"]["servers"][0]["port"] = None
                assert api_request("settings", "PUT", settings, revision)[0] == 400
                settings["upstream"]["servers"][0]["port"] = str(upstream_port)
                assert api_request("settings", "PUT", settings, revision)[0] == 400
                settings["upstream"]["servers"] = [dict(endpoint, tls_name="new.test"), doh]

                # Change the transport pool while DNS is waiting on the old TLS handshake.
                with socket.socket(type=socket.SOCK_DGRAM) as udp:
                    udp.settimeout(4)
                    udp.sendto(struct.pack("!6H", 123, 0x100, 1, 0, 0, 0) + QUESTION, (IP, dns_port))
                    stalled, _ = upstream.accept()
                    with stalled:
                        status, _, accepted = api_request("settings", "PUT", settings, revision)
                        assert status == 202, accepted
                        stalled.settimeout(3)
                        client_finished(stalled)
                operation = accepted["operation"]["id"]
                for _ in range(100):
                    _, _, operation_state = api_request(f"operations/{operation}")
                    if operation_state["status"] != "running":
                        break
                    time.sleep(0.02)
                assert operation_state["status"] == "succeeded", operation_state
                assert api_request("settings")[2] == settings
                assert json.loads(config.read_text())["upstream"] == settings["upstream"]
                with socket.socket(type=socket.SOCK_DGRAM) as udp:
                    udp.settimeout(2)
                    udp.sendto(struct.pack("!6H", 321, 0x100, 1, 0, 0, 0) +
                               QUESTION.replace(b"home", b"sink"), (IP, dns_port))
                    packet = udp.recv(65535)
                    assert packet[:2] == struct.pack("!H", 321) and packet[-4:] == bytes(4), packet
            finally:
                _, stderr = process.communicate(b"quit\n", timeout=5)
                assert process.returncode == 0, stderr.decode()


def main(probe, app):
    with tempfile.TemporaryDirectory(prefix="voiddns-encrypted-") as temp:
        base = Path(temp)
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-noenc", "-days", "2", "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
            "-keyout", str(base / "test.key"), "-out", str(base / "test.pem"),
        ], check=True, capture_output=True, timeout=5)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(base / "test.pem", base / "test.key")
        for transport in ("dot", "doh"):
            check(probe, base, tls, transport, "reuse", ["answer:123", "answer:321"], (123, 321))
            for mode in ("wrong-name", "untrusted"):
                check(probe, base, tls, transport, mode, ["TlsInitializationFailed"])
            for mode in ("handshake-timeout", "read-timeout"):
                check(probe, base, tls, transport, mode, ["Timeout"])
        check(probe, base, tls, "dot", "wrong-question", ["InvalidResponse"])
        for mode, expected in (
            ("chunked", "answer:123"), ("media-type", "InvalidResponseMediaType"),
            ("redirect", "UpstreamHttpStatus"), ("oversized", "ResponseTooLarge"),
            ("oversized-chunked", "ResponseTooLarge"), ("wrong-id", "InvalidResponse"),
        ):
            check(probe, base, tls, "doh", mode, [expected])
        settings_roundtrip(app, base)
    print("DoT and DoH loopback interoperability and settings reload passed")


if __name__ == "__main__":
    main(*sys.argv[1:])
