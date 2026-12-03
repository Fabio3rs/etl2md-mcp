import json
import os
import pathlib
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time


def wait_for(predicate, detail):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.002)
    raise AssertionError(detail)


def main(executable, generator):
    with tempfile.TemporaryDirectory(prefix="etl2md-cancel-") as temporary:
        root = pathlib.Path(temporary)
        trace = root / "capture.etl"
        output = root / "output"
        spill = root / "spill"
        output.mkdir()
        spill.mkdir()
        subprocess.run([generator, trace, "--large"], check=True, timeout=45)
        env = os.environ | {"TMP": str(spill), "TEMP": str(spill)}
        server = subprocess.Popen([executable, "mcp", "--stdio", "--input-root", root,
                                   "--output-root", output], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        replies = queue.Queue()

        def read_replies():
            for line in server.stdout:
                replies.put(line)
            replies.put(b"")

        reading = threading.Thread(target=read_replies, daemon=True)
        reading.start()

        def send(method, params, request_id=None):
            message = dict(jsonrpc="2.0", method=method, params=params)
            if request_id is not None:
                message["id"] = request_id
            server.stdin.write(json.dumps(message).encode() + b"\n")
            server.stdin.flush()

        def receive(expected_id):
            line = replies.get(timeout=20)
            assert line, ("server closed", expected_id)
            response = json.loads(line)
            assert response.get("id") == expected_id and "error" not in response, response
            return response["result"]

        def tool(name, args, request_id):
            send("tools/call", dict(name=name, arguments=args), request_id)

        def cancel(request_id):
            send("notifications/cancelled", {"requestId": request_id})

        def capture_from(result):
            assert not result["isError"], result
            return re.search(r"^Capture: (C\d+)$", result["content"][0]["text"], re.M)[1]

        try:
            send("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                    clientInfo={"name": "cancellation", "version": "1"}), 0)
            cancel(0)
            assert receive(0)["protocolVersion"] == "2025-11-25"
            send("notifications/initialized", {})

            tool("open_capture", {"path": trace.name, "storage": "disk"}, "active-open")
            wait_for(lambda: any(spill.glob("etl2md-spill-*")), "opening did not reach ingestion")
            started = time.perf_counter()
            cancel("active-open")
            send("ping", {}, 1)
            assert receive(1) == {}
            open_cancel_ms = (time.perf_counter() - started) * 1000
            assert not list(spill.iterdir()), "cancelled capture left temporary storage"

            tool("open_capture", {"path": trace.name, "storage": "disk"}, 2)
            opened = receive(2)
            capture = capture_from(opened)
            assert capture == "C1", "cancelled open consumed a capture handle"
            headers = opened["content"][0]["text"].splitlines()
            assert "Retained event headers: 2200000" in headers, headers
            folder = next(output.iterdir())

            tool("export", dict(capture=capture, view="events", max_bytes=4096,
                                filter={"event_id": 3}), 3)
            wait_for(lambda: any(folder.glob(".etl2md-export-*/events-*.md")),
                     "export did not write into staging")
            tool("close_capture", {"capture": capture}, "queued-close")
            cancel("queued-close")
            started = time.perf_counter()
            cancel(3)
            send("ping", {}, 4)
            assert receive(4) == {}
            export_cancel_ms = (time.perf_counter() - started) * 1000
            assert not list(folder.iterdir()), "cancelled export left staging or published output"

            tool("query", {"capture": capture, "view": "events", "limit": 3}, 5)
            page = receive(5)
            assert not page["isError"], page
            markdown = page["content"][0]["text"]
            artifact = output / re.search(r"^Artifact: (.+)$", markdown, re.M)[1]
            assert artifact.name == "page-1.md" and artifact.read_bytes() == markdown.encode()

            cancel(5)
            cancel("unknown-id")
            send("notifications/cancelled", {"requestId": ["bad-id"]})
            send("notifications/cancelled", {"requestId": 6, "reason": True})
            send("ping", {}, 6)
            assert receive(6) == {} and artifact.is_file()

            tool("close_capture", {"capture": capture}, 7)
            assert not receive(7)["isError"]
            assert not list(spill.iterdir()), "capture close left temporary storage"
            server.stdin.close()
            assert server.wait(timeout=10) == 0
            assert replies.get(timeout=5) == b""
            print(f"cancel to ping ms: open={open_cancel_ms:.2f}, export={export_cancel_ms:.2f}")
        finally:
            if server.poll() is None:
                server.kill()
                server.wait(timeout=5)
            reading.join(timeout=5)


if __name__ == "__main__":
    main(*map(pathlib.Path, sys.argv[1:]))
