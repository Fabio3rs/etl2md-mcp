"""Exercise local MCP workspace boundaries with a portable perf fixture."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from threading import Barrier

from perf_data import fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks"))
from token_budget import initialize, session, verify_artifact


def directory_link(link, target):
    if sys.platform != "win32":
        link.symlink_to(target, target_is_directory=True)
        return
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    env = dict(os.environ, ETL2MD_TEST_LINK_PATH=str(link), ETL2MD_TEST_LINK_TARGET=str(target))
    subprocess.run([powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
                    "New-Item -ItemType Junction -Path $env:ETL2MD_TEST_LINK_PATH "
                    "-Target $env:ETL2MD_TEST_LINK_TARGET -ErrorAction Stop | Out-Null"],
                   env=env, check=True, timeout=10)


def tool(send, name, *, error=None, **arguments):
    result, *_ = send("tools/call", {"name": name, "arguments": arguments})
    markdown = result["content"][0]["text"]
    if error:
        assert result["isError"] and error in markdown, (name, arguments, markdown)
    else:
        assert not result["isError"], (name, markdown)
    return markdown, result.get("structuredContent", {})


def start(send):
    initialize(send)
    send("notifications/initialized", {}, notification=True)


def main(exe):
    with tempfile.TemporaryDirectory(prefix="etl2md-mcp-boundaries-") as folder:
        root = Path(folder).resolve()
        inputs = root / "input"
        outside = root / "input-other"
        reports = root / "reports"
        concurrent = root / "concurrent"
        for directory in (inputs, outside, reports, concurrent):
            directory.mkdir()
        content = fixture("<")
        trace = inputs / "capture.perf.data"
        trace.write_bytes(content)
        invalid = inputs / "truncated.perf.data"
        invalid.write_bytes(content[:40])
        other_trace = outside / trace.name
        other_trace.write_bytes(content)
        outside_index = outside / "capture.etli"
        subprocess.run([exe, "index", other_trace, "--out", outside_index],
                       check=True, timeout=10, capture_output=True)
        directory_link(inputs / "external", outside)
        nested = inputs / "nested"
        nested.mkdir()
        (nested / trace.name).write_bytes(content)
        directory_link(inputs / "allowed", nested)
        before = {path.name: path.read_bytes() for path in outside.iterdir()}

        def command(output):
            return [exe, "mcp", "--stdio", "--input-root", inputs, "--output-root", output,
                    "--symbol-root", inputs]

        with session(command(reports)) as send:
            start(send)
            for path in ("../input-other/capture.perf.data", str(other_trace),
                         f"external/{trace.name}", "nested"):
                tool(send, "open_capture", path=path, error="INPUT_DENIED")
            tool(send, "open_capture", path=trace.name, index=str(outside_index), error="INPUT_DENIED")
            tool(send, "open_capture", path=trace.name, index=f"external/{outside_index.name}", error="INPUT_DENIED")
            tool(send, "open_capture", path=trace.name, symbols="local",
                 symbol_subdir="external", error="SYMBOL_INPUT")
            tool(send, "open_capture", path=invalid.name, error="PERF_UNSUPPORTED")
            _, opened = tool(send, "open_capture", path=f"allowed/{trace.name}", symbols="local",
                             symbol_subdir="allowed")
            handle = opened["capture"]
            (session_dir,) = reports.iterdir()
            tool(send, "query", capture=handle, view="events", max_bytes=1, error="BUDGET")
            assert list(session_dir.iterdir()) == [], "Failed query published an artifact"
            session_dir.rmdir()
            directory_link(session_dir, outside)
            tool(send, "query", capture=handle, view="events", error="OUTPUT_WRITE_FAILED")
            tool(send, "export", capture=handle, view="events", error="OUTPUT_WRITE_FAILED")
            tool(send, "close_capture", capture=handle)
            tool(send, "query", capture=handle, view="events", error="CAPTURE_NOT_FOUND")
            send("ping", {})
        assert {path.name: path.read_bytes() for path in outside.iterdir()} == before

        ready = Barrier(2, timeout=15)

        def publish():
            with session(command(concurrent)) as send:
                start(send)
                _, opened = tool(send, "open_capture", path=trace.name)
                ready.wait()
                page, info = tool(send, "query", capture=opened["capture"], view="events", limit=1)
                assert verify_artifact(concurrent, page)
                tool(send, "close_capture", capture=opened["capture"])
                return page, info["artifact"]

        with ThreadPoolExecutor(max_workers=2) as workers:
            pairs = list(workers.map(lambda _: publish(), range(2)))
        (left_page, left_artifact), (right_page, right_artifact) = pairs
        assert Path(left_artifact).parent != Path(right_artifact).parent
        assert set(concurrent.glob("*/*")) == {concurrent / left_artifact, concurrent / right_artifact}
        for prefix in (r"^Artifact: .+\n", r"^Next cursor: .+\n"):
            left_page, right_page = (re.sub(prefix, "", page, flags=re.M) for page in (left_page, right_page))
        assert left_page == right_page
        print("MCP input roots, output redirection, no-progress and concurrent publication verified")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
