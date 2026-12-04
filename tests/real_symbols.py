import html
import json
import pathlib
import re
import subprocess
import sys
import tempfile


def main(executable, trace, symbols):
    # Verified independently with llvm-symbolizer at CoreCLR RVA 0x12b612.
    function = "WKS::gc_heap::allocate_more_space"
    source = "gc.cpp:17453"
    cli = subprocess.run([executable, "inspect", trace, "--id", "E118150",
                          "--symbol-root", symbols], check=True, capture_output=True,
                         timeout=45).stdout.decode()
    assert f"| {function} |" in html.unescape(cli), cli
    assert source in cli and "M22125 + 0x12b612" in cli, cli
    cpu_stack = subprocess.run([executable, "inspect", trace, "--id", "E118150",
                                "--request-stack", "true", "--symbol-root", symbols],
                               check=True, capture_output=True, timeout=45).stdout.decode()
    # The second and third frames are return addresses. llvm-symbolizer at
    # RVAs 0x97703 and 0x2aca7 confirms the corresponding call sites.
    assert re.search(r"\| 0x97704 \| WKS::GCHeap::Alloc \| [^|]+gc.cpp:43676 \|", cpu_stack), cpu_stack
    assert re.search(r"\| 0x2aca8 \| JIT_New \| [^|]+jithelpers.cpp:2324 \|", html.unescape(cpu_stack)), cpu_stack

    with tempfile.TemporaryDirectory(prefix="etl2md-real-symbols-") as output:
        with subprocess.Popen([executable, "mcp", "--stdio", "--input-root", trace.parent,
                               "--output-root", output, "--symbol-root", symbols],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
            def send(method, params, request_id=None):
                message = dict(jsonrpc="2.0", method=method, params=params)
                if request_id is not None:
                    message["id"] = request_id
                server.stdin.write(json.dumps(message).encode() + b"\n")
                server.stdin.flush()

            request_id = 0

            def request(method, params):
                nonlocal request_id
                request_id += 1
                send(method, params, request_id)
                reply = json.loads(server.stdout.readline())
                assert reply.get("id") == request_id and "error" not in reply, reply
                return reply["result"]

            def tool(name, **arguments):
                result = request("tools/call", dict(name=name, arguments=arguments))
                assert not result["isError"], result
                return result["content"][0]["text"]

            def artifact(page):
                path = re.search(r"^Artifact: (.+)$", page, re.MULTILINE)[1]
                assert (pathlib.Path(output) / path).read_bytes() == page.encode()
                return re.sub(r"^Artifact: .+\n", "", page, flags=re.MULTILINE)

            try:
                reply = request("initialize", dict(protocolVersion="2025-11-25",
                                capabilities={}, clientInfo={"name": "CTest", "version": "1"}))
                assert reply["protocolVersion"] == "2025-11-25", reply
                send("notifications/initialized", {})
                opened = tool("open_capture", path=trace.name)
                capture = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
                described = artifact(tool("describe", capture=capture))
                views = r"^Views: (.+)$"
                assert re.search(views, described, re.MULTILINE)[1] == re.search(
                    views, opened, re.MULTILINE)[1]
                assert "cpu.hotspots, cpu.functions, cpu.calltree, stack" in described, described
                assert "Decoded CPU samples: 5496/5496" in described, described
                assert "Samples linked to a stack: 5290/5496" in described, described
                assert artifact(tool("inspect", capture=capture, id="E118150")) == cli
                recovered = request("tools/call", dict(name="inspect", arguments={
                    "capture": capture, "id": "E118150", "request_stack": True
                }))
                assert not recovered["isError"], recovered
                assert artifact(recovered["content"][0]["text"]) == cpu_stack
                assert recovered["structuredContent"]["source_frames"] >= 3
                stack = html.unescape(artifact(tool("inspect", capture=capture, id="S575")))
                assert f"| 0 | 0x7ffc3920b612 | M22125 | 0x12b612 | {function} |" in stack, stack
                bounded = tool("inspect", capture=capture, id="S575", max_tokens=350, max_bytes=1400)
                artifact(bounded)
                assert len(bounded.encode()) <= 1400 and "Next cursor:" in bounded, bounded
                selection = dict(sample_tid=45728, from_ns="185419000", to_ns="185422000")
                ranking = html.unescape(artifact(tool("query", capture=capture,
                                                       view="cpu.functions", filter=selection)))
                assert "Selected samples with a function: 1/1" in ranking, ranking
                assert f"| M22125 | 0x12b5d4 | {function} |" in ranking, ranking
                assert f"{source} | 1 | E118150 | S575 |" in ranking, ranking
                selected = artifact(tool("query", capture=capture, view="events",
                                         filter=dict(selection, symbol=function)))
                assert "| E118150 |" in selected and "Matched: 1 | Returned: 1" in selected, selected
                region = dict(sample_tid=45728, from_ns="400000000", to_ns="581600000")
                ranking = html.unescape(artifact(tool("query", capture=capture,
                                                       view="cpu.functions", filter=region)))
                assert re.search(r"\| memset_repmovs \| [^|]+ \| 38 \| E119801 \| S570 \|",
                                 ranking), ranking
                hotspot = artifact(tool("query", capture=capture, view="cpu.hotspots", filter=region))
                assert "| 45728 | 0x7ffc3923e8f9 |" in hotspot and re.search(
                    r"\| 45728 \| 0x7ffc3923e8f9 \| \d+ \| E119801 \| S570 \|", hotspot), hotspot
                tool("close_capture", capture=capture)
                server.stdin.close()
                assert server.wait(timeout=15) == 0
            finally:
                if server.poll() is None:
                    server.kill()


if __name__ == "__main__":
    main(*(pathlib.Path(arg).resolve() for arg in sys.argv[1:]))
