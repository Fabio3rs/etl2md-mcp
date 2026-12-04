import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile


def invoke(*args, **options):
    return subprocess.run(args, check=True, capture_output=True, timeout=20, **options)


def event_ids(markdown):
    return re.findall(r"^\| (E\d+) \|", markdown, re.MULTILINE)


def main(executable, generator):
    with tempfile.TemporaryDirectory(prefix="etl2md-") as temporary:
        root = pathlib.Path(temporary)
        inputs, output = root / "inputs", root / "output"
        inputs.mkdir()
        output.mkdir()
        spill = root / "spill"
        spill.mkdir()
        environment = os.environ | {"TMP": str(spill), "TEMP": str(spill)}
        trace = inputs / "captura-ç.etl"
        invoke(generator, trace)
        typed_trace = inputs / "typed.etl"
        invoke(generator, typed_trace, "--typed")
        typed_index = inputs / "typed.etli"
        invoke(executable, "index", typed_trace, "--out", typed_index)
        raw_index = typed_index.read_bytes()
        source_bytes = typed_trace.read_bytes()
        assert raw_index[:8] == b"ETL2MDI1"
        assert raw_index[8:40] == hashlib.sha256(source_bytes).digest()
        assert raw_index[-32:] == hashlib.sha256(raw_index[:-32]).digest()
        disk_index = inputs / "typed-disk.etli"
        invoke(executable, "index", typed_trace, "--out", disk_index, "--storage", "disk",
               env=environment)
        assert disk_index.read_bytes() == raw_index
        assert not list(spill.glob("etl2md-spill-*"))
        duplicate = subprocess.run([executable, "index", typed_trace, "--out", typed_index],
                                   capture_output=True, timeout=20)
        assert duplicate.returncode and b"INDEX_EXISTS" in duplicate.stderr
        assert typed_index.read_bytes() == raw_index
        corrupt = inputs / "corrupt.etli"
        corrupt.write_bytes(raw_index[:-1] + bytes([raw_index[-1] ^ 1]))
        truncated = inputs / "truncated.etli"
        truncated.write_bytes(raw_index[:-12])
        changed = inputs / "changed.etl"
        changed.write_bytes(source_bytes[:-1] + bytes([source_bytes[-1] ^ 1]))
        original_times = typed_trace.stat()
        os.utime(changed, ns=(original_times.st_atime_ns, original_times.st_mtime_ns))
        assert changed.stat().st_size == original_times.st_size
        assert changed.stat().st_mtime_ns == original_times.st_mtime_ns
        concurrent = inputs / "concurrent.etli"
        writers = [subprocess.Popen([executable, "index", typed_trace, "--out", concurrent],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                   for _ in range(2)]
        for writer in writers:
            writer.communicate(timeout=20)
        assert sum(writer.returncode == 0 for writer in writers) == 1
        assert concurrent.read_bytes() == raw_index

        provider = "0a2ec020-5ab3-4317-9591-fa03dce63844"
        cli = invoke(executable, "query", trace, "--provider", provider, "--event-id",
                     "3", "--limit", "100").stdout.decode()
        assert len(event_ids(cli)) == 32, cli
        assert "Selected event headers: 32" in cli
        report = root / "report"
        report_index = invoke(executable, "report", trace, "--out", str(report) + "/",
                              "--provider", provider, "--event-id", "3",
                              "--limit", "2").stdout
        assert (report / "INDEX.md").read_bytes() == report_index
        report_text = report_index.decode()
        assert "[Metadata and coverage](METADATA.md)" in report_text
        assert "cpu.hotspots — VIEW_UNAVAILABLE" in report_text
        assert not (report / "cpu").exists() and not (report / "FINDINGS.md").exists()
        metadata_page = (report / "METADATA.md").read_text(encoding="utf-8")
        assert "Selected event headers: 32" in metadata_page
        report_manifest = json.loads((report / "manifest.json").read_bytes())
        documents = {entry["file"]: entry for entry in report_manifest["documents"]}
        assert documents["events.md"]["matched"] == 32
        assert documents["events.md"]["items"] == 2 and documents["events.md"]["has_more"]
        assert event_ids((report / "events.md").read_text(encoding="utf-8")) == event_ids(cli)[:2]
        assert set(re.findall(r"\]\(([^)]+)\)", report_text)) == set(documents) | {"manifest.json"}
        for name, record in documents.items():
            assert len((report / name).read_bytes()) == record["bytes"]
        evidence = "evidence/" + event_ids(cli)[0] + ".md"
        assert evidence in documents and event_ids((report / evidence).read_text(encoding="utf-8")) == event_ids(cli)[:1]
        blocked_directory = subprocess.run([executable, "report", trace, "--out", report],
                                           capture_output=True, timeout=20)
        assert blocked_directory.returncode and b"OUTPUT_WRITE_FAILED" in blocked_directory.stderr
        assert (report / "INDEX.md").read_bytes() == report_index
        concurrent_report = root / "concurrent-report"
        report_writers = [subprocess.Popen(
            [executable, "report", trace, "--out", concurrent_report],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
        for report_writer in report_writers:
            report_writer.communicate(timeout=20)
        assert sum(writer.returncode == 0 for writer in report_writers) == 1
        assert (concurrent_report / "INDEX.md").is_file()
        assert not list(root.glob(".etl2md-report-*"))
        partial_report = root / "too-small-report"
        too_small = subprocess.run([executable, "report", trace, "--out", partial_report,
                                    "--max-bytes", "1"], capture_output=True, timeout=20)
        assert too_small.returncode and b"BUDGET_EXCEEDED" in too_small.stderr
        assert not partial_report.exists() and not list(root.glob(".etl2md-report-*"))
        invalid_rule = subprocess.run(
            [executable, "report", trace, "--out", partial_report,
             "--rule", "cpu.hotspot.share.v1", "--threshold", "10001"],
            capture_output=True, timeout=20)
        assert invalid_rule.returncode and b"threshold" in invalid_rule.stderr
        assert not partial_report.exists() and not list(root.glob(".etl2md-report-*"))
        file_report = root / "overview.md"
        invoke(executable, "report", trace, "--out", file_report)
        assert file_report.read_bytes() == invoke(executable, "report", trace).stdout
        invalid_trace = inputs / "broken.etl"
        invalid_trace.write_bytes(b"not an ETL")
        invalid = subprocess.run([executable, "query", invalid_trace],
                                 capture_output=True, timeout=20)
        assert invalid.returncode and b"INPUT_ERROR" in invalid.stderr

        process = subprocess.Popen([executable, "mcp", "--stdio", "--input-root", inputs,
                                    "--output-root", output], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=environment)
        try:
            def send(message):
                process.stdin.write(json.dumps(message).encode() + b"\n")
                process.stdin.flush()

            request_id = 0

            def request(method, params):
                nonlocal request_id
                request_id += 1
                send(dict(jsonrpc="2.0", id=request_id, method=method, params=params))
                response = json.loads(process.stdout.readline())
                assert response.get("id") == request_id, response
                assert response.get("jsonrpc") == "2.0" and "error" not in response, response
                return response["result"]

            def tool(name, args, error=False):
                response = request("tools/call", dict(name=name, arguments=args))
                assert response["isError"] == error, response
                return response["content"][0]["text"]

            def verify_artifact(markdown):
                path = re.search(r"^Artifact: (.+)$", markdown, re.MULTILINE).group(1)
                assert (output / path).read_bytes() == markdown.encode(), path

            initialize = request("initialize", dict(protocolVersion="2025-11-25",
                                 capabilities={}, clientInfo={"name": "CTest", "version": "1"}))
            assert initialize["protocolVersion"] == "2025-11-25"
            send(dict(jsonrpc="2.0", method="notifications/initialized"))
            tools = {entry["name"]: entry for entry in request("tools/list", {})["tools"]}
            assert tools.keys() == {"open_capture", "describe", "close_capture", "query",
                                    "export", "inspect", "compare"}, tools.keys()
            tool_fields = {name: tools[name]["inputSchema"]["properties"]
                           for name in ("query", "export", "compare")}
            filter_fields = {name: set(fields["filter"]["properties"])
                             for name, fields in tool_fields.items()}
            assert {"fd", "usb_pipe"} <= filter_fields["query"] - filter_fields["export"]
            assert {"stack", "thread", "module"} <= filter_fields["export"] - filter_fields["compare"]
            assert {"perf_event", "text", "where", "fields"} <= filter_fields["compare"]
            options = tool_fields["query"]["options"]["properties"]
            for spec in (tool_fields["query"]["view"], tool_fields["query"]["metrics"]["items"],
                         options["metric"], options["rule"]):
                assert spec["type"] == "string" and "enum" not in spec
            assert "perf.stat.delta" in tool_fields["compare"]["metric"]["enum"]
            open_fields = tools["open_capture"]["inputSchema"]["properties"]
            for field in ("path", "index"):
                assert open_fields[field]["minLength"] == 1
                assert open_fields[field]["maxLength"] == 4096
            for name in ("inspect", "query", "compare"):
                budget = tools[name]["inputSchema"]["properties"]["max_tokens"]
                assert "Approximate budget" in budget["description"], budget
            assert "INPUT_DENIED" in tool("open_capture", {"path": "../capture.etl"}, error=True)
            assert "INPUT_DENIED" in tool("open_capture", {"path": r"\\server\trace.etl"}, error=True)
            opened = tool("open_capture", {"path": trace.name})
            capture = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE).group(1)
            assert "VIEW_UNAVAILABLE" in tool("compare", {
                "baseline": capture, "candidate": capture, "view": "overview",
                "metric": "perf.stat.delta", "baseline_perf_event": 1, "candidate_perf_event": 1,
            }, error=True)
            assert "Retained event headers: 128" in opened, opened
            described = tool("describe", {"capture": capture})
            verify_artifact(described)
            assert re.search(r"^Views: overview, providers, processes, threads, modules, events, timeline, diagnose$",
                             described, re.MULTILINE), described
            assert "Decoded CPU samples: 0/0\n" in described, described
            assert "Timeline metrics (options.metric): events." in described, described
            assert "VIEW_UNAVAILABLE" in tool("query", {"capture": capture, "view": "unknown.view"}, error=True)
            for query in ({"view": "timeline", "options": {"metric": "unknown.metric"}},
                          {"view": "findings", "options": {"rule": "unknown.rule"}},
                          {"view": "timeline", "metrics": ["unknown.measure"]},
                          {"view": "timeline", "sort": [{"field": "unknown.sort", "order": "desc"}]}):
                assert "INVALID_ARGUMENT" in tool("query", {"capture": capture, **query}, error=True)

            arguments = dict(capture=capture, view="events", limit=100,
                             filter=dict(provider=provider, event_id=3))
            mcp = tool("query", arguments)
            verify_artifact(mcp)
            assert re.sub(r"^Artifact: .+\n", "", mcp, flags=re.MULTILINE) == cli
            timestamps = [int(value) for value in re.findall(r"^\| E\d+ \| (\d+) \|", cli, re.M)]
            start, stop = min(timestamps), max(timestamps) + 1
            width = max(1, (stop - start) // 8)
            timeline_cli = invoke(executable, "query", trace, "--view", "timeline",
                                  "--metric", "events", "--from", f"{start}ns", "--to", f"{stop}ns",
                                  "--bucket", f"{width}ns", "--limit", "50",
                                  "--provider", provider, "--event-id", "3").stdout.decode()
            timeline_args = dict(capture=capture, view="timeline", limit=3,
                                 options={"metric": "events", "bucket_ns": str(width)},
                                 filter=arguments["filter"] | {"from_ns": str(start), "to_ns": str(stop)})
            rows = []
            while True:
                page = tool("query", timeline_args)
                verify_artifact(page)
                rows.extend(re.findall(r"^\| (\d+) \| (\d+) \| (\d+) \|", page, re.M))
                cursor = re.search(r"^Next cursor: (.+)$", page, re.M)
                if not cursor:
                    break
                timeline_args["cursor"] = cursor[1]
                assert "INVALID_CURSOR" in tool("query", timeline_args | {
                    "options": {"bucket_ns": str(width + 1)}}, error=True)
            assert rows == re.findall(r"^\| (\d+) \| (\d+) \| (\d+) \|", timeline_cli, re.M)
            assert sum(int(count) for _, _, count in rows) == len(timestamps)
            for left, right, count in rows:
                assert sum(int(left) <= time < int(right) for time in timestamps) == int(count)
            no_page = set(output.rglob("*.md"))
            assert "BUDGET_EXCEEDED" in tool("query", arguments | {"max_tokens": 1}, error=True)
            assert "BUDGET_EXCEEDED" in tool("query", arguments | {"max_tokens": 8000,
                                                               "max_bytes": 1}, error=True)
            assert "expected an integer" in tool("query", arguments | {"max_tokens": 8001},
                                                error=True)
            assert set(output.rglob("*.md")) == no_page
            arguments["max_tokens"] = 550
            selected = []
            while True:
                page = tool("query", arguments)
                verify_artifact(page)
                ids = event_ids(page)
                assert ids and len(selected) < len(event_ids(cli)), page
                selected.extend(ids)
                cursor = re.search(r"^Next cursor: (.+)$", page, re.MULTILINE)
                if "max_bytes" in arguments:
                    assert len(page.encode()) <= arguments["max_bytes"], page
                if not cursor:
                    break
                arguments["cursor"] = cursor.group(1)
                arguments["max_tokens"] = 700 if arguments["max_tokens"] == 550 else 550
                arguments["max_bytes"] = 1800
            assert selected == event_ids(cli), selected
            inspected = tool("inspect", {"capture": capture, "id": selected[-1], "max_tokens": 700})
            verify_artifact(inspected)
            assert event_ids(inspected) == [selected[-1]]
            assert "EVENT_NOT_FOUND" in tool("inspect", {"capture": capture, "id": "E999"},
                                             error=True)
            exported = tool("export", dict(capture=capture, view="events", max_bytes=1000,
                                           filter=arguments["filter"]))
            verify_artifact(exported)
            export_dir = (output / re.search(r"^Artifact: (.+)$", exported, re.MULTILINE)[1]).parent
            manifest = json.loads((export_dir / "manifest.json").read_bytes())
            assert manifest["items"] == 32 and len(manifest["parts"]) > 1, manifest
            assert [event for part in manifest["parts"]
                    for event in event_ids((export_dir / part["file"]).read_text())] == event_ids(cli)
            cli_export = root / "cli-export"
            invoke(executable, "export", trace, "--out", cli_export, "--provider", provider,
                   "--event-id", "3", "--max-bytes", "1000")
            cli_manifest = json.loads((cli_export / "manifest.json").read_bytes())
            assert [event for part in cli_manifest["parts"]
                    for event in event_ids((cli_export / part["file"]).read_text())] == event_ids(cli)
            assert "INVALID_CURSOR" in tool("query", arguments | {
                "filter": {"event_id": 4}}, error=True)
            tool("close_capture", {"capture": capture})
            assert "CAPTURE_NOT_FOUND" in tool("query", arguments, error=True)

            typed_capture = tool("open_capture", {"path": typed_trace.name})
            assert "Retained event headers: 5" in typed_capture
            typed_handle = re.search(r"^Capture: (C\d+)$", typed_capture, re.MULTILINE)[1]
            filters = dict(text="READ", fields=["Operation"],
                           where=[dict(field="Bytes", op="ge", value="9007199254740993"),
                                  dict(field="Success", op="eq", value=True)])
            projection = ["Operation", "Bytes", "Success"]
            typed_args = dict(capture=typed_handle, view="events", filter=filters,
                              fields=projection, limit=20)
            typed_page = tool("query", typed_args)
            verify_artifact(typed_page)
            assert event_ids(typed_page) == ["E1", "E4"], typed_page
            assert "Property filter undecidable: 1" in typed_page
            assert "Read &#124; &#60;tag&#62;\\x0aç" in typed_page
            assert "9007199254740993 | true |" in typed_page
            assert "9007199254740995 | true |" in typed_page
            typed_cli = invoke(
                executable, "query", typed_trace, "--text", "READ", "--search-field", "Operation",
                "--where", "Bytes:ge:9007199254740993", "--where", "Success:eq:true",
                "--field", "Operation", "--field", "Bytes", "--field", "Success",
                "--limit", "20").stdout.decode()
            assert event_ids(typed_cli) == event_ids(typed_page)
            assert re.sub(r"^Artifact: .+\n", "", typed_page, flags=re.MULTILINE) == typed_cli
            typed_page = tool("query", typed_args | {"limit": 1})
            typed_cursor = re.search(r"^Next cursor: (.+)$", typed_page, re.MULTILINE)[1]
            next_typed = tool("query", typed_args | {"cursor": typed_cursor})
            assert event_ids(next_typed) == ["E4"], next_typed
            assert "INVALID_CURSOR" in tool("query", typed_args | {"cursor": typed_cursor,
                                                                  "fields": ["Bytes"]}, error=True)
            summary = tool("query", dict(capture=typed_handle, view="events",
                                         fields=["Details.Note", "Details.Delta"],
                                         filter={"where": [{"field": "Details.Delta", "op": "lt",
                                                             "value": 0}]}))
            verify_artifact(summary)
            assert event_ids(summary) == ["E2"] and "decoded | Nota UTF-8 ç | -12 |" in summary, summary
            inspected = tool("inspect", {"capture": typed_handle, "id": "E4"})
            verify_artifact(inspected)
            assert "Bytes=9007199254740995; Success=true" in inspected
            bundle = tool("export", dict(capture=typed_handle, view="events",
                                         fields=projection, filter=filters))
            verify_artifact(bundle)
            typed_export = (output / re.search(r"^Artifact: (.+)$", bundle, re.MULTILINE)[1]).parent
            projected = (typed_export / "events-1.md").read_text(encoding="utf-8")
            assert event_ids(projected) == ["E1", "E4"]
            projected_manifest = json.loads((typed_export / "manifest.json").read_bytes())
            assert projected_manifest["properties"] == "projected"
            assert projected_manifest["fields"] == projection
            assert "| Properties |" not in projected

            retained = tool("export", {"capture": typed_handle, "view": "events", "filter": filters})
            verify_artifact(retained)
            retained_dir = (output / re.search(r"^Artifact: (.+)$", retained, re.M)[1]).parent
            retained_manifest = json.loads((retained_dir / "manifest.json").read_bytes())
            assert retained_manifest["complete"] and retained_manifest["properties"] == "all"
            assert retained_manifest["events_lost"] == retained_manifest["buffers_lost"] == 0
            assert "search_field=Operation" in retained_manifest["filters"]
            assert "where Bytes ge 9007199254740993" in retained_manifest["filters"]
            retained_part = retained_manifest["parts"][0]
            retained_text = (retained_dir / retained_part["file"]).read_text(encoding="utf-8")
            assert event_ids(retained_text) == ["E1", "E4"]
            assert "Bytes=9007199254740995; Success=true" in retained_text
            assert "| Properties |" in retained_text
            retained_times = re.findall(r"^\| E\d+ \| (\d+) \|", retained_text, re.M)
            assert [retained_part["first_time_ns"], retained_part["last_time_ns"]] == retained_times

            full_export = root / "typed-full-export"
            invoke(executable, "export", typed_trace, "--out", full_export)
            full_manifest = json.loads((full_export / "manifest.json").read_bytes())
            assert full_manifest["complete"] and full_manifest["filters"] == "all retained headers"
            assert full_manifest["items"] == 5
            full_text = "".join((full_export / part["file"]).read_text(encoding="utf-8")
                                for part in full_manifest["parts"])
            assert event_ids(full_text) == ["E1", "E2", "E3", "E4", "E5"]
            assert "Details.Note=Nota UTF-8 ç; Details.Delta=-12" in full_text

            headers = tool("export", {"capture": typed_handle, "view": "events",
                                      "headers_only": True, "filter": filters})
            headers_dir = (output / re.search(r"^Artifact: (.+)$", headers, re.M)[1]).parent
            header_manifest = json.loads((headers_dir / "manifest.json").read_bytes())
            assert header_manifest["properties"] == "none"
            header_text = (headers_dir / "events-1.md").read_text(encoding="utf-8")
            assert event_ids(header_text) == ["E1", "E4"] and "| Properties |" not in header_text
            assert "INVALID_ARGUMENT" in tool("export", {
                "capture": typed_handle, "view": "events", "headers_only": True,
                "fields": projection}, error=True)
            assert "BUDGET_EXCEEDED" in tool("export", {
                "capture": typed_handle, "view": "events", "max_bytes": 1}, error=True)
            assert not list(output.rglob(".etl2md-export-*"))

            assert "INDEX_INVALID" in tool("open_capture", {"path": corrupt.name}, error=True)
            assert "INDEX_INVALID" in tool("open_capture", {"path": truncated.name}, error=True)
            assert "INDEX_STALE" in tool("open_capture", {"path": trace.name,
                                                         "index": typed_index.name}, error=True)
            assert "INDEX_STALE" in tool("open_capture", {"path": changed.name,
                                                         "index": typed_index.name}, error=True)
            assert "INPUT_DENIED" in tool("open_capture", {"path": typed_trace.name,
                                                          "index": "../missing.etli"}, error=True)
            for source in ({"path": typed_index.name},
                           {"path": typed_trace.name, "storage": "disk"},
                           {"path": typed_trace.name, "index": typed_index.name, "storage": "disk"}):
                reopened = tool("open_capture", source)
                if source.get("storage") == "disk":
                    assert list(spill.glob("etl2md-spill-*"))
                indexed_handle = re.search(r"^Capture: (C\d+)$", reopened, re.MULTILINE)[1]
                assert re.search(r"^Revision: (.+)$", reopened, re.MULTILINE)[1] == re.search(
                    r"^Revision: (.+)$", typed_capture, re.MULTILINE)[1]
                indexed_page = tool("query", typed_args | {"capture": indexed_handle})
                verify_artifact(indexed_page)
                assert re.sub(r"^Artifact: .+\n", "", indexed_page, flags=re.MULTILINE) == typed_cli
                assert "INVALID_CURSOR" in tool("query",
                    typed_args | {"capture": indexed_handle, "cursor": typed_cursor}, error=True)
                tool("close_capture", {"capture": indexed_handle})
                assert not list(spill.glob("etl2md-spill-*"))
            indexed_cli = invoke(executable, "query", typed_index).stdout
            assert indexed_cli == invoke(executable, "query", typed_trace, "--index", typed_index).stdout
            assert indexed_cli == invoke(executable, "query", typed_trace).stdout
            assert indexed_cli == invoke(executable, "query", typed_index, "--storage", "disk").stdout

            tool("close_capture", {"capture": typed_handle})
            baseline = re.search(r"^Capture: (C\d+)$",
                                 tool("open_capture", {"path": typed_trace.name}), re.M)[1]
            candidate = re.search(r"^Capture: (C\d+)$",
                                  tool("open_capture", {"path": typed_index.name, "storage": "disk"}), re.M)[1]
            comparison = {"baseline": baseline, "candidate": candidate, "view": "overview",
                          "baseline_work": "10", "candidate_work": "5", "limit": 1}
            compared_result = request("tools/call", dict(name="compare", arguments=comparison))
            assert not compared_result["isError"]
            compared = compared_result["content"][0]["text"]
            compact = compared_result["structuredContent"]
            assert "rows" not in compact
            assert compact["matched_count"] == 8 and compact["returned_count"] == 1
            assert compact["baseline"]["capture"] == baseline and compact["candidate"]["capture"] == candidate
            verify_artifact(compared)
            assert "BUDGET_EXCEEDED" in tool("compare", comparison | {"max_tokens": 5},
                                             error=True)
            comparison_cli = invoke(executable, "compare", typed_trace, typed_index, "--view", "overview",
                                    "--baseline-work", "10", "--candidate-work", "5",
                                    "--limit", "1").stdout.decode()
            normalize_compare = lambda page: re.sub(r"^(Artifact|Next cursor): .+\n", "", page, flags=re.M)
            assert normalize_compare(compared) == normalize_compare(comparison_cli), compared
            assert "| Timed events | 5 | 5 | 0 | 0% | equal | 1 | 0.5 | 1 | 0.5 | 100% |" in compared
            compare_cursor = re.search(r"^Next cursor: (.+)$", compared, re.M)[1]
            assert compact["next_cursor"] == compare_cursor
            follow_result = request("tools/call", dict(name="compare", arguments=comparison |
                {"cursor": compare_cursor, "max_tokens": 900, "include_rows": True}))
            assert not follow_result["isError"], follow_result
            following = follow_result["content"][0]["text"]
            verify_artifact(following)
            assert "| CPU samples | N/A | N/A |" in following
            follow_metadata = follow_result["structuredContent"]
            [cpu] = follow_metadata["rows"]
            assert cpu["metric"] == "cpu.samples" and cpu["status"] == "unavailable"
            assert cpu["delta"] is None and cpu["baseline"]["value"] is None
            assert follow_metadata["followups"] == []
            assert "INVALID_CURSOR" in tool("compare", comparison | {"baseline": candidate,
                "candidate": baseline, "cursor": compare_cursor}, error=True)
            tool("close_capture", {"capture": candidate})
            assert "CAPTURE_NOT_FOUND" in tool("compare", comparison, error=True)
            tool("close_capture", {"capture": baseline})
            switches = inputs / "switches.etl"
            switch_index = inputs / "switches.etli"
            invoke(generator, switches, "--scheduler")
            options = ("--view", "scheduler.running")
            cli_schedule = invoke(executable, "query", switches, *options).stdout.decode()
            assert "CSwitch records: 5 | Bounded intervals: 3" in cli_schedule, cli_schedule
            assert "Chain gaps: 1" in cli_schedule, cli_schedule
            pattern = r"^\| \d+ \| \d+ \| (\d+) \| (\d+) \| (\d+) \| N/A \| N/A \| N/A \| (E\d+) \| (E\d+) \|$"
            slices = re.findall(pattern, cli_schedule, re.MULTILINE)
            assert [row[2:] for row in slices] == [
                ("900", "E1", "E2"), ("901", "E2", "E3"), ("902", "E4", "E5")], cli_schedule
            assert all(int(row[0]) > 0 and row[1] == slices[0][1] for row in slices)
            invoke(executable, "index", switches, "--out", switch_index)
            assert switch_index.read_bytes().startswith(b"ETL2MDI2")
            assert invoke(executable, "query", switch_index, *options).stdout.decode() == cli_schedule
            opened_switches = tool("open_capture", {"path": switches.name, "index": switch_index.name,
                                                   "storage": "disk"})
            switch_handle = re.search(r"^Capture: (C\d+)$", opened_switches, re.MULTILINE)[1]
            assert "scheduler.running" in opened_switches, opened_switches
            schedule_args = dict(capture=switch_handle, view="scheduler.running")
            current = tool("query", schedule_args)
            verify_artifact(current)
            assert re.sub(r"^Artifact: .+\n", "", current, flags=re.MULTILINE) == cli_schedule
            first_slice = tool("query", schedule_args | {"limit": 1})
            cursor = re.search(r"^Next cursor: (.+)$", first_slice, re.MULTILINE)[1]
            later = tool("query", schedule_args | {"cursor": cursor})
            assert re.findall(pattern, later, re.MULTILINE) == slices[1:], later
            tool("close_capture", {"capture": switch_handle})

            ready_trace = inputs / "ready.etl"
            ready_index = inputs / "ready.etli"
            invoke(generator, ready_trace, "--scheduler-ready")
            ready_opts = ("--view", "scheduler.ready", "--tid", "900")
            ready_cli = invoke(executable, "query", ready_trace, *ready_opts).stdout.decode()
            assert "Capture-wide ReadyThread records: 0 |" in ready_cli, ready_cli
            assert "Capture-wide intervals from CSwitch Ready: 1 | Observed Ready switches: 1." in ready_cli, ready_cli
            assert "| N/A | CSwitch Ready | E2 | E3 |" in ready_cli, ready_cli
            invoke(executable, "index", ready_trace, "--out", ready_index)
            assert ready_index.read_bytes().startswith(b"ETL2MDI3")
            assert invoke(executable, "query", ready_index, *ready_opts).stdout.decode() == ready_cli
            opened_ready = tool("open_capture", {"path": ready_index.name})
            ready_handle = re.search(r"^Capture: (C\d+)$", opened_ready, re.MULTILINE)[1]
            assert "scheduler.ready" in opened_ready, opened_ready
            ready_page = tool("query", {"capture": ready_handle, "view": "scheduler.ready",
                                        "filter": {"tid": 900}})
            verify_artifact(ready_page)
            assert re.sub(r"^Artifact: .+\n", "", ready_page, flags=re.MULTILINE) == ready_cli
            finding_args = {"capture": ready_handle, "view": "findings", "filter": {"tid": 900},
                            "options": {"rule": "scheduler.ready.p99.v1",
                                        "threshold": "1", "min_samples": "1"}}
            findings = tool("query", finding_args)
            verify_artifact(findings)
            findings_cli = invoke(executable, "query", ready_index, "--view", "findings", "--tid", "900",
                                  "--rule", "scheduler.ready.p99.v1", "--threshold", "1",
                                  "--min-samples", "1").stdout.decode()
            assert re.sub(r"^Artifact: .+\n", "", findings, flags=re.MULTILINE) == findings_cli
            assert re.search(r"^\| 1 \| \d+ \| \d+ \| \d+ \| \d+ \| E2 \| E3 \|$",
                             findings, re.MULTILINE), findings
            assert "findings require a rule" in tool("query", finding_args | {"options": {}}, error=True)
            tool("close_capture", {"capture": ready_handle})

            usb_trace = inputs / "usb.etl"
            usb_index = usb_trace.with_suffix(".etli")
            invoke(generator, usb_trace, "--usb")
            usb_cli = invoke(executable, "query", usb_trace, "--view", "usb.io").stdout.decode()
            assert "Selected USB completions: 4" in usb_cli, usb_cli
            assert "Unsupported or unusable: 1" in usb_cli, usb_cli
            assert "Dispatches without a verified pair: 3" in usb_cli, usb_cli
            assert "Paired completions: 2 | Observed failures: 1 | Known transfers: 3" in usb_cli
            assert "Requested bytes for paired completions: 4608 | Observed transferred bytes: 1216" in usb_cli
            pattern = r"^\| (\d+) \| UCX \| Bulk/interrupt (.*)$"
            usb_rows = re.findall(pattern, usb_cli, re.MULTILINE)
            assert len(usb_rows) == 4, usb_cli
            assert re.fullmatch(r"\| 4096 \| 1024 \| \d+ \| \d+ \| 0x0 \| 0x0 \| E1 \| E2 \| \d+ \| \d+ \|", usb_rows[0][1])
            assert re.fullmatch(r"\| 512 \| N/A \| \d+ \| \d+ \| 0xc0000001 \| 0xc0000001 \| E3 \| E4 \| \d+ \| \d+ \|", usb_rows[1][1])
            assert re.fullmatch(r"\| N/A \| 128 \| N/A \| \d+ \| 0x0 \| 0x0 \| N/A \| E8 \| \d+ \| \d+ \|", usb_rows[2][1])
            assert re.search(r"\| N/A \| E9 \| \d+ \| \d+ \|$", usb_rows[3][1])
            device, pipe = re.search(r"\| (\d+) \| (\d+) \|$", usb_rows[0][1]).groups()
            ranked_cli = invoke(
                executable, "query", usb_trace, "--view", "usb.io", "--sort", "bytes_desc",
                "--usb-device", device, "--usb-pipe", pipe, "--limit", "1"
            ).stdout.decode()
            invoke(executable, "index", usb_trace, "--out", usb_index)
            assert usb_index.read_bytes().startswith(b"ETL2MDI1")
            assert invoke(executable, "query", usb_index, "--view", "usb.io").stdout.decode() == usb_cli
            latency_fields = ["count", "observed", "p99", "known_status", "failures"]
            latency_options = ("--view", "timeline", "--metric", "usb.transfer.ns",
                               "--bucket-ns", "1000000000000",
                               "--metrics", ",".join(latency_fields), "--sort", "p99:desc")
            usb_latency = invoke(executable, "query", usb_trace, *latency_options).stdout.decode()
            expected = [(int(row[1].split("|")[3]), index)
                        for index, row in enumerate(usb_rows[:2])]
            p99, selected = max(expected)
            durations = [duration for duration, _ in expected]
            histogram_bounds = list(map(str, sorted({0, min(durations)})))
            counts = [0] * (len(histogram_bounds) + 1)
            for duration in durations:
                counts[sum(duration > int(bound) for bound in histogram_bounds)] += 1
            histogram_options = ("--histogram-bounds", ",".join(histogram_bounds))
            dispatch, completion = ("E1", "E2") if selected == 0 else ("E3", "E4")
            assert f"| 4 | 2 | {p99} | 4 | 1 | {dispatch} | {completion} |" in usb_latency
            assert invoke(executable, "query", usb_index, *latency_options).stdout.decode() == usb_latency
            for usb_source in (usb_trace, usb_index):
                opened = tool("open_capture", {"path": usb_source.name})
                usb_handle = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
                assert "usb.io" in tool("describe", {"capture": usb_handle})
                usb_args = {"capture": usb_handle, "view": "usb.io"}
                described_usb = request("tools/call", {"name": "describe", "arguments": usb_args})
                details = described_usb["content"][0]["text"]
                verify_artifact(details)
                info = described_usb["structuredContent"]
                assert info["available"] and info["time_anchor"] == "completion"
                assert "usb_pipe" in info["filters"] and "pid" not in info["filters"]
                assert "duration_desc" in info["sort"] and "p99" in info["group_sort_fields"]
                assert set(info["metrics"]) == {"operations", "duration_ns", "transferred_bytes", "failures"}
                assert info["coverage"] == {"operations": "4", "known_durations": "2",
                    "known_bytes": "3", "known_status": "4", "failures": "1",
                    "unmatched_dispatches": "3", "undecoded": "1", "omitted": "0"}
                assert "operations=4 | known_durations=2" in details
                scoped_description = request("tools/call", {"name": "describe", "arguments": {
                    "capture": usb_handle, "view": "timeline", "metric": "usb.completion.interval.ns"}})
                assert not scoped_description["isError"], scoped_description
                scoped_capabilities = scoped_description["structuredContent"]
                assert scoped_capabilities["filters"] == info["filters"]
                assert scoped_capabilities["unit"] == "ns"
                assert scoped_capabilities["aggregation_kind"] == "duration"
                assert scoped_capabilities["time_anchor"] == "later_completion"
                assert scoped_capabilities["value_type"] == "uint64"
                assert "pipe" in scoped_capabilities["group_by"] and "p99" in scoped_capabilities["sort_fields"]
                assert {"observed", "p99", "max"} <= set(scoped_capabilities["metrics"])
                assert scoped_capabilities["histogram"] == {"max_bounds": 8, "upper_inclusive": True}
                [starter] = scoped_capabilities["followups"]
                assert starter["arguments"]["group_by"] == ["pipe"] and "max" in starter["arguments"]["metrics"]
                assert "Grouped by pipe" in tool(starter["tool"], starter["arguments"])
                described_cli = invoke(executable, "describe", usb_source, "--view", "timeline",
                                       "--metric", "usb.completion.interval.ns").stdout.decode()
                assert re.sub(r"^Artifact: .+\n", "", scoped_description["content"][0]["text"], flags=re.M) == described_cli
                assert "Unit: ns | Kind: duration | Time anchor: later_completion" in described_cli
                latency = request("tools/call", {"name": "query", "arguments": {
                    "capture": usb_handle, "view": "timeline",
                    "options": {"metric": "usb.transfer.ns", "bucket_ns": "1000000000000"},
                    "metrics": latency_fields, "sort": [{"field": "p99", "order": "desc"}],
                    "include_rows": True}})
                assert not latency["isError"], latency
                assert re.sub(r"^Artifact: .+\n", "", latency["content"][0]["text"], flags=re.M) == usb_latency
                summary = latency["structuredContent"]
                assert summary["timeline_unit"] == "ns"
                assert summary["rows"][0]["dispatch_evidence"] == dispatch
                hist_args = {"capture": usb_handle, "view": "timeline", "metrics": ["count"],
                             "include_rows": True, "options": {"metric": "usb.transfer.ns",
                                 "bucket_ns": "1000000000000", "histogram_bounds": histogram_bounds}}
                histogram = request("tools/call", {"name": "query", "arguments": hist_args})
                assert not histogram["isError"], histogram
                bins = histogram["structuredContent"]
                assert bins["histogram_bounds"] == histogram_bounds
                [row] = bins["rows"]
                assert row["histogram_counts"] == list(map(str, counts))
                assert row["metrics"] == {"observed": "2", "count": "4"}
                histogram_cli = invoke(executable, "query", usb_source, *latency_options[:-4],
                                       "--metrics", "count", *histogram_options).stdout.decode()
                assert " | ".join(("4", "2", " / ".join(map(str, counts)))) in histogram_cli
                assert re.sub(r"^Artifact: .+\n", "", histogram["content"][0]["text"], flags=re.M) == histogram_cli
                default_histogram = invoke(executable, "query", usb_source, *latency_options[:-4],
                                           *histogram_options).stdout.decode()
                assert "Histogram counts" in default_histogram and " / ".join(map(str, counts)) in default_histogram
                hist_args["options"]["histogram_bounds"] = ["4", "4"]
                invalid = request("tools/call", {"name": "query", "arguments": hist_args})
                assert invalid["isError"] and "strictly increasing" in invalid["content"][0]["text"]
                hist_args["options"] = {"metric": "events", "histogram_bounds": ["4"]}
                invalid = request("tools/call", {"name": "query", "arguments": hist_args})
                assert invalid["isError"] and "scalar observations" in invalid["content"][0]["text"]
                assert [step["arguments"]["id"] for step in summary["followups"]
                        if step["tool"] == "inspect"] == [dispatch, completion]
                [drill] = [step["arguments"] for step in summary["followups"]
                            if step["arguments"].get("view") == "usb.io"]
                assert "Selected USB completions: 4" in tool("query", drill)
                rule = "usb.transfer.latency.v1"
                descriptions = request("tools/call", {"name": "describe", "arguments": {
                    "capture": usb_handle, "view": "findings"}})["structuredContent"]["finding_rules"]
                [described_rule] = [entry for entry in descriptions if entry["rule"] == rule]
                assert {"usb_device", "usb_pipe", "usb_status"} <= set(described_rule["filters"])
                failure_rule = "usb.transfer.failure.v1"
                [described_failures] = [entry for entry in descriptions if entry["rule"] == failure_rule]
                assert "usb_pipe" in described_failures["filters"] and "usb_status" not in described_failures["filters"]
                diagnosis = request("tools/call", {"name": "query", "arguments": {"capture": usb_handle,
                                                                                 "view": "diagnose"}})
                diagnosed = diagnosis["structuredContent"]
                [usb_diagnosis] = [row for row in diagnosed["diagnosis"] if row["rule"] == failure_rule]
                failure_coverage = {"failed_completions": "1", "decoded_completions": "4",
                                    "capture_undecoded": "1", "capture_omitted": "0"}
                assert usb_diagnosis["state"] == "observation" and usb_diagnosis["measurement"] == "1"
                assert usb_diagnosis["evidence"] == "E4" and usb_diagnosis["usb_failure_coverage"] == failure_coverage
                [failure_action] = [step for step in diagnosed["followups"]
                                    if step["arguments"].get("options", {}).get("rule") == failure_rule]
                failure_args = failure_action["arguments"]
                failures = request("tools/call", {"name": failure_action["tool"], "arguments": failure_args})
                assert not failures["isError"], failures
                failure_cli = invoke(executable, "query", usb_source, "--view", "findings",
                                     "--rule", failure_rule, "--limit", "3").stdout.decode()
                assert re.sub(r"^Artifact: .+\n", "", failures["content"][0]["text"], flags=re.M) == failure_cli
                assert "| 0xc0000001 | 0xc0000001 | E3 | E4 |" in failure_cli
                failure_info = failures["structuredContent"]
                assert failure_info["usb_failure_coverage"] == failure_coverage and failure_info["matched_count"] == 1
                [pipe_action] = [step for step in failure_info["followups"]
                                 if step["arguments"].get("group_by") == ["pipe"]]
                ranked_failures = request("tools/call", {"name": pipe_action["tool"], "arguments": pipe_action["arguments"]})
                [failed_pipe_row] = ranked_failures["structuredContent"]["rows"]
                assert failed_pipe_row["metrics"]["count"] == "1" and failed_pipe_row["evidence"] == "E4"
                below = request("tools/call", {"name": "query", "arguments": failure_args | {
                    "options": {"rule": failure_rule, "threshold": "2"}}})["structuredContent"]
                assert below["matched_count"] == 0 and below["usb_failure_coverage"] == failure_coverage
                failed_device, failed_pipe = re.search(r"\| (\d+) \| (\d+) \|$", usb_rows[1][1]).groups()
                finding_args = {
                    "capture": usb_handle, "view": "findings",
                    "filter": {"usb_provider": "ucx", "usb_device": failed_device,
                               "usb_pipe": failed_pipe, "usb_transfer": "bulk_or_interrupt", "usb_status": "failed"},
                    "options": {"rule": rule, "threshold": "1", "min_samples": "1"},
                }
                finding = request("tools/call", {"name": "query", "arguments": finding_args})
                assert not finding["isError"], finding
                finding_cli = invoke(executable, "query", usb_source, "--view", "findings",
                                     "--rule", rule, "--threshold", "1", "--min-samples", "1",
                                     "--usb-provider", "ucx", "--usb-device", failed_device,
                                     "--usb-pipe", failed_pipe, "--usb-transfer", "bulk_or_interrupt",
                                     "--usb-status", "failed").stdout.decode()
                assert "Observations: 1 | Candidates: 1" in finding_cli
                assert re.sub(r"^Artifact: .+\n", "", finding["content"][0]["text"], flags=re.M) == finding_cli
                actions = finding["structuredContent"]["followups"]
                dispatch_action, completion_action = [step["arguments"] for step in actions if step["tool"] == "inspect"]
                assert [dispatch_action["id"], completion_action["id"]] == ["E3", "E4"]
                assert set(dispatch_action["fields"]) <= set(completion_action["fields"])
                assert "fid_IRP_NtStatus" in completion_action["fields"] and "fid_IRP_NtStatus" not in dispatch_action["fields"]
                for evidence in (dispatch_action, completion_action):
                    assert {"fid_UcxController", "fid_UsbDevice", "fid_PipeHandle", "fid_IRP_Ptr", "fid_URB_Ptr"} <= set(evidence["fields"])
                    page = tool("inspect", evidence)
                    assert f'| {evidence["id"]} |' in page and "| Properties |" not in page
                    assert "fid&#95;URB&#95;TransferBufferLength" in page
                    assert f'| {evidence["id"]} | {evidence["time_ns"]} |' in page
                wrong_time = completion_action | {"time_ns": str(int(completion_action["time_ns"]) + 1)}
                assert "EVENT_NOT_FOUND" in tool("inspect", wrong_time, error=True)
                assert not {"file.io", "disk.io", "scheduler.ready"}.intersection(
                    step["arguments"].get("view") for step in actions
                ), actions
                [detail] = [step["arguments"] for step in actions if step["arguments"].get("view") == "usb.io"]
                assert all(detail["filter"][key] == value for key, value in finding_args["filter"].items())
                assert "Selected USB completions: 1" in tool("query", detail)
                finding_args["filter"] = {**finding_args["filter"], "usb_provider": "usbport"}
                assert "Observations: 0 | Candidates: 0" in tool("query", finding_args)
                usb_comparison = {
                    "baseline": usb_handle, "candidate": usb_handle,
                    "view": "overview", "metric": "usb.transfer.ns", "percentile": "p99",
                    "filter": {"usb_provider": "ucx", "usb_transfer": "bulk_or_interrupt"},
                    "include_rows": True,
                }
                compared = request("tools/call", {"name": "compare", "arguments": usb_comparison})
                assert not compared["isError"], compared
                compared_md = compared["content"][0]["text"]
                verify_artifact(compared_md)
                cli = invoke(executable, "compare", usb_source, usb_source,
                             "--metric", "usb.transfer.ns", "--percentile", "p99",
                             "--usb-provider", "ucx", "--usb-transfer", "bulk_or_interrupt").stdout.decode()
                assert normalize_compare(compared_md) == cli
                compared_info = compared["structuredContent"]
                assert compared_info["baseline"]["usb_coverage"] == {
                    "undecoded": "1", "omitted": "0", "unmatched_dispatches": "3",
                }
                compared_row, = compared_info["rows"]
                expected_side = {"value": str(p99), "records": "4", "observed": "2",
                                 "evidence": [dispatch, completion]}
                assert compared_row["unit"] == "ns" and compared_row["baseline"] == expected_side
                assert compared_row["candidate"] == expected_side and compared_row["delta"] == "0"
                first_ns, second_ns = (int(row[0]) for row in usb_rows[:2])
                cadence_opts = ("--view", "timeline", "--metric", "usb.completion.interval.ns",
                                "--usb-device", device, "--usb-pipe", pipe,
                                "--from-ns", str(second_ns), "--to-ns", str(second_ns + 1),
                                "--bucket-ns", "1", "--metrics", "count,observed,p99", "--sort", "p99:desc")
                cadence_cli = invoke(executable, "query", usb_source, *cadence_opts).stdout.decode()
                assert f"| 1 | 1 | {second_ns - first_ns} | E2 | E4 |" in cadence_cli
                cadence_args = {"capture": usb_handle, "view": "timeline", "include_rows": True,
                                "options": {"metric": "usb.completion.interval.ns", "bucket_ns": "1"},
                                "metrics": ["count", "observed", "p99"], "sort": [{"field": "p99", "order": "desc"}],
                                "filter": {"usb_device": device, "usb_pipe": pipe, "from_ns": str(second_ns),
                                           "to_ns": str(second_ns + 1)}}
                cadence = request("tools/call", {"name": "query", "arguments": cadence_args})
                assert not cadence["isError"], cadence
                assert re.sub(r"^Artifact: .+\n", "", cadence["content"][0]["text"], flags=re.M) == cadence_cli
                cadence_info = cadence["structuredContent"]
                assert cadence_info["rows"][0]["previous_completion_evidence"] == "E2"
                assert [step["arguments"]["id"] for step in cadence_info["followups"]
                        if step["tool"] == "inspect"] == ["E2", "E4"]
                failed_only = cadence_args | {"filter": cadence_args["filter"] | {"usb_status": "failed"}}
                no_previous = request("tools/call", {"name": "query", "arguments": failed_only})
                assert not no_previous["isError"], no_previous
                assert no_previous["structuredContent"]["rows"][0]["metrics"]["observed"] == "0"
                assert second_ns > first_ns + 3
                overlap_filter = cadence_args["filter"] | {"from_ns": str(first_ns + 1), "to_ns": str(first_ns + 3)}
                overlap_args = cadence_args | {
                    "options": {"metric": "usb.completion.overlap.ns", "bucket_ns": "1"},
                    "filter": overlap_filter, "metrics": ["observed", "sum", "p99"], "limit": 1,
                    "sort": [{"field": "time", "order": "asc"}],
                }
                left = request("tools/call", {"name": "query", "arguments": overlap_args})
                assert not left["isError"], left
                right = request("tools/call", {"name": "query", "arguments": overlap_args | {
                    "cursor": left["structuredContent"]["next_cursor"]}})
                assert not right["isError"], right
                for page, start in ((left, first_ns + 1), (right, first_ns + 2)):
                    [piece] = page["structuredContent"]["rows"]
                    assert (piece["from_ns"], piece["to_ns"]) == (str(start), str(start + 1)), piece
                    assert piece["metrics"] == {"observed": "1", "sum": "1", "p99": "1"}, piece
                    assert [piece["previous_completion_evidence"], piece["evidence"]] == ["E2", "E4"], piece
                compared_overlap = request("tools/call", {"name": "compare", "arguments": usb_comparison | {
                    "metric": "usb.completion.overlap.ns", "window": "independent", "percentile": "p99",
                    "baseline_from_ns": str(first_ns + 1), "baseline_to_ns": str(first_ns + 2),
                    "candidate_from_ns": str(first_ns + 1), "candidate_to_ns": str(first_ns + 3)}})
                assert not compared_overlap["isError"], compared_overlap
                [overlap] = compared_overlap["structuredContent"]["rows"]
                assert overlap["baseline"]["value"] == "1" and overlap["candidate"]["value"] == "2", overlap
                assert overlap["baseline"]["evidence"] == overlap["candidate"]["evidence"] == ["E2", "E4"], overlap
                overlap_actions = [step["arguments"] for step in compared_overlap["structuredContent"]["followups"]
                                   if step["tool"] == "query"]
                assert len(overlap_actions) == 2
                for action, width in zip(overlap_actions, ("1", "2"), strict=True):
                    assert action["options"] == {"metric": "usb.completion.overlap.ns",
                        "bucket_ns": width, "bucket_alignment": "selection"}
                    detail = request("tools/call", {"name": "query", "arguments": action})
                    assert not detail["isError"], detail
                    [ranked] = detail["structuredContent"]["rows"]
                    assert ranked["metrics"]["p99"] == width
                    assert [ranked["previous_completion_evidence"], ranked["evidence"]] == ["E2", "E4"]
                bounds = {"baseline_from_ns": str(first_ns), "baseline_to_ns": str(second_ns),
                          "candidate_from_ns": str(second_ns), "candidate_to_ns": str(second_ns + 1)}
                phased_args = usb_comparison | bounds | {"window": "independent",
                                                        "histogram_bounds": histogram_bounds}
                phased = request("tools/call", {"name": "compare", "arguments": phased_args})
                assert not phased["isError"], phased
                phased_info = phased["structuredContent"]
                assert phased_info["histogram_bounds"] == histogram_bounds
                [phased_row] = phased_info["rows"]
                for side, start, end, ids in (("baseline", first_ns, second_ns, ["E1", "E2"]),
                                              ("candidate", second_ns, second_ns + 1, ["E3", "E4"])):
                    assert phased_info[side]["from_ns"] == str(start) and phased_info[side]["to_ns"] == str(end)
                    assert phased_info[side]["duration_ns"] == str(end - start)
                    assert phased_row[side]["evidence"] == ids and phased_row[side]["observed"] == "1"
                    duration = durations[0 if side == "baseline" else 1]
                    bin_index = sum(duration > int(bound) for bound in histogram_bounds)
                    assert phased_row[side]["histogram_counts"] == [
                        str(int(index == bin_index)) for index in range(len(histogram_bounds) + 1)
                    ]
                phased_cli = invoke(executable, "compare", usb_source, usb_source, "--window", "independent",
                                    "--metric", "usb.transfer.ns", "--percentile", "p99", "--usb-provider", "ucx",
                                    "--usb-transfer", "bulk_or_interrupt", "--baseline-from", str(first_ns),
                                    "--baseline-to", str(second_ns), "--candidate-from", str(second_ns),
                                    "--candidate-to", str(second_ns + 1), *histogram_options).stdout.decode()
                assert normalize_compare(phased["content"][0]["text"]) == phased_cli
                other_pipe = str(int(pipe) + 1)
                usb_scope = {"baseline_usb_device": device, "candidate_usb_device": device,
                             "baseline_usb_pipe": pipe, "candidate_usb_pipe": other_pipe}
                scoped_comparison = usb_comparison | usb_scope
                scoped_reply = request("tools/call", {"name": "compare", "arguments": scoped_comparison})
                assert not scoped_reply["isError"], scoped_reply
                scoped_info = scoped_reply["structuredContent"]
                assert scoped_info["baseline"]["usb_device"] == device and scoped_info["baseline"]["usb_pipe"] == pipe
                assert scoped_info["candidate"]["usb_device"] == device and scoped_info["candidate"]["usb_pipe"] == other_pipe
                scoped_row, = scoped_info["rows"]
                assert scoped_row["baseline"] == expected_side
                assert scoped_row["candidate"]["value"] is None and scoped_row["candidate"]["records"] == "0"
                [tail] = [step["arguments"] for step in scoped_info["followups"] if step["tool"] == "query"]
                assert tail["view"] == "findings" and tail["options"] == {"rule": rule, "threshold": str(p99)}
                assert tail["filter"] == usb_comparison["filter"] | {"usb_device": device, "usb_pipe": pipe,
                    "from_ns": scoped_info["baseline"]["from_ns"], "to_ns": scoped_info["baseline"]["to_ns"]}
                assert f"| {dispatch} | {completion} |" in tool("query", tail)
                scope_flags = [flag for name, value in usb_scope.items()
                               for flag in ("--" + name.replace("_", "-"), value)]
                scoped_cli = invoke(executable, "compare", usb_source, usb_source,
                                    "--metric", "usb.transfer.ns", "--percentile", "p99", "--usb-provider", "ucx",
                                    "--usb-transfer", "bulk_or_interrupt", *scope_flags).stdout.decode()
                assert normalize_compare(scoped_reply["content"][0]["text"]) == scoped_cli
                missing_pipe = {key: value for key, value in scoped_comparison.items() if key != "candidate_usb_pipe"}
                assert "INVALID_FILTER" in tool("compare", missing_pipe, error=True)
                assert [step["arguments"]["id"] for step in compared_info["followups"]
                        if step["tool"] == "inspect"] == [dispatch, completion]
                failed = usb_comparison | {"filter": {"usb_status": "failed"}}
                failed_result = request("tools/call", {"name": "compare", "arguments": failed})
                assert not failed_result["isError"], failed_result
                assert failed_result["structuredContent"]["rows"][0]["baseline"] == {
                    "value": str(expected[1][0]), "records": "1", "observed": "1", "evidence": ["E3", "E4"],
                }
                unpaired_ns = int(usb_rows[2][0])
                unpaired = usb_comparison | {"filter": {
                    "from_ns": str(unpaired_ns), "to_ns": str(unpaired_ns + 1),
                }}
                unpaired_result = request("tools/call", {"name": "compare", "arguments": unpaired})
                assert not unpaired_result["isError"], unpaired_result
                assert unpaired_result["structuredContent"]["rows"][0]["baseline"] == {
                    "value": None, "records": "1", "observed": "0", "evidence": [],
                }
                assert "INVALID_FILTER" in tool("compare", usb_comparison | {
                    "baseline_process": "P1",
                }, error=True)
                grouped_latency = request("tools/call", {"name": "query", "arguments": {
                    "capture": usb_handle, "view": "timeline", "group_by": ["pipe", "operation", "status"],
                    "options": {"metric": "usb.transfer.ns", "bucket_ns": "1000000000000"},
                    "metrics": latency_fields, "sort": [{"field": "p99", "order": "desc"}],
                    "include_rows": True}})
                assert not grouped_latency["isError"], grouped_latency
                grouped_summary = grouped_latency["structuredContent"]
                top = grouped_summary["rows"][0]
                [scoped] = [step["arguments"] for step in grouped_summary["followups"]
                             if step["arguments"].get("view") == "usb.io"]
                assert scoped["filter"] == {
                    "from_ns": top["from_ns"], "to_ns": top["to_ns"],
                    "usb_provider": "ucx", "usb_device": device, "usb_pipe": pipe,
                    "usb_transfer": "bulk_or_interrupt",
                    "usb_status": "failed" if top["metrics"]["failures"] == "1" else "success",
                }
                assert f'Selected USB completions: {top["metrics"]["count"]}' in tool("query", scoped)
                [scoped_finding] = [step["arguments"] for step in grouped_summary["followups"]
                                    if step["arguments"].get("view") == "findings"]
                assert scoped_finding["filter"] == scoped["filter"]
                assert scoped_finding["options"] == {"rule": rule, "threshold": top["metrics"]["p99"]}
                inclusive = request("tools/call", {"name": "query", "arguments": {
                    "capture": usb_handle, "view": "timeline", "filter": scoped["filter"],
                    "options": {"metric": "usb.transfer.ns", "bucket_ns": "1000000000000",
                                "threshold": top["metrics"]["p99"]},
                    "sort": [{"field": "at_or_above_threshold", "order": "desc"}],
                    "metrics": ["above_threshold", "at_or_above_threshold"], "include_rows": True}})
                assert not inclusive["isError"], inclusive
                inclusive_info = inclusive["structuredContent"]
                assert inclusive_info["rows"][0]["metrics"] == {
                    "above_threshold": "0", "at_or_above_threshold": "1", "observed": top["metrics"]["observed"]}
                [inclusive_finding] = [action["arguments"] for action in inclusive_info["followups"]
                                       if action["arguments"].get("view") == "findings"]
                assert inclusive_finding["filter"] == scoped["filter"]
                assert inclusive_finding["options"] == scoped_finding["options"]
                assert "Matched: 1" in tool("query", inclusive_finding)
                scoped_result = request("tools/call", {"name": "query", "arguments": scoped_finding})
                assert not scoped_result["isError"], scoped_result
                assert f'Observations: {top["metrics"]["observed"]} |' in scoped_result["content"][0]["text"]
                assert [step["arguments"]["id"] for step in scoped_result["structuredContent"]["followups"]
                        if step["tool"] == "inspect"] == [dispatch, completion]
                assert "Selected USB completions: 0" in tool("query", usb_args | {
                    "filter": {"usb_provider": "usbport", "usb_device": device, "usb_pipe": pipe}})
                usb_page = tool("query", usb_args)
                verify_artifact(usb_page)
                assert re.sub(r"^Artifact: .+\n", "", usb_page, flags=re.MULTILINE) == usb_cli
                usb_page = tool("query", usb_args | {"limit": 2})
                cursor = re.search(r"^Next cursor: (.+)$", usb_page, re.MULTILINE)[1]
                tail = tool("query", usb_args | {"limit": 2, "cursor": cursor})
                verify_artifact(tail)
                assert re.findall(pattern, tail, re.MULTILINE) == usb_rows[2:]
                edge = tool("query", usb_args | {"filter": {
                    "from_ns": usb_rows[0][0], "to_ns": usb_rows[1][0]}})
                assert "Selected USB completions: 1" in edge and "| E1 | E2 |" in edge
                ranked_args = usb_args | {"sort": "bytes_desc", "limit": 1,
                                          "filter": {"usb_device": device, "usb_pipe": pipe}}
                ranked = request("tools/call", {"name": "query", "arguments": ranked_args})
                assert not ranked["isError"], ranked
                ranked_text = ranked["content"][0]["text"]
                verify_artifact(ranked_text)
                assert re.sub(r"^Artifact: .+\n", "", ranked_text, flags=re.MULTILINE).rsplit(
                    "Next cursor: ", 1)[0] == ranked_cli.rsplit("Next cursor: ", 1)[0]
                metadata = ranked["structuredContent"]
                assert metadata["matched_count"] == 4 and metadata["returned_count"] == 1
                assert [step["arguments"]["id"] for step in metadata["followups"]] == ["E1", "E2"]
                assert metadata["has_more"]
                cursor = metadata["next_cursor"]
                tail = tool("query", ranked_args | {"cursor": cursor, "limit": 3})
                assert re.findall(pattern, tail, re.MULTILINE) == [
                    usb_rows[2], usb_rows[3], usb_rows[1],
                ]
                assert "INVALID_CURSOR" in tool(
                    "query", ranked_args | {"cursor": cursor, "sort": "duration_desc"}, error=True)
                assert "INVALID_CURSOR" in tool(
                    "query", ranked_args | {"cursor": cursor, "filter": {"usb_device": device}}, error=True)
                assert "INVALID_CURSOR" in tool(
                    "query", ranked_args | {"cursor": cursor, "filter": {
                        "usb_device": device, "usb_pipe": pipe, "usb_provider": "ucx"}}, error=True)
                group = tool("query", usb_args | {"group_by": "pipe", "filter": {
                    "usb_transfer": "bulk_or_interrupt", "usb_status": "failed",
                }})
                assert "Selected USB completions: 1" in group
                assert "Percentiles use nearest rank" in group and "| E4 |" in group
                compound = request("tools/call", {"name": "query", "arguments": usb_args | {
                    "group_by": ["device", "pipe", "status"], "sort": "p99_desc", "limit": 1,
                }})
                assert not compound["isError"], compound
                coverage = compound["structuredContent"]["group_coverage"]
                assert coverage["selected_records"] == 4 and coverage["matched_groups"] >= 2
                assert coverage["returned_groups"] == 1
                assert "status=" in compound["content"][0]["text"], compound
                status_page = tool("query", {"capture": usb_handle, "view": "events",
                                             "fields": ["fid_IRP_NtStatus"]})
                assert re.search(r"^\| E4 \| .*\| partial \| 3221225473 \|$", status_page, re.MULTILINE), status_page
                assert re.search(r"^\| E5 \| .*\| partial \| N/A \|$", status_page, re.MULTILINE), status_page
                assert "INVALID_FILTER" in tool("query", usb_args | {"filter": {"tid": 1}}, error=True)
                tool("close_capture", {"capture": usb_handle})

            iso_trace = inputs / "iso.etl"
            iso_index = iso_trace.with_suffix(".etli")
            invoke(generator, iso_trace, "--usb-iso")
            iso_cli = invoke(executable, "query", iso_trace, "--view", "usb.io").stdout.decode()
            assert "Selected USB completions: 3" in iso_cli, iso_cli
            assert "Unsupported or unusable: 1" in iso_cli, iso_cli
            assert "Dispatches without a verified pair: 1" in iso_cli, iso_cli
            assert "Paired completions: 1 | Observed failures: 1 | Known transfers: 2" in iso_cli
            assert "Requested bytes for paired completions: 4096 | Observed transferred bytes: 1088" in iso_cli
            assert re.search(r"\| UCX \| Isochronous \| 4096 \| 1024 \| \d+ \| \d+ \| 0x0 \| 0x0 \| 4 \| 1 \| E1 \| E2 \|", iso_cli), iso_cli
            assert re.search(r"\| UCX \| Isochronous \| N/A \| 64 \| N/A \| \d+ \| 0x0 \| 0x0 \| 4 \| 0 \| N/A \| E5 \|", iso_cli), iso_cli
            assert re.search(r"\| UCX \| Isochronous \| N/A \| N/A \| N/A \| \d+ \| 0xc0000001 \| 0xc0000001 \| 4 \| 4 \| N/A \| E6 \|", iso_cli), iso_cli
            invoke(executable, "index", iso_trace, "--out", iso_index)
            assert invoke(executable, "query", iso_index, "--view", "usb.io").stdout.decode() == iso_cli
            usb_report = root / "usb-report"
            usb_index_page = invoke(executable, "report", iso_index, "--out", usb_report).stdout.decode()
            assert "[usb.io](io/usb.md)" in usb_index_page
            assert (usb_report / "io/usb.md").read_text(encoding="utf-8") == iso_cli
            assert "[E2](evidence/E2.md)" in usb_index_page
            for iso_source in (iso_trace, iso_index):
                opened = tool("open_capture", {"path": iso_source.name})
                handle = re.search(r"^Capture: (C\d+)$", opened, re.MULTILINE)[1]
                page = tool("query", {"capture": handle, "view": "usb.io"})
                verify_artifact(page)
                assert re.sub(r"^Artifact: .+\n", "", page, flags=re.MULTILINE) == iso_cli
                detail = tool("inspect", {"capture": handle, "id": "E4",
                                          "fields": ["fid_IRP_NtStatus"]})
                assert re.search(r"^\| E4 \| .*\| partial \| N/A \|$", detail, re.MULTILINE), detail
                tool("close_capture", {"capture": handle})

            process.stdin.write(b"{invalid}\n")
            process.stdin.flush()
            assert json.loads(process.stdout.readline())["error"]["code"] == -32700
            process.stdin.write(b"x" * 65537 + b"\n")
            process.stdin.flush()
            assert json.loads(process.stdout.readline())["error"]["code"] == -32700
            assert request("ping", {}) == {}
            process.stdin.close()
            assert process.wait(timeout=5) == 0
            assert process.stdout.read() == b""
            assert process.stderr.read() == b""
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    main(*map(pathlib.Path, sys.argv[1:]))
