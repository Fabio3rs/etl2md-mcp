"""Offline AArch64 ELF symbolization with a synthetic mmap2 and real DWARF."""

import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from perf_data import trace_fixture


def record(kind, payload, misc=0):
    return struct.pack("<IHH", kind, misc, 8 + len(payload)) + payload


def capture(build_id, file_offset, virtual_offsets, base=0x55550000,
            path=b"/guest/fixture\0", periods=None, frequency=False):
    pid = 12
    ids = struct.pack("<Q", 7)
    layout = 1 | 2 | 4 | (1 << 16)
    if periods is not None:
        layout |= 1 << 8
    flags = (1 << 18) | (frequency << 10)
    attr = (struct.pack("<IIQQQQQ", 1, 64, 0, 100, layout, 0, flags) +
            bytes(16) + struct.pack("<QQ", 104, 8))
    trailer = struct.pack("<IIQQ", pid, pid, 100, 7)
    mapping = (struct.pack("<IIQQQ", pid, pid, base, 65536, file_offset) +
               struct.pack("<B3x20sII", len(build_id), build_id, 5, 2) +
               path)
    mapping += bytes((-len(mapping)) % 8)
    data = (record(7, struct.pack("<IIIIQ", pid, 1, pid, 1, 90)) +
            record(10, mapping + trailer, (1 << 14) | 2))
    for i, offset in enumerate(virtual_offsets):
        sample = struct.pack("<QQIIQ", 7, base + offset, pid, pid, 110 + i)
        if periods is not None:
            sample += struct.pack("<Q", periods[i])
        data += record(9, sample, 2)
    header = struct.pack("<8s12Q", b"PERFILE2", 104, 80, 112, len(attr),
                         112 + len(attr), len(data), 0, 0, 0, 0, 0, 0)
    return header + ids + attr + data


def offcpu_capture(build_id, file_offset, instruction):
    pid, base = 12, 0x55550000

    def events(sample, pack):
        mapping = (pack("IIQQQ", pid, pid, base, 65536, file_offset) +
                   pack("B3x20sII", len(build_id), build_id, 5, 2) + b"/guest/fixture\0")
        mapping += bytes((-len(mapping)) % 8)
        return (record(7, pack("IIIIQ", pid, 1, pid, 1, 90)) +
                record(10, mapping, (1 << 14) | 2) + record(82, b"") +
                sample(7, 110, pack("H2xIII", 101, pid, 13, 1), (pid, pid),
                       (0xffffffff80001000, base + instruction)) +
                sample(8, 120, pack("H2xI", 102, pid), (13, 13)) +
                sample(7, 130, pack("H2xIII", 101, 13, pid, 0), (13, 13)))

    formats = (("sched_switch", ("prev_pid", "next_pid", "prev_state")), ("sched_wakeup", ("pid",)))
    return trace_fixture("<", "sched", formats, events, include_tid=True, callchains=True)


def main(executable, clang, symbolizer, objcopy, nm):
    environment = dict(os.environ, ETL2MD_LLVM_SYMBOLIZER=str(Path(symbolizer).resolve()))

    def invoke(*args):
        result = subprocess.run(args, capture_output=True, env=environment, timeout=30)
        assert result.returncode == 0, result.stderr.decode(errors="replace")
        return result.stdout.decode().replace("\r\n", "\n")

    with tempfile.TemporaryDirectory(prefix="etl2md-elf-test-") as tmp:
        root = Path(tmp)
        symbols = root / "symbols"
        artifacts = root / "reports"
        staging = root / "temp"
        symbols.mkdir()
        artifacts.mkdir()
        staging.mkdir()
        for key in ("TEMP", "TMP", "TMPDIR"):
            environment[key] = str(staging)
        source = root / "fixture.cpp"
        original = root / "original.elf"
        image = symbols / "fixture"
        debug = symbols / ".build-id" / "11" / ("223344" * 6 + "55.debug")
        build_id = bytes.fromhex("11" + "223344" * 6 + "55")
        source.write_text(
            "[[gnu::always_inline]] inline int twice(int n) { return n * 2 + 3; }\n"
            "[[gnu::noinline]] int leaf(int n) { volatile int result = twice(n); return result; }\n"
            "template<class T> [[gnu::noinline]] T templated_leaf(T n) {\n"
            "    volatile T result = n * 5; return result;\n"
            "}\n"
            "template<class T> struct Number { T value; };\n"
            "[[gnu::noinline]] int operator|(Number<int> n, int mask) {\n"
            "    volatile int result = n.value | mask; return result;\n"
            "}\n"
            'extern "C" void _start() {\n'
            "    volatile int result = Number<int>{templated_leaf(leaf(71))} | 4; (void)result;\n"
            "}\n",
            encoding="utf-8")
        invoke(clang, "--target=aarch64-linux-gnu", "-fuse-ld=lld", "-nostdlib",
               "-O2", "-g", "-fno-exceptions", "-fno-pie", "-no-pie",
               "-Wl,-Ttext=0x510000", "-Wl,--threads=1", "-Wl,--build-id=0x" + build_id.hex(),
               "-o", original, source)
        symbols_out = invoke(nm, "--print-size", original)
        address, size = [int(v, 16) for v in
                         re.search(r"^([0-9a-f]+) ([0-9a-f]+) T _Z4leafi$",
                                   symbols_out, re.M).groups()]
        elf = original.read_bytes()
        entry, stride, count = struct.unpack_from("<Q", elf, 32)[0], *struct.unpack_from("<HH", elf, 54)
        for n in range(count):
            kind, flags, offset, vma, _, filesz = struct.unpack_from("<IIQQQQ", elf, entry + n * stride)
            if kind == 1 and flags & 1 and vma <= address < vma + filesz:
                break
        else:
            raise AssertionError("leaf must be inside an executable segment")
        assert vma != offset and offset != 0
        offsets = [address - vma + i for i in range(0, size, 4)]
        trace = root / "elf.data"
        trace.write_bytes(capture(build_id, offset, offsets))
        template_address = int(re.search(r"^([0-9a-f]+) [0-9a-f]+ W _Z14templated_leafIiET_S0_$",
                                         symbols_out, re.M)[1], 16)
        operator_address = int(re.search(r"^([0-9a-f]+) [0-9a-f]+ T _Zor6NumberIiEi$",
                                         symbols_out, re.M)[1], 16)
        assert all(vma <= ip < vma + filesz for ip in (template_address, operator_address))
        template_trace = root / "template.data"
        template_trace.write_bytes(capture(build_id, offset, [template_address - vma, operator_address - vma]))
        debug.parent.mkdir(parents=True)
        invoke(objcopy, "--only-keep-debug", original, debug)
        invoke(objcopy, "--strip-debug", original, image)
        query = ("--view", "cpu.functions", "--symbols", "local", "--symbol-root", symbols)
        report = invoke(executable, "query", trace, *query)
        assert "leaf(int)" in report and "fixture.cpp:2" in report, report
        template_report = invoke(executable, "query", template_trace, *query)
        template_name = "int templated_leaf<int>(int)"
        assert f"| `{template_name}` |" in template_report, template_report
        assert "| operator&#124;(Number&#60;int&#62;, int) |" in template_report, template_report
        inspected = [invoke(executable, "inspect", trace, "--id", f"E{i + 3}",
                            "--symbols", "local", "--symbol-root", symbols) for i in range(len(offsets))]
        assert any("inline twice(int)" in text for text in inspected), inspected
        assert build_id.hex() in invoke(executable, "query", trace, "--view", "modules")
        index = root / "elf.etli"
        invoke(executable, "index", trace, "--out", index)
        assert index.read_bytes().startswith(b"ETL2MDI8")
        assert invoke(executable, "query", index, *query) == report
        assert "leaf(int)" not in invoke(executable, "query", index, "--view", "cpu.functions")
        rule = "cpu.function.share.v1"
        mixed = root / "mixed-symbols.data"
        mixed.write_bytes(capture(build_id, offset, offsets[:2] * 30 + [0x10001] * 80))
        symbol_options = ("--symbols", "local", "--symbol-root", symbols)
        diagnosis = invoke(executable, "query", mixed, "--view", "diagnose", *symbol_options)
        function = next(line for line in diagnosis.splitlines() if f"| {rule} |" in line)
        assert "| Observation | 1000 basis points | 100 | 140 | 1 | 4285.714 | E3 |" in function, function
        assert "Symbolized: 60/140. Leader: leaf(int)" in function, function
        starter = invoke(executable, "describe", mixed, "--view", "findings", "--rule", rule, *symbol_options)
        assert f"--rule {rule} --symbols local --symbol-root SYMBOL_ROOT --perf-event 1" in starter, starter
        missing = invoke(executable, "query", mixed, "--view", "diagnose", "--from-ns", "100", *symbol_options)
        function = next(line for line in missing.splitlines() if f"| {rule} |" in line)
        assert "| Missing evidence |" in function and re.search(r"Symbolized: 0/[1-9]\d*\.", function), function
        assert rule not in invoke(executable, "query", mixed, "--view", "diagnose")
        rebased = root / "rebased.data"
        rebased.write_bytes(capture(build_id, offset, offsets, base=0x77770000,
                                    path=b"/other/name\0"))
        delta = invoke(executable, "compare", index, rebased, "--view", "cpu.hotspots")
        assert "Alignment: recorded ELF Build ID and mapped file offset." in delta, delta
        deltas = re.findall(r"^\| fixture\+0x[0-9a-f]+ \(ELF Build ID [a-f0-9]+\) "
                            r"\| 1 \| 1 \| 0 \|", delta, re.M)
        assert len(deltas) == len(offsets), delta
        weighted = root / "periods.data"
        lighter = root / "lighter.data"
        # The unmapped IP contributes to the denominator. The mapped cost falls
        # while its share rises because the total falls faster.
        ips = [offsets[0], offsets[0], 0x10001]
        weighted.write_bytes(capture(build_id, offset, ips, periods=[5, 7, 12]))
        lighter.write_bytes(capture(build_id, offset, ips, periods=[4, 5, 3]))
        weighted_report = invoke(executable, "compare", weighted, lighter, "--view", "cpu.hotspots",
                                 "--weight", "period", "--baseline-work", "2", "--candidate-work", "2")
        assert "| 12 | 9 | -3 | -25% | changed | 0.75 | 6 | 4.5 | -1.5 | -25% | 50 | 75 | 25 |" in weighted_report
        assert "Total period (baseline/candidate): 24 / 12" in weighted_report
        frequency_trace = root / "frequency.data"
        frequency_trace.write_bytes(capture(build_id, offset, ips, frequency=True))
        missing_period = subprocess.run([executable, "compare", weighted, frequency_trace, "--view",
                                         "cpu.hotspots", "--weight", "period"],
                                        capture_output=True, env=environment, timeout=30)
        assert missing_period.returncode and b"need per-sample periods" in missing_period.stderr
        blocked = root / "blocked.data"
        inline_instruction = next(ip for ip, report in zip(offsets, inspected) if "inline twice(int)" in report)
        blocked.write_bytes(offcpu_capture(build_id, offset, inline_instruction))
        offcpu_args = ("--view", "offcpu.hotspots", "--symbols", "local", "--symbol-root", symbols)
        assert "leaf(int)" in invoke(executable, "query", blocked, *offcpu_args)
        assert "leaf(int)" not in invoke(executable, "query", blocked, "--view", "offcpu.hotspots")
        offcpu_tree = invoke(executable, "query", blocked, "--view", "offcpu.calltree",
                            "--symbols", "local", "--symbol-root", symbols)
        assert "leaf(int)" in offcpu_tree and "fixture.cpp:2" in offcpu_tree
        blocked_index = root / "blocked.etli"
        invoke(executable, "index", blocked, "--out", blocked_index)
        with subprocess.Popen([executable, "mcp", "--stdio", "--input-root", root,
                               "--output-root", artifacts, "--symbol-root", symbols],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=environment) as server:
            request_id = 0

            def call(method, params, notify=False):
                nonlocal request_id
                message = dict(jsonrpc="2.0", method=method, params=params)
                if not notify:
                    request_id += 1
                    message["id"] = request_id
                server.stdin.write(json.dumps(message).encode() + b"\n")
                server.stdin.flush()
                if not notify:
                    response = json.loads(server.stdout.readline())
                    assert response["id"] == request_id and "error" not in response, response
                    return response["result"]

            def tool(name, **arguments):
                result = call("tools/call", dict(name=name, arguments=arguments))
                assert not result["isError"], result
                return result["content"][0]["text"]

            try:
                call("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                        clientInfo=dict(name="perf-symbol-test", version="1")))
                call("notifications/initialized", {}, notify=True)
                opened = tool("open_capture", path=index.name, symbols="local")
                handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                starter = call("tools/call", dict(name="describe", arguments=dict(
                    capture=handle, view="cpu.hotspots", perf_event=1)))
                assert not starter["isError"], starter
                [action] = starter["structuredContent"]["followups"]
                assert action["arguments"]["group_by"] == ["symbol"]
                assert action["arguments"]["metrics"] == ["samples", "period"]
                assert action["arguments"]["sort"] == [{"field": "period", "order": "desc"}]
                starter_text = re.sub(r"^Artifact: .+\n", "", starter["content"][0]["text"], flags=re.M)
                assert starter_text == invoke(executable, "describe", index, "--view", "cpu.hotspots",
                                              "--perf-event", "1", "--symbols", "local", "--symbol-root", symbols)
                example = re.search(r"^Example: etl2md query CAPTURE (.+)$", starter_text, re.M)[1]
                example_args = [symbols if item == "SYMBOL_ROOT" else item for item in example.split()]
                ranked = tool(action["tool"], **action["arguments"])
                assert f"leaf(int) | {len(offsets)} | {100 * len(offsets)} | E3 |" in ranked, ranked
                assert re.sub(r"^Artifact: .+\n", "", ranked, flags=re.M) == invoke(
                    executable, "query", index, *example_args)
                rendered = tool("query", capture=handle, view="cpu.functions")
                artifact = re.search(r"^Artifact: (.+)$", rendered, re.M)[1]
                assert (artifacts / artifact).read_bytes() == rendered.encode()
                assert re.sub(r"^Artifact: .+\n", "", rendered, flags=re.M) == report
                finding = call("tools/call", {"name": "query", "arguments": {
                    "capture": handle, "view": "findings", "filter": {"perf_event": 1},
                    "options": {"rule": rule, "min_samples": "1"}}})
                assert not finding["isError"], finding
                coverage = finding["structuredContent"]["cpu_function_coverage"]
                assert coverage["selected_samples"] == coverage["symbolized_samples"] == str(len(offsets)), coverage
                assert coverage["leader"]["name"] == "leaf(int)" and coverage["leader"]["evidence"] == "E3", coverage
                assert re.sub(r"^Artifact: .+\n", "", finding["content"][0]["text"], flags=re.M) == invoke(
                    executable, "query", index, "--view", "findings", "--rule", rule, "--min-samples", "1",
                    "--perf-event", "1", *symbol_options)
                resolved = call("tools/call", dict(name="inspect", arguments=dict(
                    capture=handle, id="E3", include_event=True)))
                assert not resolved.get("isError"), resolved
                sample = resolved["structuredContent"]["event"]["sample"]
                assert sample["function"] == "leaf(int)"
                assert sample["source"]["line"] == 2 and sample["source"]["file"].endswith("fixture.cpp")
                assert sample["module"]["build_id"] == build_id.hex()
                assert sample["instruction_pointer"] == str(0x55550000 + offsets[0])
                ranked_functions = call("tools/call", {"name": "query", "arguments": {
                    "capture": handle, "view": "cpu.functions", "filter": {"perf_event": 1, "from_ns": "0"}}})
                assert not ranked_functions["isError"], ranked_functions
                [drill] = [step for step in ranked_functions["structuredContent"]["followups"]
                           if step["tool"] == "query"]
                args = drill["arguments"]
                assert args["filter"]["module"] == sample["module"]["id"]
                assert args["filter"]["perf_event"] == 1 and args["filter"]["from_ns"] == "0"
                detailed = call("tools/call", {"name": drill["tool"], "arguments": args})
                assert not detailed["isError"], detailed
                lines = detailed["structuredContent"]
                located = sum(int(row["metrics"]["samples"]) for row in lines["rows"] if "source" in row)
                assert located > 0 and lines["source_line_coverage"] == {
                    "observed": str(located), "selected": str(len(offsets))}
                assert sum(int(row["metrics"]["samples"]) for row in lines["rows"]) == len(offsets)
                for row in lines["rows"]:
                    if "source" not in row:
                        assert row["group"] == "N/A"
                        continue
                    resolved_line = call("tools/call", {"name": "inspect", "arguments": {
                        "capture": handle, "id": row["evidence"], "include_event": True}})
                    source = resolved_line["structuredContent"]["event"]["sample"]["source"]
                    assert row["source"] == source | {"module": args["filter"]["module"]}
                cli = invoke(executable, "query", index, "--view", "cpu.hotspots", "--from-ns", "0", "--perf-event", "1",
                             "--symbols", "local", "--symbol-root", symbols, "--group-by", "source_line", "--limit", "5",
                             "--module", args["filter"]["module"], "--function-rva", str(args["filter"]["function_rva"]),
                             "--metrics", "samples,share", "--sort", "count_desc")
                assert re.sub(r"^Artifact: .+\n", "", detailed["content"][0]["text"], flags=re.M) == cli
                wrong_rva = args["filter"] | {"function_rva": args["filter"]["function_rva"] + 1}
                absent = call("tools/call", {"name": drill["tool"], "arguments": args | {"filter": wrong_rva}})
                assert not absent["isError"] and absent["structuredContent"]["matched_count"] == 0, absent
                selected = {"perf_event": 1, "sample_tid": 12, "from_ns": "0", "to_ns": "100"}
                grouped = call("tools/call", {"name": "query", "arguments": {
                    "capture": handle, "view": "cpu.hotspots", "filter": selected,
                    "group_by": ["symbol"], "sort": "count_desc", "metrics": ["samples"], "include_rows": True}})
                assert not grouped["isError"], grouped
                group = grouped["structuredContent"]
                [action] = [step for step in group["followups"]
                            if step["arguments"].get("group_by") == ["source_line"]]
                assert action["arguments"]["filter"] == selected | {
                    "module": sample["module"]["id"], "function_rva": args["filter"]["function_rva"]}, action
                followed = call("tools/call", {"name": action["tool"], "arguments": action["arguments"]})
                assert not followed["isError"], followed
                line_coverage = followed["structuredContent"]["source_line_coverage"]
                [function] = group["rows"]
                assert line_coverage == {"selected": function["metrics"]["samples"],
                                         "observed": function["function"]["samples_with_source_lines"]}, followed
                tool("close_capture", capture=handle)
                opened = tool("open_capture", path=mixed.name, symbols="local")
                handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                selection = {"perf_event": 1, "from_ns": "0", "to_ns": "135", "pid": 12}
                result = call("tools/call", {"name": "query", "arguments": {
                    "capture": handle, "view": "diagnose", "filter": selection}})
                assert not result["isError"], result
                summary = result["structuredContent"]
                [row] = [item for item in summary["diagnosis"] if item["rule"] == rule]
                leader = row["cpu_function_coverage"]["leader"]
                [action] = [step for step in summary["followups"]
                            if step["arguments"].get("group_by") == ["source_line"]]
                assert action["arguments"]["filter"] == selection | {
                    "module": leader["module"], "function_rva": leader["function_rva"]}, action
                lines = call("tools/call", {"name": action["tool"], "arguments": action["arguments"]})
                assert not lines["isError"], lines
                assert lines["structuredContent"]["source_line_coverage"] == {
                    "selected": "60", "observed": leader["samples_with_source_lines"]}, lines
                assert int(leader["samples_with_source_lines"]) > 0, leader
                tool("close_capture", capture=handle)
                opened = tool("open_capture", path=frequency_trace.name, symbols="local")
                frequency_handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                frequency_starter = call("tools/call", dict(name="describe", arguments=dict(
                    capture=frequency_handle, view="cpu.hotspots", perf_event=1)))
                assert not frequency_starter["isError"], frequency_starter
                [action] = frequency_starter["structuredContent"]["followups"]
                assert action["arguments"]["metrics"] == ["samples"]
                assert action["arguments"]["sort"] == [{"field": "count", "order": "desc"}]
                assert "leaf(int)" in tool(action["tool"], **action["arguments"])
                tool("close_capture", capture=frequency_handle)
                opened = tool("open_capture", path=weighted.name, symbols="local")
                weighted_handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                selected = {"perf_event": 1, "symbol": "leaf(int)"}
                function_rank = call("tools/call", {"name": "query", "arguments": {
                    "capture": weighted_handle, "view": "cpu.functions", "filter": selected,
                    "sort": "period_desc"}})
                assert not function_rank["isError"], function_rank
                summary = function_rank["structuredContent"]
                assert summary["function_period_coverage"] == {
                    "selected_samples": "2", "known_periods": "2", "period": "12"}
                assert re.sub(r"^Artifact: .+\n", "", function_rank["content"][0]["text"], flags=re.M) == invoke(
                    executable, "query", weighted, "--view", "cpu.functions", "--perf-event", "1",
                    "--symbol", "leaf(int)", "--sort", "period_desc", *symbol_options)
                [action] = [step for step in summary["followups"] if step["arguments"].get("group_by") == ["source_line"]]
                selection = action["arguments"]
                assert selection["sort"] == "period_desc" and selection["options"] == {"coverage_by": "period"}
                assert all(selection["filter"][key] == value for key, value in selected.items())
                from_function = call("tools/call", {"name": action["tool"], "arguments": selection})
                assert not from_function["isError"], from_function
                by_period = call("tools/call", {"name": "query", "arguments": {
                    "capture": weighted_handle, "view": "cpu.hotspots", "filter": {"perf_event": 1, "symbol": "leaf(int)"},
                    "group_by": ["symbol"], "sort": "period_desc", "metrics": ["samples", "period"]}})
                assert not by_period["isError"], by_period
                [action] = [step for step in by_period["structuredContent"]["followups"]
                            if step["arguments"].get("group_by") == ["source_line"]]
                assert action["arguments"]["options"] == {"coverage_by": "period"}, action
                assert action["arguments"]["sort"] == "period_desc", action
                detailed_period = call("tools/call", {"name": action["tool"], "arguments": action["arguments"]})
                assert not detailed_period["isError"], detailed_period
                [line] = detailed_period["structuredContent"]["rows"]
                assert line["metrics"] == {"samples": "2", "period": "12", "share": 100}, line
                assert from_function["structuredContent"]["rows"] == [line]
                tool("close_capture", capture=weighted_handle)
                opened = tool("open_capture", path=template_trace.name, symbols="local")
                handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                rendered = tool("query", capture=handle, view="cpu.functions")
                artifact = re.search(r"^Artifact: (.+)$", rendered, re.M)[1]
                assert (artifacts / artifact).read_bytes() == rendered.encode()
                assert re.sub(r"^Artifact: .+\n", "", rendered, flags=re.M) == template_report
                resolved = call("tools/call", dict(name="inspect", arguments=dict(
                    capture=handle, id="E3", include_event=True)))
                assert not resolved.get("isError"), resolved
                assert resolved["structuredContent"]["event"]["sample"]["function"] == template_name
                tool("close_capture", capture=handle)
                baseline = tool("open_capture", path=weighted.name)
                candidate = tool("open_capture", path=lighter.name)
                baseline = re.search(r"^Capture: (C\d+)$", baseline, re.M)[1]
                candidate = re.search(r"^Capture: (C\d+)$", candidate, re.M)[1]
                comparison = call("tools/call", dict(name="compare", arguments=dict(
                    baseline=baseline, candidate=candidate, view="cpu.hotspots",
                    weight="period", baseline_work="2", candidate_work="2", include_rows=True)))
                assert not comparison["isError"], comparison
                result = comparison["structuredContent"]
                assert result["baseline"]["total_period"] == "24" and result["candidate"]["total_period"] == "12"
                [row] = result["rows"]
                assert row["unit"] == "ns" and row["baseline"]["observed"] == "2"
                assert row["delta"] == "-3" and row["per_work"] == {
                    "baseline": 6, "candidate": 4.5, "delta": -1.5, "delta_percent": -25}
                assert row["period_share"] == {
                    "baseline_percent": 50, "candidate_percent": 75, "delta_percentage_points": 25}
                assert re.sub(r"^Artifact: .+\n", "", comparison["content"][0]["text"],
                              flags=re.M) == weighted_report
                ordered = call("tools/call", dict(name="compare", arguments=dict(
                    baseline=baseline, candidate=candidate, view="cpu.hotspots",
                    weight="period", sort="delta:asc", include_rows=True)))
                assert not ordered["isError"], ordered
                assert ordered["structuredContent"]["sort"] == "delta:asc"
                assert ordered["structuredContent"]["rows"][0]["delta"] == "-3"
                assert re.sub(r"^Artifact: .+\n", "", ordered["content"][0]["text"], flags=re.M) == invoke(
                    executable, "compare", weighted, lighter, "--view", "cpu.hotspots",
                    "--weight", "period", "--sort", "delta:asc")
                tool("close_capture", capture=baseline)
                tool("close_capture", capture=candidate)
                opened = tool("open_capture", path=blocked_index.name, symbols="local")
                handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                observed = call("tools/call", dict(name="inspect", arguments=dict(
                    capture=handle, id="E4", include_event=True)))
                assert not observed.get("isError"), observed
                chain = observed["structuredContent"]["event"]["switch_out_callchain"]
                [frame] = chain["resolved_frames"]
                assert frame["index"] == 1 and frame["function"] == "leaf(int)"
                assert frame["source"]["file"].endswith("fixture.cpp") and frame["source"]["line"] == 2
                assert frame["inline_source"]["line"] == 1
                tool("close_capture", capture=handle)
                server.stdin.close()
                assert server.wait(timeout=10) == 0
            finally:
                if server.poll() is None:
                    server.kill()
        image.write_bytes(image.read_bytes().replace(build_id, bytes(20)))
        rejected = invoke(executable, "query", trace, *query)
        assert "No local executable ELF with the recorded build ID" in rejected
        assert "leaf(int)" not in rejected
        assert "leaf(int)" not in invoke(executable, "query", blocked, *offcpu_args)
        assert not list(staging.glob("etl2md-symbols-*")), "symbol staging directories remained"


if __name__ == "__main__":
    main(*sys.argv[1:])
