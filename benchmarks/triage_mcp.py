"""Replay and measure profiling investigations over MCP stdio."""

import argparse
import html
import json
import math
from pathlib import Path
import re
import statistics
import subprocess

from token_budget import context_tokens, initialize, session, verify_artifact


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def table(markdown):
    def cell(value):
        value = value.strip()
        if value.startswith("`") and value.endswith("`"):
            return value[1:-1]
        return html.unescape(value)

    rows = [line.strip("|").split("|") for line in markdown.splitlines() if line.startswith("|")]
    columns = [column.strip() for column in rows[0]]
    return [dict(zip(columns, map(cell, row)))
            for row in rows[2:]]


class Replay:
    def __init__(self, send, output, encoding, *, artifact_root=None):
        self.send = send
        self.output = output
        self.encoding = encoding
        self.artifact_root = artifact_root if artifact_root is not None else output
        self.calls = {}

    def record(self, label, reply, *, markdown="", arguments=None, client_instructions=""):
        result, elapsed, sent, received = reply
        cost = {"ms": elapsed / 1_000_000, "request_bytes": sent, "response_bytes": received}
        if self.encoding:
            cost.update(context_tokens(self.encoding, result, markdown=markdown, arguments=arguments,
                                       client_instructions=client_instructions))
        self.calls[label] = cost

    def call(self, tool, label, **arguments):
        reply = self.send("tools/call", {
            "name": tool, "arguments": arguments,
        })
        result = reply[0]
        markdown = result["content"][0]["text"]
        require(not result.get("isError"), f"{label}: {markdown}")
        if tool in {"query", "inspect", "compare"}:
            require(verify_artifact(self.artifact_root, markdown), f"{label}: missing Markdown artifact")
        self.record(label, reply, markdown=markdown, arguments=arguments)
        (self.output / f"{label}.md").write_text(markdown, encoding="utf-8")
        return markdown, result.get("structuredContent", {})

    def open(self, *, label="open", symbols="local", **arguments):
        markdown, _ = self.call("open_capture", label, symbols=symbols, **arguments)
        return re.search(r"^Capture: (C\d+)$", markdown, re.M)[1]

    def follow(self, result, label, **expected):
        for action in result["followups"]:
            args = action["arguments"]
            if all(args.get(key) == value for key, value in expected.items()):
                return self.call(action["tool"], label, **args)
        raise RuntimeError(f"{label}: missing follow-up with {expected}")


def hantek(replay, args):
    capture = replay.open(path=args.trace, index=args.index, storage="disk")
    diagnosis, diagnosed = replay.call("query", "capture-diagnosis", capture=capture, view="diagnose")
    rule = "file.sync.latency.v1"
    observation, = (row for row in diagnosed["diagnosis"] if row["rule"] == rule)
    require(observation["state"] == "observation" and observation["unit"] == "ns" and
            int(observation["measurement"]) >= int(observation["threshold"]) and
            observation["measurement"] == next(row["Measured"] for row in table(diagnosis) if row["Rule"] == rule),
            "The complete capture diagnosis did not report the measured sync latency")
    findings, _ = replay.follow(diagnosed, "capture-sync-findings", options={"rule": rule})
    leader = table(findings)[0]
    require(len(table(findings)) == 3 and (observation["measurement"], observation["evidence"]) ==
            (leader["Elapsed (ns)"], leader["Completion evidence"]),
            "The diagnostic measurement and evidence do not match the first finding")
    order = [{"field": "p99", "order": "desc"}]
    scope = {"process": "P250", "path": ".lsrec"}
    scoped_report, scoped = replay.call("query", "recorder-diagnosis", capture=capture, view="diagnose", filter=scope)
    cli = subprocess.check_output([args.executable.resolve(), "query", args.input_root / args.trace,
                                   "--index", args.input_root / args.index, "--storage", "disk", "--view", "diagnose",
                                   "--symbols", "local", "--symbol-root", args.symbols.resolve(),
                                   "--process", scope["process"], "--path", scope["path"]], encoding="utf-8")
    require(re.sub(r"^Artifact: .+\n", "", scoped_report, flags=re.M) == cli,
            "The CLI and MCP returned different diagnoses for the recorder")
    require({row["rule"] for row in scoped["diagnosis"]} == {"file.write.rate.v1", rule},
            "The file scope must exclude rules that cannot apply the selected path")
    sync_observation, = (row for row in scoped["diagnosis"] if row["rule"] == rule)
    require(sync_observation["measurement"] == "23501500" and sync_observation["observations"] == "7",
            "The scoped diagnosis must measure the recorder flushes")
    scoped_findings, _ = replay.follow(scoped, "recorder-sync-findings", options={"rule": rule}, filter=scope)
    recorder = table(scoped_findings)[0]
    require(recorder["Process"] == "P250" and recorder["Path"].endswith("physical_part0001.lsrec") and
            recorder["Completion evidence"] == sync_observation["evidence"],
            "The scoped evidence must resolve to the first recording segment")
    _, exact = replay.call("query", "segment-diagnosis", capture=capture, view="diagnose",
                           filter={**scope, "path_exact": recorder["Path"]})
    segment, = (row for row in exact["diagnosis"] if row["rule"] == rule)
    require(segment["observations"] == "1" and segment["evidence"] == sync_observation["evidence"],
            "The exact path must select only the peak sync on the first segment")
    system, system_links = replay.call(
        "query", "system-disk", capture=capture, view="timeline", group_by=["device"],
        options={"metric": "disk.write.ns", "bucket_ns": "100000000"},
        sort=order, metrics=["count", "p50", "p95", "p99"], limit=3,
    )
    operations, coverage = replay.call(
        "query", "recording-operations", capture=capture, view="file.io", filter=scope,
        group_by=["operation"], options={"duration_stats": True}, sort=order,
        metrics=["count", "p50", "p95", "p99", "max"], limit=6,
    )
    ranked, ranked_links = replay.call(
        "query", "recording-sync", capture=capture, view="timeline", filter=scope,
        group_by=["path"], options={"metric": "file.sync.ns", "bucket_ns": "100000000"},
        sort=order, metrics=["count", "p99", "max"], limit=4,
    )
    sync, write, read = table(operations)
    require([row["Group"] for row in (sync, write, read)] == ["sync", "write", "read"],
            "Expected sync to rank above writes and reads")
    require((sync["Known durations"], sync["p99 (ns)"], write["Known durations"],
             write["p99 (ns)"], coverage["selected_operations"]) ==
            ("7", "23501500", "103", "1190700", 124), "File request coverage or durations changed")
    first = table(ranked)[0]
    require(first["Observed"] == "1" and first["Group"].endswith("physical_part0001.lsrec") and
            first["Start (ns)"] == "6500000000", "Expected the first recording segment to lead")

    disk, _ = replay.follow(system_links, "system-disk-detail", view="disk.io")
    peak = table(disk)[0]
    ranked_disk = table(system)[0]
    require(peak["PID"] == "4" and peak["Completed bytes"] == "1048576" and
            (peak["Start evidence"], peak["Completion evidence"], peak["Elapsed (ns)"]) ==
            (ranked_disk["Request evidence"], ranked_disk["Evidence"], ranked_disk["p99 (ns)"]),
            "Expected the system disk peak to resolve to the verified 1 MiB System write")
    detail, detail_links = replay.follow(ranked_links, "recording-sync-detail", view="file.io")
    request, = table(detail)
    require((request["Start evidence"], request["Completion evidence"], request["Elapsed (ns)"]) ==
            (first["Request evidence"], first["Evidence"], first["p99 (ns)"]),
            "File detail does not match the ranked pair")
    stack, stack_info = replay.follow(detail_links, "recording-sync-stack", request_stack=True)
    require(stack_info["id"] == request["Start evidence"] and stack_info["frames"] == 24 and
            "RotatingCaptureWriter::close_current_segment" in html.unescape(stack) and
            "CaptureWriter::close(" in stack, "File request stack did not resolve the rotation")
    blocked, _ = replay.follow(detail_links, "recording-sync-blocked", view="scheduler.blocked")
    peak = max(table(blocked), key=lambda row: int(row["Blocked (ns)"]))
    require(peak["Thread"] == request["Thread"] and peak["Blocked (ns)"] == "21295200" and
            int(request["Start (ns)"]) <= int(peak["Switch-out (ns)"]) <=
            int(peak["Wakeup (ns)"]) <= int(request["End (ns)"]),
            "Expected the longest block inside the sync window on the requesting thread")
    replay.call("close_capture", "close", capture=capture)


def self_profile(replay, args):
    capture = replay.open(path=args.trace)
    _, catalogue = replay.call("describe", "catalog", capture=capture, view="cpu.functions")
    clock = int(catalogue["clock_origin_ns"])
    boundaries = json.loads(args.measurements.read_text(encoding="utf-8"))
    event, = (event for event in catalogue["perf_events"] if event["name"] == "cpu-clock:u")
    require(event["cpu_samples"] == 648, "Expected 648 decoded samples in the reference profile")
    for phase, symbol, samples, total in (
        ("open", "CaptureSnapshot::CaptureSnapshot", "63", 228),
        ("warm", "LifetimeIndex::at", "97", 414),
    ):
        start = max(0, boundaries[f"{phase}_from"] - clock)
        end = boundaries[f"{phase}_to"] - clock
        _, diagnosis = replay.call(
            "query", f"{phase}-diagnosis", capture=capture, view="diagnose",
            filter={"perf_event": event["perf_event"], "from_ns": str(start), "to_ns": str(end)},
        )
        cpu, = (row for row in diagnosis["diagnosis"] if row["rule"] == "cpu.hotspot.share.v1")
        require(cpu["observations"] == str(total) and cpu["unit"] == "basis points" and
                (cpu["measurement"] >= int(cpu["threshold"])) == (phase == "warm") and
                cpu["state"] == ("observation" if phase == "warm" else "threshold_not_met"),
                f"{phase}: unexpected CPU concentration or denominator")
        functions, = (row for row in diagnosis["diagnosis"] if row["rule"] == "cpu.function.share.v1")
        coverage = functions["cpu_function_coverage"]
        require(functions["state"] == "observation" and functions["observations"] == str(total) and
                coverage["selected_samples"] == str(total) and coverage["leader"]["samples"] == samples and
                symbol in coverage["leader"]["name"] and functions["evidence"] == coverage["leader"]["evidence"],
                f"{phase}: the summary should identify the code without a separate function ranking")
        ranking, links = replay.follow(diagnosis, f"{phase}-ranking", view="cpu.functions")
        first = table(ranking)[0]
        require(symbol in first["Function"] and first["Samples"] == samples and
                f"Selected decoded CPU samples: {total}\n" in ranking,
                f"{phase}: unexpected hotspot or sample count")
        evidence, _ = replay.follow(links, f"{phase}-evidence", id=first["Evidence"])
        sample, = table(evidence)
        require(sample["Event"] == first["Evidence"] and sample["Sample function"] == first["Function"] and
                start <= int(sample["Time (ns)"]) < end, f"{phase}: evidence does not support the ranking")
    replay.call("close_capture", "close", capture=capture)


def usb_compare(replay, args):
    metric = "usb.transfer.ns"
    baseline = replay.open(label="open-baseline", path=args.baseline, storage="disk", symbols="none")
    candidate = baseline if args.candidate == args.baseline else replay.open(
        label="open-candidate", path=args.candidate, storage="disk", symbols="none")
    _, catalog = replay.call("describe", "usb-catalog", capture=candidate, view="timeline", metric=metric)
    require("usb_pipe" in catalog["filters"] and "p99" in catalog["sort_fields"], "Missing USB latency options")
    options = {"baseline": baseline, "candidate": candidate, "view": "overview", "metric": metric,
               "percentile": "p99", "window": "independent", "include_rows": True,
               "filter": {"usb_provider": "ucx", "usb_transfer": "bulk_or_interrupt", "usb_status": "success"}}
    for side in ("baseline", "candidate"):
        lo, hi = getattr(args, f"{side}_window")
        device, pipe = getattr(args, f"{side}_scope")
        options.update({f"{side}_{field}": str(value) for field, value in
                        (("from_ns", lo), ("to_ns", hi), ("usb_device", device), ("usb_pipe", pipe))})

    rounds = []
    reference = None
    for number in range(args.repeats):
        tag = f"usb-{number:02d}"
        comparison, summary = replay.call("compare", tag + "-compare", **options)
        [row] = summary["rows"]
        [action] = [step["arguments"] for step in summary["followups"]
                    if step["arguments"].get("view") == "findings"
                    and step["arguments"]["capture"] == candidate
                    and all(step["arguments"]["filter"][field] == summary["candidate"][field]
                            for field in ("from_ns", "to_ns", "usb_device", "usb_pipe"))]
        require(action["options"]["threshold"] == row["candidate"]["value"], "Candidate P99 changed in the follow-up")
        tail, findings = replay.call("query", tag + "-tail", **action)
        peak = table(tail)[0]
        events = []
        for role in ("Dispatch", "Completion"):
            evidence = peak[f"{role} evidence"]
            detail, _ = replay.follow(findings, tag + "-" + role.lower(), id=evidence)
            [event] = table(detail)
            require(event["Event"] == evidence, f"{role} did not resolve to the ranked pair")
            events.append(int(event["Time (ns)"]))
        require(events[1] - events[0] == int(peak["Elapsed (ns)"]), "Pair did not reproduce the measured duration")
        observation = (re.sub(r"^Artifact: .+\n", "", comparison, flags=re.M), row, peak, events)
        if reference is None:
            reference = observation
        require(observation == reference, "Repeated USB investigation changed its result")
        rounds.append({phase: replay.calls[f"{tag}-{phase}"] for phase in ("compare", "tail", "dispatch", "completion")})

    for capture in dict.fromkeys((baseline, candidate)):
        replay.call("close_capture", "close-" + capture, capture=capture)
    investigation = [sum(call["ms"] for call in round_.values()) for round_ in rounds]
    warmed = sorted(investigation[1:])
    return {"first_ms": investigation[0], "repeated_p50_ms": statistics.median(warmed),
            "repeated_p95_ms": warmed[math.ceil(.95 * len(warmed)) - 1],
            "repeated_p99_ms": warmed[math.ceil(.99 * len(warmed)) - 1],
            "p50_ms_by_call": {phase: statistics.median(round_[phase]["ms"] for round_ in rounds[1:])
                               for phase in rounds[0]},
            "first_totals": {key: sum(call[key] for call in rounds[0].values())
                             for key in rounds[0]["compare"]},
            "rows": reference[1], "candidate_peak": reference[2]}


def perf_diff_periods(path, module):
    periods = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        columns = [field.strip() for field in line.split(";", maxsplit=5)]
        if len(columns) == 5 and module:
            columns.insert(4, module)
        require(len(columns) == 6 and columns[-1][:4] in ("[.] ", "[k] "),
                "Expected perf diff --compute delta --period --field-separator ';' --sort dso,symbol")
        _, baseline, _, candidate, dso, symbol = columns
        label = f"{dso}!{symbol[4:]}"
        require(label not in periods, f"Duplicate reference row for {label}. Export one event.")
        periods[label] = (int(baseline or 0), int(candidate or 0))
    require(periods, "No periods found in perf diff output")
    return periods


def hotspot_compare(replay, args):
    reference = perf_diff_periods(args.perf_diff, args.reference_module)
    names = (args.baseline, args.candidate)
    baseline, candidate = [replay.open(path=name, label=f"open-{side}")
                           for side, name in zip(("baseline", "candidate"), names)]
    options = {"baseline": baseline, "candidate": candidate, "view": "cpu.hotspots",
               "match": "symbol", "weight": "period", "window": "independent",
               "include_rows": True, "limit": args.limit}
    command = [args.executable.resolve(), "compare", *(args.input_root.resolve() / name for name in names),
               "--view", "cpu.hotspots", "--match", "symbol", "--weight", "period",
               "--window", "independent", "--symbol-root", args.symbols.resolve(), "--limit", str(args.limit)]
    if args.perf_event is not None:
        options["filter"] = {"perf_event": args.perf_event}
        command.extend(("--perf-event", str(args.perf_event)))

    ranked = {}
    for order in ("delta:desc", "delta:asc"):
        request = dict(options, sort=order)
        cli = [*command, "--sort", order]
        records = []
        seen = set()
        for number in range(args.pages):
            tag = f"{order.replace(':', '-')}-{number + 1}"
            markdown, result = replay.call("compare", tag, **request)
            direct = subprocess.check_output(cli, encoding="utf-8")
            clean = r"^(?:Artifact|Next cursor): .+\n"
            require(re.sub(clean, "", markdown, flags=re.M) == re.sub(clean, "", direct, flags=re.M),
                    f"{tag}: CLI and MCP results differ")
            require(result["rows"] and result["sort"] == order, f"{tag}: no ranked rows")
            for row in result["rows"]:
                label = row["label"]
                require(label in reference and label not in seen, f"{tag}: missing or repeated symbol {label}")
                seen.add(label)
                values = int(row["baseline"]["value"]), int(row["candidate"]["value"])
                delta = int(row["delta"])
                require(values == reference[label] and delta == values[1] - values[0],
                        f"{tag}: periods differ from perf diff for {label}")
                records.append((label, delta))
            if number == 0:
                for index, action in enumerate(result["followups"]):
                    inspect = action["arguments"]
                    evidence, _ = replay.call(action["tool"], f"{tag}-evidence-{index + 1}", **inspect)
                    require(table(evidence)[0]["Event"] == inspect["id"], f"{tag}: returned the wrong evidence")
            if not result["has_more"]:
                break
            request["cursor"] = result["next_cursor"]
            cli = [*command, "--sort", order, "--cursor", re.search(r"^Next cursor: (.+)$", direct, re.M)[1]]
        deltas = [delta for _, delta in records]
        expected = sorted((last - first for first, last in reference.values()), reverse=order.endswith("desc"))
        require(deltas == expected[:len(deltas)] and (result["has_more"] or len(deltas) == len(expected)),
                f"{order}: signed ranking differs from perf diff")
        ranked[order] = {"rows": records, "has_more": result["has_more"]}
    for capture in dict.fromkeys((baseline, candidate)):
        replay.call("close_capture", "close-" + capture, capture=capture)
    return ranked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("input_root", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("symbols", type=Path)
    parser.add_argument("--encoding", help="Optional tiktoken encoding, such as o200k_base")
    parser.add_argument("--instructions", type=Path, help="Count optional UTF-8 client instructions")
    parser.add_argument("--artifact-root", type=Path, help="Server output root, independent of benchmark results")
    modes = parser.add_subparsers(dest="replay", required=True)
    hantek_mode = modes.add_parser("hantek", help="Replay the physical recording in docs/validation.md")
    hantek_mode.add_argument("trace", help="ETL path relative to input_root")
    hantek_mode.add_argument("index", help="ETLI path relative to input_root")
    profile_mode = modes.add_parser("self-profile", help="Replay the 648-sample Release MCP profile")
    profile_mode.add_argument("trace", help="perf.data path relative to input_root")
    profile_mode.add_argument("measurements", type=Path, help="JSON with monotonic phase boundaries")
    usb_mode = modes.add_parser("usb-compare", help="Measure first and repeated USB P99 investigations")
    usb_mode.add_argument("baseline", help="ETL or ETLI relative to input_root")
    usb_mode.add_argument("candidate", help="ETL or ETLI relative to input_root")
    for side in ("baseline", "candidate"):
        usb_mode.add_argument(f"--{side}-scope", nargs=2, type=int, required=True, metavar=("DEVICE", "PIPE"))
        usb_mode.add_argument(f"--{side}-window", nargs=2, type=int, required=True, metavar=("FROM_NS", "TO_NS"))
    usb_mode.add_argument("--repeats", type=int, default=31, help="Total investigations, including the first")
    hotspot_mode = modes.add_parser("hotspot-compare", help="Verify signed period rankings against perf diff")
    hotspot_mode.add_argument("baseline", help="perf.data or ETLI relative to input_root")
    hotspot_mode.add_argument("candidate", help="perf.data or ETLI relative to input_root")
    hotspot_mode.add_argument("perf_diff", type=Path, help="Single-event perf diff reference with semicolon-separated fields")
    hotspot_mode.add_argument("--reference-module", help="Module name when perf diff --dsos omitted its DSO column")
    hotspot_mode.add_argument("--perf-event", type=int, help="Select the matching event ID from etl2md describe")
    hotspot_mode.add_argument("--limit", type=int, default=1, help="Rows per page (default 1)")
    hotspot_mode.add_argument("--pages", type=int, default=1, help="Maximum pages per sort order (default 1)")
    args = parser.parse_args()
    encoding = None
    if args.instructions and not args.encoding:
        parser.error("--instructions requires --encoding")
    if args.replay == "usb-compare" and args.repeats < 2:
        parser.error("--repeats requires at least two investigations")
    if args.replay == "hotspot-compare" and (args.pages < 1 or not 1 <= args.limit <= 500):
        parser.error("hotspot-compare requires positive --pages and --limit between 1 and 500")
    if args.encoding:
        import tiktoken
        encoding = tiktoken.get_encoding(args.encoding)
    instructions = args.instructions.read_text(encoding="utf-8-sig") if args.instructions else ""
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    artifact_root = args.artifact_root.resolve() if args.artifact_root else output
    artifact_root.mkdir(parents=True, exist_ok=True)
    command = [args.executable.resolve(), "mcp", "--stdio", "--input-root", args.input_root.resolve(),
               "--output-root", artifact_root, "--symbol-root", args.symbols.resolve()]
    with session(command) as send:
        replay = Replay(send, output, encoding, artifact_root=artifact_root)
        replay.record("initialize", initialize(send), client_instructions=instructions)
        replay.record("initialized-notification", send("notifications/initialized", {}, True))
        replay.record("tools/list", send("tools/list", {}))
        detail = {"hantek": hantek, "self-profile": self_profile, "usb-compare": usb_compare,
                  "hotspot-compare": hotspot_compare}[args.replay](replay, args)
    totals = {key: sum(call[key] for call in replay.calls.values())
              for key in replay.calls["initialize"]}
    report = {"messages": len(replay.calls), "responses": len(replay.calls) - 1,
              "totals": totals, "calls": replay.calls}
    if detail:
        report["investigation"] = detail
    (output / "measurements.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(totals))


if __name__ == "__main__":
    main()
