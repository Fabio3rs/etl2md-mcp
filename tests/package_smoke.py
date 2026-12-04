"""Exercise the extracted Windows package or replay its USB index offline."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks"))
from token_budget import initialize, session, verify_artifact


def normalize(markdown):
    page = re.sub(r"^Artifact: .+\n", "", markdown, flags=re.M)
    return re.sub(r"^Next cursor: C\d+\.[^:\n]+:", "Next cursor: ", page, flags=re.M)


def verify_package(exe):
    package = exe.parent.parent
    guide = package / "docs" / "agent-guide.md"
    for name in ("capture-windows.md", "perf-backend.md"):
        assert (guide.parent / name).is_file(), name
        assert f"({name})" in guide.read_text(encoding="utf-8"), name
    for name in ("nlohmann-json.MIT.txt", "MinGW-w64-runtime.txt", "winpthreads.txt",
                 "GCC-COPYING3.txt", "GCC-COPYING.RUNTIME.txt"):
        assert (package / "licenses" / name).is_file(), name


def main(exe, trace, index_only=False):
    if not index_only:
        verify_package(exe)
    with tempfile.TemporaryDirectory(prefix="etl2md-package-") as directory:
        root = Path(directory)
        index = root / ("usb.ETLI" if index_only else "usb.etli")
        reports = root / "reports"
        reports.mkdir()
        if index_only:
            shutil.copyfile(trace, index)
            capture_file = index
        else:
            capture_file = root / trace.name
            shutil.copyfile(trace, capture_file)
            subprocess.run([exe, "index", capture_file.name, "--out", index.name], cwd=root, check=True, timeout=20)
        cli = subprocess.check_output([exe, "query", index.name, "--view", "usb.io", "--sort",
                                       "duration_desc", "--limit", "1"], cwd=root, timeout=20).decode()
        assert "Paired completions: 2" in cli and "Selected USB completions: 4" in cli, cli
        with session([exe, "mcp", "--stdio", "--input-root", root, "--output-root", reports], cwd=root) as send:
            initialize(send)
            send("notifications/initialized", {}, notification=True)

            def tool(name, **arguments):
                result, *_ = send("tools/call", {"name": name, "arguments": arguments})
                markdown = result["content"][0]["text"]
                assert not result.get("isError"), markdown
                if name in {"query", "inspect", "describe", "compare"}:
                    assert verify_artifact(reports, markdown), markdown
                return markdown, result.get("structuredContent", {})

            opened, metadata = tool("open_capture", path=index.name, storage="disk")
            capture = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
            revision = re.search(r"^Revision: (.+)$", opened, re.M)[1]
            assert metadata == {"capture": capture, "revision": revision, "storage": "disk",
                                "source": "etl", "input_mode": "standalone_index"}, metadata
            page, details = tool("query", capture=capture, view="usb.io", sort="duration_desc", limit=1)
            assert normalize(page) == cli, page
            action = next(step for step in details["followups"] if step["tool"] == "inspect")
            evidence, _ = tool(action["tool"], **action["arguments"])
            assert f'| {action["arguments"]["id"]} |' in evidence, evidence
            rule = "usb.transfer.failure.v1"
            _, diagnosis = tool("query", capture=capture, view="diagnose")
            [failure] = [row for row in diagnosis["diagnosis"] if row["rule"] == rule]
            coverage = {"failed_completions": "1", "decoded_completions": "4",
                        "capture_undecoded": "1", "capture_omitted": "0"}
            assert failure["state"] == "observation" and failure["usb_failure_coverage"] == coverage, failure
            [action] = [step for step in diagnosis["followups"]
                        if step["arguments"].get("options", {}).get("rule") == rule]
            findings_page, failures = tool(action["tool"], **action["arguments"])
            assert failures["matched_count"] == 1 and failures["usb_failure_coverage"] == coverage, failures
            failure_cli = subprocess.check_output([exe, "query", index.name, "--view", "findings", "--rule", rule,
                                                   "--limit", str(action["arguments"]["limit"])], cwd=root,
                                                  timeout=20).decode()
            assert normalize(findings_page) == failure_cli, findings_page
            [failure_evidence] = [step for step in failures["followups"]
                                  if step["arguments"].get("id") == failure["evidence"]]
            completion, _ = tool(failure_evidence["tool"], **failure_evidence["arguments"])
            assert f'| {failure["evidence"]} |' in completion, completion
            metric = "usb.completion.interval.ns"
            _, description = tool("describe", capture=capture, view="timeline", metric=metric)
            assert "usb_pipe" in description["filters"] and "p99" in description["sort_fields"]
            [starter] = description["followups"]
            assert starter["arguments"]["group_by"] == ["pipe"]
            ranked, _ = tool(starter["tool"], **starter["arguments"])
            assert "Grouped by pipe" in ranked and "Previous completion" in ranked, ranked
            usb_latency = {"metric": "usb.transfer.ns", "bucket_ns": "1000000000000"}
            _, longest = tool("query", capture=capture, view="timeline", options=usb_latency,
                              metrics=["max", "observed"], sort="duration_desc", limit=1, include_rows=True)
            [peak] = longest["rows"]
            threshold = peak["metrics"]["max"]
            assert int(threshold) > 0 and peak["metrics"]["observed"] == "2"
            histogram_page, histogram = tool(
                "query", capture=capture, view="timeline", options=usb_latency | {"histogram_bounds": [threshold]},
                metrics=["count"], limit=1, include_rows=True)
            [bucket] = histogram["rows"]
            assert histogram["histogram_bounds"] == [threshold]
            assert bucket["histogram_counts"] == ["2", "0"] and bucket["metrics"]["observed"] == "2"
            histogram_cli = subprocess.check_output(
                [exe, "query", index.name, "--view", "timeline", "--metric", usb_latency["metric"],
                 "--bucket-ns", usb_latency["bucket_ns"], "--histogram-bounds", threshold, "--metrics", "count",
                 "--limit", "1"], cwd=root, timeout=20).decode()
            assert normalize(histogram_page) == histogram_cli, histogram_page
            _, inclusive = tool(
                "query", capture=capture, view="timeline", options=usb_latency | {"threshold": threshold},
                metrics=["at_or_above_threshold", "above_threshold"], limit=1, include_rows=True,
                sort=[{"field": "at_or_above_threshold", "order": "desc"}])
            [counted] = inclusive["rows"]
            count = int(counted["metrics"]["at_or_above_threshold"])
            assert 1 <= count <= 2 and counted["metrics"]["above_threshold"] == "0"
            assert counted["metrics"]["observed"] == "2"
            [findings] = [step for step in inclusive["followups"] if step["arguments"].get("view") == "findings"]
            assert findings["arguments"]["options"] == {"rule": "usb.transfer.latency.v1", "threshold": threshold}
            _, scoped = tool(findings["tool"], **findings["arguments"])
            assert scoped["matched_count"] == count
            opened, metadata = tool("open_capture", path=capture_file.name, storage="memory")
            baseline = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
            assert metadata["capture"] == baseline and metadata["storage"] == "memory"
            assert metadata["source"] == "etl"
            assert metadata["input_mode"] == ("standalone_index" if index_only else "raw")
            compared, summary = tool("compare", baseline=baseline, candidate=capture, view="overview",
                                      metric=metric, percentile="p99", include_rows=True)
            [row] = summary["rows"]
            assert row["status"] == "equal" and int(row["baseline"]["observed"]) > 0, row
            assert row["baseline"] == row["candidate"] and row["baseline"]["evidence"], row
            cadence_actions = [step for step in summary["followups"] if step["tool"] == "query"]
            assert [step["arguments"]["capture"] for step in cadence_actions] == [baseline, capture]
            for step in cadence_actions:
                _, detail = tool(step["tool"], **step["arguments"])
                [cadence] = detail["rows"]
                assert cadence["metrics"]["p99"] == row["baseline"]["value"], cadence
                assert [cadence["previous_completion_evidence"], cadence["evidence"]] == row["baseline"]["evidence"]
            cli_compare = subprocess.check_output([exe, "compare", capture_file.name, index.name,
                                                   "--metric", metric, "--percentile", "p99"],
                                                  cwd=root, timeout=20).decode()
            assert normalize(compared) == cli_compare, compared
            transfer_metric = "usb.transfer.ns"
            _, transfer = tool("compare", baseline=baseline, candidate=capture, view="overview",
                               metric=transfer_metric, percentile="p99", include_rows=True,
                               histogram_bounds=[threshold])
            [transfer_row] = transfer["rows"]
            assert transfer_row["baseline"] == transfer_row["candidate"]
            assert transfer_row["baseline"]["value"] == threshold and transfer_row["baseline"]["observed"] == "2"
            assert transfer_row["baseline"]["histogram_counts"] == ["2", "0"]
            tail_actions = [step for step in transfer["followups"] if step["tool"] == "query"]
            assert [step["arguments"]["capture"] for step in tail_actions] == [baseline, capture]
            for step in tail_actions:
                assert step["arguments"]["options"] == {"rule": "usb.transfer.latency.v1", "threshold": threshold}
                tail, detail = tool(step["tool"], **step["arguments"])
                assert detail["matched_count"] == count, detail
                dispatch, completion = transfer_row["baseline"]["evidence"]
                assert f"| {dispatch} | {completion} |" in tail, tail
            tool("close_capture", capture=baseline)
            tool("close_capture", capture=capture)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("trace", type=Path, help="ETL for the Windows smoke test, or its ETLI with --etli")
    parser.add_argument("--etli", action="store_true", help="Replay a previously indexed USB fixture")
    args = parser.parse_args()
    main(args.executable.resolve(), args.trace.resolve(), args.etli)
