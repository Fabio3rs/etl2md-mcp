import csv
import html
import json
import pathlib
import re
import subprocess
import sys
import tempfile


START, END = 160_000, 500_000  # xperf CSV timestamps are in whole microseconds.
NAMED_START, NAMED_END = 1_643_200, 1_643_300
KINDS = {"FileIoRead": "Read", "FileIoWrite": "Write", "FileIoFlush": "Sync"}


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=45).stdout


def reference(source):
    requests, completions, selected, pending = 0, 0, [[], []], {}
    for row in csv.reader(source, skipinitialspace=True):
        if len(row) <= 9 or not row[1].isdigit():
            continue
        event, time = row[0], int(row[1])
        if event in KINDS:
            requests += 1
            for group, (start, end) in enumerate(((START, END), (NAMED_START, NAMED_END))):
                if start <= time < end:
                    pending[row[7]] = (group, len(selected[group]))
                    sync = event == "FileIoFlush"
                    selected[group].append((time, KINDS[event], None if sync else int(row[10], 16),
                                            int(row[6]), int(row[3]), row[9 if sync else 14], None))
        if event == "FileIoOpEnd" and len(row) > 12 and row[12] in KINDS:
            completions += 1
            if row[7] in pending:
                group, index = pending.pop(row[7])
                bound = (time, int(row[10], 16), int(row[11], 16))
                selected[group][index] = (*selected[group][index][:-1], bound)
    return requests, completions, selected


def verify_mcp(exe, folder, index, clean_page):
    output = folder / "output"
    output.mkdir()
    with subprocess.Popen([exe, "mcp", "--stdio", "--input-root", folder,
                           "--output-root", output], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as rpc:
        serial = 0

        def send(method, params, *, notification=False):
            nonlocal serial
            serial += 1
            request = dict(jsonrpc="2.0", method=method, params=params)
            if not notification:
                request["id"] = serial
            rpc.stdin.write((json.dumps(request) + "\n").encode())
            rpc.stdin.flush()
            if not notification:
                response = json.loads(rpc.stdout.readline())
                assert response["id"] == serial and "error" not in response, response
                return response["result"]

        def tool(name, args):
            result = send("tools/call", {"name": name, "arguments": args})
            assert not result["isError"], result
            return result["content"][0]["text"]

        send("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                            "clientInfo": {"name": "file-xperf", "version": "1"}})
        send("notifications/initialized", {}, notification=True)
        opened = tool("open_capture", {"path": index.name, "storage": "disk"})
        assert "file.io" in opened, opened
        handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
        page = tool("query", {"capture": handle, "view": "file.io", "limit": 7,
                              "filter": {"from_ns": str(START * 1000), "to_ns": str(END * 1000)}})
        artifact = output / re.search(r"^Artifact: (.+)$", page, re.M)[1]
        assert artifact.read_bytes() == page.encode()
        # The server scopes cursor tokens to its capture handle.
        normalize = lambda text: re.sub(r"^(Artifact|Next cursor): .+\n", "", text, flags=re.M)
        assert normalize(page) == normalize(clean_page), page
        match = re.search(r" \| (E\d+) \| (E\d+) \| (E\d+) \|$", page, re.M)
        assert match, page
        for evidence in match.groups():
            inspected = tool("inspect", {"capture": handle, "id": evidence})
            assert re.search(rf"\b{evidence}\b", inspected), inspected
        named_filter = {"path": "automaticDestinations-ms", "from_ns": str(NAMED_START * 1000),
                        "to_ns": str(NAMED_END * 1000)}
        grouped = send("tools/call", {"name": "query", "arguments": {
            "capture": handle, "view": "timeline", "filter": named_filter,
            "options": {"metric": "file.read.ns", "bucket_ns": "100000"},
            "group_by": ["path"], "sort": [{"field": "p99", "order": "desc"}], "limit": 5}})
        assert not grouped["isError"], grouped
        [detail] = [step["arguments"] for step in grouped["structuredContent"]["followups"]
                    if step["arguments"].get("view") == "file.io"]
        exact = detail["filter"]["path_exact"]
        assert exact.endswith(".automaticDestinations-ms")
        assert detail["filter"] == dict(named_filter, operation="read", path_exact=exact)
        assert "Selected file requests: 30" in tool("query", detail)
        tool("close_capture", {"capture": handle})
        rpc.stdin.close()
        assert rpc.wait(timeout=10) == 0, rpc.stderr.read()


def item_rows(page):
    return [[value.strip() for value in line.strip().strip("|").split("|")]
            for line in page.splitlines() if re.match(r"^\| \d+ \| (Read|Write|Sync) \| ", line)]


def compare(actual, expected):
    assert len(actual) == len(expected) > 0, (len(actual), len(expected))
    assert len({row[14] for row in actual}) == len(actual), "Duplicate paginated request"
    named = 0
    for row, ref in zip(actual, expected):
        time, kind, size, cpu, tid, path, completion = ref
        assert abs(int(row[0]) - time * 1000) <= 1000, (row, ref)
        assert (row[1], row[2], int(row[7]), int(row[8])) == (
            kind, str(size) if size is not None else "N/A", cpu, tid), (row, ref)
        if row[12] != "N/A":
            # xperf may convert the NT volume prefix to a drive letter.
            assert html.unescape(row[12]).split("\\")[-1].lower() == path.split("\\")[-1].lower(), (row, ref)
            assert row[13].startswith("E"), row
            named += 1
        if completion is None:
            assert row[3:7] == ["N/A"] * 4 and row[15] == "N/A", (row, ref)
        else:
            end, status, extra = completion
            assert abs(int(row[4]) - end * 1000) <= 1000, (row, ref)
            assert int(row[5]) == int(row[4]) - int(row[0]), row
            assert int(row[6], 16) == status, (row, ref)
            assert row[3] == (str(extra) if status == 0 and size is not None and extra <= size else "N/A"), (row, ref)
    return named


def main(exe, xperf, trace):
    with tempfile.TemporaryDirectory(prefix="etl2md-file-") as directory:
        folder = pathlib.Path(directory)
        dump, index = folder / "file.csv", folder / "file.etli"
        run(xperf, "-i", trace, "-o", dump, "-a", "dumper", "-provider",
            "{90cbdc39-4a3e-11d1-84f4-0000f80464e3}")
        with dump.open(encoding="utf-8-sig", errors="replace", newline="") as source:
            total, paired, (expected, named_expected) = reference(source)
        run(exe, "index", trace, "--out", index, "--storage", "disk")
        with index.open("rb") as source:
            assert source.read(8) == b"ETL2MDI5"
        full = run(exe, "query", index, "--storage", "disk", "--view", "file.io", "--limit", "1").decode()
        assert f"Selected file requests: {total}\n" in full, full
        assert f"Paired completions: {paired} |" in full, full

        selection = ("--storage", "disk", "--view", "file.io", "--from-ns", str(START * 1000),
                     "--to-ns", str(END * 1000), "--limit", "7")
        first = run(exe, "query", trace, *selection).decode()
        page = run(exe, "query", index, *selection).decode()
        assert page == first, page
        actual = []
        while True:
            actual.extend(item_rows(page))
            cursor = re.search(r"^Next cursor: (.+)$", page, re.M)
            if not cursor:
                break
            page = run(exe, "query", index, *selection, "--cursor", cursor[1]).decode()
        assert {row[1] for row in actual} == {"Read", "Write", "Sync"}
        named = compare(actual, expected)
        focused = run(exe, "query", index, "--storage", "disk", "--view", "file.io",
                      "--from-ns", str(NAMED_START * 1000), "--to-ns", str(NAMED_END * 1000),
                      "--text", "automaticDestinations-ms", "--limit", "40", "--max-bytes", "16384").decode()
        corroborated = compare(item_rows(focused), named_expected)
        assert named > 0 and corroborated == len(named_expected), focused
        verify_mcp(exe, folder, index, first)
        print(f"Matched {total} requests and {paired} completions with xperf. "
              f"Verified metrics on {len(actual) + len(named_expected)} requests and "
              f"{named + corroborated} observed paths.")


if __name__ == "__main__":
    main(*map(pathlib.Path, sys.argv[1:]))
