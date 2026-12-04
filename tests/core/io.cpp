#include "test_support.hpp"
#include "etl2md/query.hpp"

namespace etl2md::test {

void test_disk_io() {
    using namespace etl2md;
    std::array<std::byte, 44> read{};
    read[0] = std::byte{2};  // DiskNumber.
    read[9] = std::byte{16}; // TransferSize = 4096.
    read[28] = std::byte{7}; // 32-bit IRP begins after FileObject.
    read[40] = std::byte{100};
    const Event header{
        .sequence = 12, .time_ns = 40, .version = 3, .opcode = 10};
    const auto decoded = decode_disk_record(header, read, 4);
    check(decoded.irp == 7 && decoded.disk == 2 && decoded.bytes == 4096 &&
              decoded.tid == 100 && decoded.time == EventTime{40, 12} &&
              decode_disk_record(header, std::span(read).first(43), 4).irp ==
                  0 &&
              decode_disk_record(header, read, 8).irp == 0,
          "32-bit DiskIo layout or strict version length check is incorrect");

    constexpr ProviderId disk{0x3d, 0x6f, 0xa8, 0xd4, 0xfe, 0x05, 0x11, 0xd0,
                              0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c};
    std::vector<Event> events;
    PropertyStore properties{.names = {"Irp", "IssuingThreadId", "DiskNumber",
                                       "TransferSize", "HighResResponseTime"},
                             .values = {}};
    const auto put = [&](std::uint8_t opcode, std::uint64_t time,
                         std::uint64_t irp, std::uint64_t tid,
                         std::uint16_t cpu, bool malformed = false) {
        const std::uint64_t sequence = events.size() + 1;
        const auto offset =
            static_cast<std::uint32_t>(properties.values.size());
        const bool read_or_write = opcode == 10 || opcode == 11;
        properties.values.insert(properties.values.end(), {{0, irp}, {1, tid}});
        if (read_or_write || opcode == 14) {
            properties.values.push_back({2, std::uint64_t{1}});
            if (read_or_write) {
                properties.values.push_back({3, std::uint64_t{4096}});
            }
            properties.values.push_back({4, std::uint64_t{700}});
        }
        events.push_back({.sequence = sequence,
                          .time_ns = time,
                          .provider = disk,
                          .cpu = cpu,
                          .version = 3,
                          .opcode = opcode,
                          .first_property = offset,
                          .property_count = static_cast<std::uint16_t>(
                              properties.values.size() - offset),
                          .payload_state = malformed ? PayloadState::partial
                                                     : PayloadState::decoded});
    };
    put(12, 10, 7, 100, 0);
    put(10, 20, 7, 100, 1); // Valid cross-CPU read.
    put(13, 25, 7, 100, 1);
    put(13, 30, 7, 100, 1);
    put(11, 40, 7, 100, 1); // Ambiguous duplicate.
    put(15, 50, 8, 100, 1);
    put(14, 60, 8, 100, 1); // Flush has no transfer size.
    put(12, 70, 7, 100, 1);
    put(13, 75, 9, 100, 1, true); // Breaks pending evidence.
    put(10, 80, 7, 100, 1);
    put(13, 95, 9, 100, 1);
    put(11, 85, 9, 100, 1); // Timestamp inversion, so no duration.
    put(10, 91, 10, 100, 1); // Completion without a matching start.
    const CaptureSnapshot capture({}, std::move(events), std::move(properties));
    const auto &disk_index = capture.disk();
    check(disk_index.candidates() == 13 && disk_index.undecoded() == 1 &&
              disk_index.operations().size() == 6 &&
              disk_index.operations()[4].started.ns == unknown_time,
          "disk I/O evidence coverage or time bounds are incorrect");
    QuerySpec spec{.view = View::disk_io,
                   .filter = {.from_ns = 20, .to_ns = 80, .cpu = 1, .tid = 100},
                   .limit = 1};
    const auto first = query_markdown(capture, spec);
    check(first &&
              first->text.contains(
                  "Paired starts in selection: 2 | Read bytes: 4096 | "
                  "Written bytes: 4096.") &&
              first->text.contains("| 20 | Read | 1 | 4096 | 10 | 10 | 1 | 100 "
                                   "| N/A | N/A | N/A | E1 | E2 |"),
          "disk I/O filter must select by completion and expose both events");
    spec.cursor = first->next_cursor;
    const auto second = query_markdown(capture, spec);
    check(second &&
              second->text.contains("| 40 | Write | 1 | 4096 | N/A | N/A |"),
          "duplicate IRP start produced a latency");
    spec.cursor = second->next_cursor;
    const auto third = query_markdown(capture, spec);
    check(third && third->next_cursor.empty() &&
              third->text.contains("| 60 | Flush | 1 | N/A | 50 | 10 |"),
          "flush latency, pagination or half-open completion window changed");
    spec.cursor.clear();
    spec.view = View::timeline;
    spec.metric = TimelineMetric::disk_write_bytes;
    spec.limit = 10;
    spec.bucket_ns = 30;
    const auto timeline = execute_query(capture, spec);
    check(timeline && timeline->items.size() == 3 &&
              std::get<TimelineRow>(timeline->items[0]).observed == 0 &&
              std::get<TimelineRow>(timeline->items[1]).sum == 4096 &&
              std::get<TimelineRow>(timeline->items[1]).first_evidence == 5 &&
              std::get<TimelineRow>(timeline->items[2]).observed == 0,
          "disk timeline mixed operations or assigned bytes at the request");
    QuerySpec latency = spec;
    latency.metric = TimelineMetric::disk_read_ns;
    latency.filter.to_ns = 93;
    latency.filter.disk_device = 1;
    latency.bucket_ns = 100;
    latency.group_by = {{GroupDimension::device, {}}};
    latency.sort_keys = {{GroupSortField::p99, SortOrder::desc}};
    latency.metrics = {QueryMeasure::count, QueryMeasure::observed, QueryMeasure::p99};
    const auto ranked = execute_query(capture, latency);
    check(ranked && ranked->items.size() == 1, "disk latency timeline must expose one device group");
    const auto &bucket = std::get<TimelineRow>(ranked->items.front());
    check(bucket.records == 3 && bucket.observed == 1 && bucket.sum == 10 &&
              bucket.quantiles[*timeline_quantile(GroupSortField::p99)] == 10 &&
              bucket.group_disk_device == 1 && bucket.rank_request == 1 && bucket.rank_evidence == 2,
          "disk latency rank must expose a measured pair and use completion time");
    latency.metric = TimelineMetric::disk_write_ns;
    const auto unavailable = execute_query(capture, latency);
    check(!unavailable && unavailable.error().starts_with("VIEW_UNAVAILABLE"),
          "unpaired writes must not advertise timeline latency");
    latency.metric = TimelineMetric::disk_flush_ns;
    const auto flush = execute_query(capture, latency);
    check(flush && flush->items.size() == 1 && std::get<TimelineRow>(flush->items[0]).sum == 10,
          "flush latency must be independent of transferred bytes");
    latency.view = View::disk_io;
    latency.metric.reset();
    latency.group_by.clear();
    latency.sort_keys.clear();
    latency.metrics.clear();
    latency.bucket_ns.reset();
    latency.filter.disk_operation = DiskOperationKind::flush;
    latency.sort = QuerySort::duration_desc;
    const auto detail = execute_query(capture, latency);
    check(detail && detail->selected_operations == 1,
          "disk operation and device filters must preserve the detail scope");
    spec.view = View::findings;
    spec.metric.reset();
    spec.rule = FindingRule::disk_write_rate;
    spec.min_samples = 1;
    spec.threshold = 136'533'333'333;
    const auto finding = execute_query(capture, spec);
    check(finding && finding->matched_items == 1 &&
              std::get<TimelineRow>(finding->items.front()).sum == 4096 &&
              finding->findings->candidates == 3 &&
              finding->findings->below_minimum == 2,
          "disk write rate evaluated the wrong operation, bucket or minimum");
    ++*spec.threshold;
    const auto below = execute_query(capture, spec);
    check(below && below->matched_items == 0,
          "disk write rate rounded above its exact value");
    spec.filter.from_ns = 35;
    spec.filter.to_ns = 44;
    const auto clipped = execute_query(capture, spec);
    check(clipped && clipped->matched_items == 1 &&
              std::get<TimelineRow>(clipped->items.front()).end -
                      std::get<TimelineRow>(clipped->items.front()).start ==
                  9,
          "partial disk bucket used the nominal width to evaluate its rate");
    spec.threshold = UINT64_MAX;
    const auto oversized = execute_query(capture, spec);
    check(oversized && oversized->matched_items == 0,
          "extreme disk threshold wrapped and produced a false finding");
    spec.filter.from_ns = 20;
    spec.threshold = 1;
    spec.limit = 1;
    spec.filter.to_ns = 86;
    const auto first_burst = query_markdown(capture, spec);
    check(first_burst && !first_burst->next_cursor.empty(),
          "disk findings failed to paginate distinct buckets");
    spec.cursor = first_burst->next_cursor;
    ++*spec.threshold;
    check(!execute_query(capture, spec),
          "threshold change reused an earlier findings cursor");
}

void test_file_io() {
    using namespace etl2md;
    std::array<std::byte, 48> payload{};
    payload[8] = std::byte{9};
    payload[16] = std::byte{50};
    payload[24] = std::byte{100};
    payload[32] = std::byte{7};
    payload[36] = std::byte{64};
    Event header{.sequence = 2, .time_ns = 20, .version = 3, .opcode = 67};
    std::span<const std::byte> path;
    const auto decoded = decode_file_record(header, payload, 8, path);
    check(decoded.key == 9 && decoded.object == 50 && decoded.extra == 100 &&
              decoded.tid == 7 && decoded.value == 64 && path.empty() &&
              decode_file_record(header, std::span(payload).first(43), 8, path)
                      .key == 0,
          "FileIo v3 read decoding and length guard");

    CaptureInput input{};
    input.metadata.duration_ns = 81;
    auto &files = input.files;
    files.paths = {"disk\\Read.txt", "disk\\opened|file.txt"};
    files.records = {
        {.time = {10, 1}, .key = 100, .path = 1, .opcode = 32},
        decoded,
        {.time = {26, 3}, .key = 9, .extra = 60, .opcode = 76},
        {.time = {30, 4}, .key = 100, .opcode = 35},
        {.time = {35, 5},
         .key = 9,
         .object = 50,
         .extra = 100,
         .value = 64,
         .tid = 7,
         .opcode = 67},
        {.time = {39, 6},
         .key = 9,
         .extra = 64,
         .value = 0xc0000001,
         .opcode = 76},
        {.time = {40, 7}, .key = 10, .object = 52, .path = 2, .opcode = 64},
        {.time = {45, 8}, .key = 10, .opcode = 76},
        {.time = {50, 9},
         .key = 11,
         .object = 52,
         .value = 200,
         .tid = 7,
         .opcode = 68},
        {.time = {60, 10}, .key = 11, .extra = 180, .opcode = 76},
        {.time = {65, 11}, .key = 12, .object = 52, .opcode = 66},
        {.time = {66, 12}, .key = 12, .opcode = 76},
        {.time = {70, 13},
         .key = 13,
         .object = 52,
         .value = 200,
         .tid = 7,
         .opcode = 68},
        {.time = {75, 14},
         .key = 13,
         .object = 52,
         .value = 200,
         .tid = 7,
         .opcode = 68},
        {.time = {77, 15}, .key = 13, .extra = 200, .opcode = 76},
        {.time = {80, 16}, .key = 100, .path = 1, .opcode = 36},
    };
    files.seen = files.records.size();
    files.requests = 5;
    const CaptureSnapshot capture(std::move(input));
    const auto rows = capture.files().operations();
    check(rows.size() == 5 && rows[0].name_evidence == 1 &&
              rows[0].has_transfer && rows[0].transferred == 60 &&
              !rows[1].has_transfer && rows[1].path == 0 &&
              rows[1].status == 0xc0000001 && rows[1].completed.sequence == 6 &&
              rows[2].name_evidence == 7 && rows[2].has_transfer &&
              rows[3].path == 0 && rows[3].completed.sequence == 0 &&
              rows[4].completed.sequence == 0,
          "FileIo paths must respect name and object lifetimes and ambiguous "
          "completions");
    QuerySpec spec{
        .view = View::file_io,
        .filter = {.from_ns = 20, .to_ns = 50, .text = "READ.TXT", .tid = 7},
        .limit = 1};
    const auto page = query_markdown(capture, spec);
    check(page && page->returned == 1 && page->next_cursor.empty() &&
              page->text.contains("Path filter undecidable: 1") &&
              page->text.contains("| 20 | Read | 64 | 60 | 26 | 6 |") &&
              page->text.contains("| E1 | E2 | E3 |"),
          "FileIo path filter, half-open request window or evidence changed");
    const auto ranked = execute_query(
        capture, {.view = View::file_io,
                  .filter = {.file_operation = FileOperationKind::read, .path = "READ.TXT"},
                  .limit = 1,
                  .sort = QuerySort::duration_desc});
    check(ranked && !ranked->items.empty() &&
              std::get<FileOperation>(ranked->items.front()).started.sequence ==
                  2,
          "file path and operation must apply before ranking by duration");
    const auto grouped = execute_query(
        capture, {.view = View::file_io,
                  .filter = {.from_ns = 20, .to_ns = 50, .file_operation = FileOperationKind::read},
                  .limit = 1,
                  .sort = QuerySort::bytes_desc,
                  .group_by = {{GroupDimension::path, {}}}});
    check(grouped && grouped->matched_items == 2 &&
              grouped->selected_operations == 2 && grouped->items.size() == 1,
          "file I/O aggregation must count groups before pagination");
    const auto &bucket = std::get<GroupRow>(grouped->items.front());
    check(bucket.bytes == 60 && bucket.durations == 1 && bucket.p95 == 6 &&
              bucket.evidence == 3,
          "file I/O group must retain bytes, nearest-rank statistics and "
          "evidence");
    spec.view = View::timeline;
    spec.metric = TimelineMetric::file_read_bytes;
    spec.filter.text.reset();
    spec.bucket_ns = 50;
    const auto timeline = execute_query(capture, spec);
    check(timeline && timeline->items.size() == 1 &&
              std::get<TimelineRow>(timeline->items[0]).records == 2 &&
              std::get<TimelineRow>(timeline->items[0]).observed == 1 &&
              std::get<TimelineRow>(timeline->items[0]).sum == 60,
          "timeline fabricated a transfer for an unsuccessful file request");

    CaptureInput sync_input{};
    sync_input.metadata.duration_ns = 81;
    sync_input.files.paths = {"disk\\Sync.txt"};
    auto &sync_records = sync_input.files.records;
    sync_records.push_back({.time = {10, 1}, .key = 100, .path = 1, .opcode = 32});
    for (const auto pointers : {4U, 8U}) {
        for (const auto version : {std::uint8_t{2}, std::uint8_t{3}}) {
            const bool v2 = version == 2;
            std::array<std::byte, 32> flush{};
            const auto length = (v2 ? 4 : 3) * pointers + (v2 ? 0 : 4);
            const auto object_at = (v2 ? 2 : 1) * pointers;
            const auto id = sync_records.size() + 1;
            flush[0] = static_cast<std::byte>(id);
            flush[object_at] = std::byte{50};
            flush[object_at + pointers] = std::byte{100};
            flush[v2 ? pointers : 3 * pointers] = std::byte{7};
            const Event start{.sequence = id, .time_ns = id * 5 + 10,
                              .version = version, .opcode = 73};
            const auto bytes = std::span(flush).first(length);
            const auto request = decode_file_record(start, bytes, pointers, path);
            check(request.is_request() && request.key == id && request.object == 50 &&
                      request.extra == 100 && request.tid == 7 &&
                      !decode_file_record(start, bytes.first(length - 1), pointers, path).is_request(),
                  "FileIo flush must validate and decode each layout");
            sync_records.push_back(request);
            const bool failure = id == 8;
            sync_records.push_back({.time = {start.time_ns + 7, id + 1}, .key = id,
                                    .value = failure ? 0xc0000001 : 0U, .opcode = 76});
        }
    }
    sync_records.push_back({.time = {65, 10}, .key = 11, .object = 50, .opcode = 73});
    sync_records.push_back({.time = {72, 11}, .key = 11, .opcode = 76});
    sync_input.files.requests = 4;
    sync_input.files.seen = sync_records.size();
    const CaptureSnapshot sync_capture(std::move(sync_input));
    const auto sync = query_markdown(sync_capture, {.view = View::file_io,
        .filter = {.file_operation = FileOperationKind::sync, .path = "Sync.txt"}});
    check(sync && sync->returned == 4 && sync->text.contains("| Sync | N/A | N/A |") &&
              sync->text.contains("0xc0000001"),
          "ETW sync must expose status and name evidence without byte counts or legacy rows");
    const auto sync_timeline = execute_query(sync_capture, {.view = View::timeline,
        .bucket_ns = 100, .metric = TimelineMetric::file_sync_ns,
        .sort_keys = {{GroupSortField::p99, SortOrder::desc}}});
    check(sync_timeline && sync_timeline->items.size() == 1 &&
              std::get<TimelineRow>(sync_timeline->items.front()).observed == 4 &&
              std::get<TimelineRow>(sync_timeline->items.front()).sum == 28 &&
              std::get<TimelineRow>(sync_timeline->items.front()).rank_request == 8 &&
              std::get<TimelineRow>(sync_timeline->items.front()).rank_evidence == 9,
          "ETW sync timeline rank must retain paired events");

    CaptureInput aliases{};
    aliases.metadata.duration_ns = 100;
    aliases.files.paths = {"disk\\second.lsrec", "disk\\second.lsrec", "disk\\second.lsrec.tmp"};
    for (const auto id : {1U, 2U, 3U}) {
        const auto time = static_cast<std::uint64_t>(id * 10);
        aliases.files.records.push_back({.time = {time, time}, .key = id, .path = id, .opcode = 32});
        aliases.files.records.push_back({.time = {time + 1, time + 1}, .key = 100 + id,
                                         .extra = id, .value = 1, .opcode = 73});
        aliases.files.records.push_back({.time = {time + 2, time + 2}, .key = 100 + id, .opcode = 76});
    }
    aliases.files.requests = 3;
    aliases.files.seen = aliases.files.records.size();
    const CaptureSnapshot alias_capture(std::move(aliases));
    const auto alias_timeline = execute_query(alias_capture, {.view = View::timeline,
        .filter = {.path = "second.lsrec"}, .bucket_ns = 100, .metric = TimelineMetric::file_sync_ns,
        .group_by = {{GroupDimension::path, {}}}, .sort_keys = {{GroupSortField::count, SortOrder::desc}}});
    check(alias_timeline && alias_timeline->items.size() == 2 &&
              std::get<TimelineRow>(alias_timeline->items.front()).records == 2 &&
              std::get<TimelineRow>(alias_timeline->items.front()).group_path == "disk\\second.lsrec",
          "Repeated ETW names must share a group while suffixes retain separate groups");
    const auto exact = execute_query(alias_capture, {.view = View::file_io,
        .filter = {.file_operation = FileOperationKind::sync, .path = "SECOND",
                   .path_exact = "disk\\second.lsrec"}});
    check(exact && exact->selected_operations == 2,
          "Exact ETW path must constrain the file selection without a duration sort");
}

} // namespace etl2md::test
