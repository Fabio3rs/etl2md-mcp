from .wire import trace_fixture


def file_fixture(endian, lost=False, write_bytes=40, tail=0, fd_history=False):
    def records(record, pack):
        writer = (20, 21)
        other = (30, 31)
        body = (record(7, 1000, pack("H2xii", 101, 3, 100), writer) +
                record(8, 1010, pack("H2xi", 102, write_bytes), writer) +
                record(7, 1002, pack("H2xii", 101, 4, 50), other) +
                record(8, 1020, pack("H2xi", 102, -5), other) +
                record(9, 1030, pack("H2xi", 103, 3), writer) +
                record(10, 1035, pack("H2xi", 104, 0), writer) +
                record(11, 1040, pack("H2xii", 105, -1, 200), writer) +
                record(8, 1045, pack("H2xi", 102, 0), writer) +
                record(12, 1050, pack("H2xi", 106, 0), writer) +
                record(7, 1060, pack("H2xii", 101, 0, 1), writer) +
                pack("IHHIIIIQ", 4, 0, 32, 20, 1, 21, 1, 1070) +
                record(8, 1080, pack("H2xi", 102, 1), writer))
        if lost:
            body += pack("IHHQ", 13, 0, 16, 1)
        if tail:
            body += record(12, 1080 + tail, pack("H2xi", 106, 0), writer)
        if fd_history:
            starts = (pack("IHHIIIIQ", 7, 0, 32, 20, 1, 20, 1, 800) +
                      pack("IHHIIIIQ", 7, 0, 32, 30, 1, 30, 1, 805))
            body = (starts + record(13, 800, pack("H2xi", 107, 3), writer) +
                    record(14, 850, pack("H2xi", 108, 3), writer) +
                    record(13, 900, pack("H2xi", 107, 3), writer) +
                    record(13, 910, pack("H2xi", 107, 3), other) +
                    record(15, 920, pack("H2xi", 109, 3), writer) + body +
                    record(14, 1150, pack("H2xi", 108, 3), writer))
        return body

    formats = (("sys_enter_write", ("fd", "count")), ("sys_exit_write", ("ret",)),
               ("sys_enter_fsync", ("fd",)), ("sys_exit_fsync", ("ret",)),
               ("sys_enter_read", ("fd", "count")), ("sys_exit_read", ("ret",)))
    if fd_history:
        formats += (("sys_exit_openat", ("ret",)), ("sys_enter_close", ("fd",)),
                    ("sys_exit_openat2", ("ret",)))
    return trace_fixture(endian, "syscalls", formats, records, include_tid=True)


def block_fixture(endian, second_device=False):
    def records(record, pack):
        device = (8 << 20) + 48
        completions = b"".join(record(7, 100 + i, pack("H2xIIi4s", 101, device, sectors,
                                               error, flags))
                        for i, (sectors, error, flags) in enumerate(
                            ((8, 0, b"R"), (8, -5, b"W"), (16, 0, b"FW"),
                             (2, 0, b"FD"), (0, 0, b"F"))))
        if second_device:
            completions += record(7, 106, pack("H2xIIi4s", 101, device + 16, 8, 0, b"W"))
        return completions

    fields = (("unsigned int dev", 0), ("unsigned int nr_sector", 0), "error",
              ("char rwbs[4]", 1))
    return trace_fixture(endian, "block", (("block_rq_complete", fields),), records)


def positioned_io_fixture():
    calls = ("preadv", "pwritev", "preadv2", "pwritev2")
    formats = tuple(event for call in calls for event in
                    ((f"sys_enter_{call}", ("fd", "vlen")), (f"sys_exit_{call}", ("ret",))))

    def records(record, pack):
        def entry(index, timestamp, fd):
            return record(7 + 2 * index, timestamp,
                          pack("H2xii", 101 + 2 * index, fd, 2), (20, 21))

        def exit(index, timestamp, result):
            return record(8 + 2 * index, timestamp,
                          pack("H2xi", 102 + 2 * index, result), (20, 21))

        return b"".join((entry(0, 1000, 3), exit(0, 1010, 40),
                         entry(1, 1020, 4), exit(1, 1030, 60),
                         entry(2, 1040, 3), exit(2, 1050, 0),
                         entry(3, 1060, 4), exit(3, 1070, -9),
                         entry(3, 1080, 4), exit(1, 1090, 10)))

    return trace_fixture("<", "syscalls", formats, records, include_tid=True)


def large_file_requests(endian):
    def records(record, pack):
        counts = {0: 2**64 - 11, 1: 25, 128: 2**64 - 6, 256: 5 * 2**30}
        writes = b"".join(record(7, 1000 + i * 10, pack("H2xiQ", 101, 3, counts.get(i, 0)), (20, 21))
                          for i in range(384))
        reads = (record(8, 4840, pack("H2xiq", 102, 4, 0), (20, 21)) +
                 record(8, 4850, pack("H2xiq", 102, 4, -1), (20, 21)))
        return writes + reads

    formats = (("sys_enter_write", ("fd", ("unsigned long count", 0, 8))),
               ("sys_enter_read", ("fd", ("long count", 1, 8))))
    return trace_fixture(endian, "syscalls", formats, records, include_tid=True)
