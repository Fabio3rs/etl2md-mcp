from .wire import trace_fixture


def dynamic_text_fixture(endian, counter_value=None):
    path = "/tmp/captura-µ.txt".encode() + b"\0"
    related = b"mount A\0"

    def records(sample, pack):
        absolute = (len(path) << 16) | 16
        relative = (len(related) << 16) | len(path)

        def row(timestamp, data_loc, rel_loc, text=path):
            return sample(7, timestamp, pack("H2xIII", 101, 7, data_loc, rel_loc) + text + related)

        return (row(1000, absolute, relative) +
                row(1010, absolute, relative | 0xffff) +
                row(1020, (len(path) << 16) | 4, relative) +
                row(1030, absolute, relative, path[:-1] + b"!") +
                row(1040, 0, relative))

    fields = ("mode", ("__data_loc char[] path", 0), ("__rel_loc char[] related", 0))
    return trace_fixture(endian, "test", (("filename", fields),), records, counter_value=counter_value)


def pointer_fixture(endian):
    address = 0xFEDCBA9887654321
    fields = (("u32 * uaddr", 0, 8), ("int *compact", 1, 4), ("u32 *array[1]", 0, 8))

    def records(sample, pack):
        return sample(7, 1000, pack("H2xQIQ", 101, address, 0xF1234567, 123))

    return trace_fixture(endian, "syscalls", (("sys_enter_futex", fields),), records)


def rss_fixture(endian):
    fields = (("unsigned int mm_id", 0), ("unsigned int curr", 0),
              ("int member", 1), ("long size", 1, 8))

    def records(record, pack):
        data = (pack("IHHIIIIQ", 7, 0, 32, 20, 1, 20, 1, 1000) +
                pack("IHHIIIIQ", 7, 0, 32, 30, 1, 30, 1, 1001))
        for i, (pid, space, current, member, size) in enumerate((
                (20, 77, 1, 1, 4096), (20, 77, 1, 1, 12288),
                (20, 77, 0, 1, 1 << 40), (20, 77, 1, 1, 0),
                (20, 88, 1, 1, 8192), (30, 77, 1, 1, 32768),
                (20, 77, 1, 0, 65536), (20, 77, 1, 3, 2048),
                (20, 77, 1, 2, 1 << 42), (20, 77, 1, 1, -1),
                (20, 0, 1, 1, 1 << 42), (20, 77, 1, 1, 16384),
                (20, 77, 1, 0, 196608), (20, 77, 1, 3, 34816))):
            data += record(7, 1010 + i * 10, pack("H2xIIIq", 101, space, current, member, size), (pid, pid))
        return data

    return trace_fixture(endian, "kmem", (("rss_stat", fields),), records, include_tid=True)
