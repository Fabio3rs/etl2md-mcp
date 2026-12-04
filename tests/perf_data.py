"""Exercise the native perf reader through CLI and MCP without a PMU."""

import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def fixture(endian, target=100, attr_flags=(), config_extensions=(0, 0, 0), nested_hotspot=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    def record(kind, payload=b"", misc=0):
        return pack("IHH", kind, misc, 8 + len(payload)) + payload

    extended = any(config_extensions[1:])
    attr_size = 136 if extended else 64

    def attr(config, layout, ids_offset):
        flags = bytearray(8)
        if config == 0:
            for bit in attr_flags:
                flags[bit // 8] |= 1 << (bit % 8 if endian == "<" else 7 - bit % 8)
        config1, config2, config3 = config_extensions if config == 0 else (0, 0, 0)
        extension = pack("Q56xQ", config2, config3) if extended else b""
        return (pack("IIQQQQ", 1, attr_size, config, target if config == 0 else 100, layout, 0)
                + flags + pack("QQ", 0, config1) + extension + pack("2Q", ids_offset, 8))

    def sample(identifier, tick, address, period):
        if identifier == 7:  # Identifier first, CPU and callchain present.
            frames = (2**64 - 512, address)
            if nested_hotspot and address == 0x1020:
                frames += (0x1040,)
            return record(9, pack(f"QQIIQIIQQ{len(frames)}Q", 7, address, 12, 12, tick,
                                  1, 0, period, len(frames), *frames))
        # A different attribute carries its ID after IP, TID and timestamp.
        return record(9, pack("QIIQQ", address, 12, 12, tick, identifier))

    ids = pack("QQ", 7, 8)
    attrs_at = 104 + len(ids)
    common = 1 | 2 | 4
    attrs = attr(0, common | 32 | 128 | 256 | 65536, 104) + attr(1, common | 64, 112)
    data_at = attrs_at + len(attrs)
    data = (record(7, pack("IIIIQ", 12, 1, 12, 1, 100)) +
            sample(7, 130, 0x1010, 2**53 + 1) + sample(8, 120, 0x4040, 0) +
            sample(7, 120, 0x1020, 5) + sample(7, 120, 0x1020, 7) +
            record(13, pack("Q", 17)))
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    header = pack("8s12Q", magic, 104, attr_size + 16, attrs_at, len(attrs), data_at,
                  len(data), 0, 0, 0, 0, 0, 0)
    return header + ids + attrs + data


def hotspot_fixture(groups):
    tids = 20, 21, 22, 23
    data = bytearray()
    tick = 100
    for group in reversed(range(groups)):
        tid = tids[group % len(tids)]
        address = 0x1000 + group * 16
        for _ in range(group % 5 + 1):
            data.extend(struct.pack("<IHHQIIQQ", 9, 0, 40, address, tid, tid, tick, group % 7 + 1))
            tick += 10
    header = struct.pack("<8s12Q", b"PERFILE2", 104, 80, 112, 80, 192, len(data), 0, 0, 0, 0, 0, 0)
    layout = 1 | 2 | 4 | 256  # IP, TID, TIME, PERIOD.
    attrs = struct.pack("<IIQQQQQ", 1, 64, 0, 1, layout, 0, 0) + bytes(16) + struct.pack("<QQ", 104, 8)
    return header + struct.pack("<Q", 7) + attrs + data


def hotspot_rows(markdown):
    return [(int(tid), int(ip, 16), int(count), int(period)) for tid, ip, count, period in re.findall(
        r"^\| (\d+) \| (0x[\da-f]+) \| (\d+) \| (\d+) \|", markdown, re.M)]


def counter_fixture(endian, grouped, members=2, truncated=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    layout = 1 | 2 | 4 | 16 | 32 | 256 | 65536  # IP, TID, TIME, READ, CHAIN, PERIOD, IDENTIFIER.
    read_format = 1 | 2 | 4 | 16 | (8 if grouped else 0)
    attrs = b"".join(pack("IIQQQQQ", 1, 64, i, 1, layout, read_format, 0) + bytes(16) +
                     pack("QQ", 104 + i * 8, 8) for i in range(2))
    if grouped:
        counts = pack("QQQ", 65536 if truncated else members, 300, 250)
        counts += b"".join(pack("QQQ", 2**53 + 1 + i, (7, 8)[i] if i < 2 else 900 + i, i + 3)
                           for i in range(members))
    else:
        counts = pack("QQQQQ", 2**53 + 1, 300, 250, 7, 3)
    data = pack("QQIIQQ", 7, 0x1234, 20, 21, 1000, 2) + counts + pack("QQQ", 2, 0x1234, 0x5678)
    record = pack("IHH", 9, 0, 8 + len(data)) + data
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    return pack("8s12Q", magic, 104, 80, 120, len(attrs), 120 + len(attrs), len(record),
                0, 0, 0, 0, 0, 0) + pack("QQ", 7, 8) + attrs + record


def read_record_fixture(endian, grouped, trailer, ambiguous=False, extra=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    layout = 2 | 4 | 64  # TID, TIME, ID in the trailer.
    read_format = 1 | 2 | 4 | 16 | (8 if grouped else 0)
    mode = bytes((0, 0, 0x04 if endian == "<" else 0x20)) + bytes(5) if trailer else bytes(8)
    attrs = b"".join(pack("IIQQQQ", 1, 64, i, 1, layout, read_format ^ (1 if ambiguous and i else 0)) +
                     mode + bytes(16) + pack("QQ", 104 + i * 8, 8) for i in range(2))
    counts = (pack("QQQQQQQQQ", 2, 300, 250, 123, 7, 3, 456, 8, 4) if grouped
              else pack("QQQQQ", 456, 300, 250, 8, 4))
    footer = pack("IIQQ", 20, 21, 4000, 7 if grouped else 8) if trailer else b""
    data = pack("II", 20, 21) + counts + (bytes(8) if extra else b"") + footer
    record = pack("IHH", 8, 0, 8 + len(data)) + data
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    return pack("8s12Q", magic, 104, 80, 120, len(attrs), 120 + len(attrs), len(record),
                0, 0, 0, 0, 0, 0) + pack("QQ", 7, 8) + attrs + record


def stat_fixture(endian, mixed=False, backwards=False, deltas=False,
                 first_delta=7, first_full=False, config=2, extra_cpu=None, enabled_delta=400):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    def record(kind, body):
        return pack("IHH", kind, 0, 8 + len(body)) + body

    # Single software attribute with a sample layout usable in a mixed file.
    attrs = pack("IIQQQQQ", 1, 64, config, 1, 1 | 2 | 4 | 256, 0, 0) + bytes(16) + pack("QQ", 104, 8)
    counters = (record(73, pack("QQ16s", 1, 42, b"worker")) +
                record(75, pack("QQQQQQQ", 3, 0, 1, 1, 250, 2, 1)) +
                record(76, pack("QIIQQQ", 7, 3, 0, 4, 200, 190)) +
                record(77, pack("QQ", 0, 250_000_000)) +
                record(76, pack("QIIQQQ", 7, 0xffffffff, 0, 2**53+1, 400, 380)) +
                record(77, pack("QQ", 1, 125_000_000 if backwards else 500_000_000)) +
                record(76, pack("QIIQQQ", 7, 4, 99, 91, 500, 490)))
    if deltas:
        rounds = (
            ((3, 2**53+1, 1000, 900),),
            ((3, 2**53+1+first_delta, 1000 + enabled_delta, 900 + (enabled_delta if first_full else 200)),),
            ((3, 4, 10, 8),),  # Reset.
            ((3, 9, 110, 88),),
            ((3, 10, 120, 100), (3, 12, 130, 110)),  # Ambiguous pair.
            ((3, 20, 240, 140),),
            ((4, 2, 400, 200),),  # Another CPU.
            ((3, 25, 440, 220),),
            ((3, 25, 450, 220),),  # Known zero delta.
        )
        counters = record(73, pack("QQ16s", 1, 42, b"worker"))
        for number, readings in enumerate(rounds, 1):
            if extra_cpu is not None and number <= 2:
                readings += ((extra_cpu, number * 100, number * 500, number * 500),)
            counters += b"".join(record(76, pack("QIIQQQ", 7, cpu, 0, value, enabled, running))
                                 for cpu,value,enabled,running in readings)
            counters += record(77, pack("QQ", 0, number*1000))
        counters += record(76, pack("QIIQQQ", 7, 3, 0, 31, 500, 225))  # Unclosed.
    if mixed:
        counters += record(9, pack("QIIQQ", 0x1234, 42, 42, 50_000_000_000, 2))
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    header = pack("8s12Q", magic, 104, 80, 112, len(attrs), 192, len(counters), 0, 0, 0, 0, 0, 0)
    return header + pack("Q", 7) + attrs + counters


def trace_fixture(endian, system, formats, data_records, include_tid=False, callchains=False,
                  switch_printing=None, counter_value=None, event_systems=None, profile=False):
    def pack(fmt, *values):
        return struct.pack(endian + fmt, *values)

    def record(identifier, time, raw, identity=(0, 0), frames=(), ip=None):
        body = pack("Q", identifier)
        if ip is not None:
            body += pack("Q", ip)
        if include_tid:
            body += pack("II", *identity)
        body += pack("QII", time, 2, 0)
        if counter_value is not None:
            body += pack("Q", counter_value)
        if callchains:
            body += pack("Q" * (1 + len(frames)), len(frames), *frames)
        if ip is None:
            body += pack("I", len(raw)) + raw
        body += bytes((-len(body)) % 8)
        return pack("IHH", 9, 0, 8 + len(body)) + body

    def fmt(name, identifier, fields):
        text = f"name: {name}\nID: {identifier}\nformat:\n"
        text += "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n"
        offset = 4
        for field in fields:
            decl, signed, *sizes = (f"int {field}", 1) if isinstance(field, str) else field
            size = sizes[0] if sizes else 4
            text += f"\tfield:{decl};\toffset:{offset};\tsize:{size};\tsigned:{signed};\n"
            offset += size
        if name == "sched_switch" and switch_printing is not None:
            text += f"print fmt: {switch_printing}\n"
        encoded = text.encode()
        return pack("Q", len(encoded)) + encoded

    systems = {}
    for i, (name, fields) in enumerate(formats):
        category = event_systems.get(name, system) if event_systems else system
        systems.setdefault(category, []).append(fmt(name, 101 + i, fields))
    metadata = (b"\x17\x08\x44tracing0.6\0" + pack("BBI", endian == ">", 8, 4096) +
                b"header_page\0" + pack("Q", 0) + b"header_event\0" + pack("QI", 0, 0) +
                pack("I", len(systems)) +
                b"".join(name.encode() + b"\0" + pack("I", len(events)) + b"".join(events)
                         for name, events in systems.items()))
    attributes = len(formats) + int(profile)
    ids = b"".join(pack("Q", 7 + i) for i in range(attributes))
    attrs = b""
    for i in range(attributes):
        trace = i < len(formats)
        flags = (1 << 2) | (1 << 7) | (1 << 16) | ((1 << 10) if trace else 1)
        if include_tid:
            flags |= 1 << 1
        if callchains:
            flags |= 1 << 5
        if counter_value is not None:
            flags |= 1 << 4
        attrs += pack("IIQQQQQ", 2 if trace else 1, 64, 101 + i if trace else 0, 1, flags, 0, 0) + bytes(16)
        attrs += pack("QQ", 104 + i * 8, 8)
    data = data_records(record, pack)
    data_at = 104 + len(ids) + len(attrs)
    feature_at = data_at + len(data) + 16
    magic = b"PERFILE2" if endian == "<" else b"2ELIFREP"
    header = pack("8s12Q", magic, 104, 80, 104 + len(ids), len(attrs), data_at,
                  len(data), 0, 0, 2, 0, 0, 0)
    return header + ids + attrs + data + pack("QQ", feature_at, len(metadata)) + metadata


def scheduler_fixture(endian, trailing_wakeup=False, callchains=False, tid=12, wakeup=1100):
    def records(record, pack):
        return (record(7, 1000, pack("H2xIII", 101, tid, 13, 1),
                       frames=(2**64 - 128, 0xffffffff80001000, 2**64 - 512, 0x4321) if callchains else ()) +
                record(7, 1150, pack("H2xIII", 101, 13, tid, 0),
                       frames=(0x1234,) if callchains else ()) +
                record(8, wakeup, pack("H2xI", 102, tid)) +
                record(7, 1250, pack("H2xIII", 101, tid, 13, 1)) +
                (record(8, 1400, pack("H2xI", 102, tid)) if trailing_wakeup else b""))

    formats = (("sched_switch", ("prev_pid", "next_pid", "prev_state")),
               ("sched_wakeup", ("pid",)))
    return trace_fixture(endian, "sched", formats, records, callchains=callchains)


def scheduler_notices_fixture(endian):
    def records(record, pack):
        return (record(7, 1000, pack("H2xii", 101, 12, 4), (18, 19)) +
                record(8, 1010, pack("H2xii", 102, 13, 6), (18, 19)) +
                record(9, 1020, pack("H2xiii", 103, 12, 4, 7), (18, 19)) +
                record(9, 1030, pack("H2xiii", 103, -1, -1, 7), (18, 19)))

    formats = (("sched_wakeup", ("pid", "target_cpu")),
               ("sched_wakeup_new", ("pid", "target_cpu")),
               ("sched_migrate_task", ("pid", "orig_cpu", "dest_cpu")))
    return trace_fixture(endian, "sched", formats, records, include_tid=True)


def preemption_fixture(mask, printing):
    def records(sample, pack):
        return (sample(7, 1000, pack("H2xIII", 101, 12, 13, mask), frames=(0x2345,)) +
                sample(7, 1100, pack("H2xIII", 101, 13, 12, 4)))

    fmt = f'"prev_state=%s%s", "R", REC->prev_state & {printing} ? "+" : ""'
    return trace_fixture("<", "sched", (("sched_switch", ("prev_pid", "next_pid", "prev_state")),),
                         records, callchains=True, switch_printing=fmt)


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


def futex_fixture(endian, lost=False, flood=False, pid=25, scale=1, scheduler=False, thread_exit=False):
    background = tuple(f"field_{i}" for i in range(31))

    def records(sample, pack):
        def entry(ms, op, tid=27):
            return sample(7, ms * scale * 1_000_000, pack("H2xQIi", 101, 0xABCDEF123456, op, 350), (pid, tid))

        def leave(ms, ret, tid=27):
            return sample(8, ms * scale * 1_000_000, pack("H2xq", 102, ret), (pid, tid))

        schedule = b""
        if scheduler:
            schedule = (sample(9, 15_000_000 * scale, pack("H2xIII", 103, 350, 351, 1),
                               (pid, 27), frames=(0x4321,)) +
                        sample(10, 27_000_000 * scale, pack("H2xI", 104, 350), (pid, 28)) +
                        sample(9, 28_000_000 * scale, pack("H2xIII", 103, 351, 350, 0), (pid, 28)))
        body = (entry(1, 128) + leave(11, 0) + entry(12, 129) + leave(13, 1) +
                entry(14, 137) + schedule + leave(29, 0) + entry(30, 128) + leave(31, -110) +
                entry(32, 128) + entry(33, 128) + leave(45, 0) +
                entry(46, 128) + leave(50, 0) + entry(52, 128, tid=27) + leave(67, 0, tid=28))
        if flood:
            raw = pack("H2x" + "i" * len(background), 103, *range(len(background)))
            body = b"".join(sample(9, 100 + i, raw, (25, 25)) for i in range(32_000)) + body
        if thread_exit:
            # This record arrives late and must sort before the syscall return.
            body += pack("IHHIIIIQ", 4, 0, 32, pid, pid, 27, 27, 47_000_000 * scale)
        return body + (pack("IHHQ", 13, 0, 16, 1) if lost else b"")

    fields = (("u32 *uaddr", 0, 8), ("int op", 0), "common_pid")
    formats = (("sys_enter_futex", fields), ("sys_exit_futex", (("long ret", 1, 8),)))
    if flood:
        formats += (("sys_enter_getpid", background),)
    if scheduler:
        formats += (("sched_switch", ("prev_pid", "next_pid", "prev_state")), ("sched_wakeup", ("pid",)))
    return trace_fixture(endian, "syscalls", formats, records, include_tid=True, callchains=scheduler,
                         event_systems={"sched_switch": "sched", "sched_wakeup": "sched"} if scheduler else None)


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


def main(exe):
    with tempfile.TemporaryDirectory(prefix="etl2md-perf-test-") as temporary:
        root = Path(temporary)
        artifacts = root / "reports"
        artifacts.mkdir()
        path = root / "capture.perf.data"
        data = fixture("<")
        path.write_bytes(data)

        def invoke(*args):
            return subprocess.run([exe, *args], capture_output=True, timeout=20)

        def output(*args):
            result = invoke(*args)
            assert result.returncode == 0, result.stderr
            return result.stdout.decode().replace("\r\n", "\n")

        event_args = ("--view", "events", "--perf-event", "1")
        events = output("query", path, *event_args)
        assert re.findall(r"^\| E(\d+) \|", events, re.M) == ["4", "5", "2"], events
        assert "9007199254740993" in events and "reported losses=17" in events, events
        assert "| E2 | 30 | 9 | 1 cpu-clock | 12 | 12 | 1 |" in events, events
        other = output("query", path, "--perf-event", "2")
        assert re.findall(r"^\| E(\d+) \|", other, re.M) == ["3"], other
        invalid = invoke("query", path, "--view", "cpu.hotspots")
        assert b"select one perf_event" in invalid.stderr, invalid
        assert "| cpu.hotspot.share.v1 | Select a perf event |" in output(
            "query", path, "--view", "diagnose")
        assert "| cpu.hotspot.share.v1 | Insufficient observations |" in output(
            "query", path, "--view", "diagnose", "--perf-event", "1")
        hotspot_args = ("--view", "cpu.hotspots", "--perf-event", "1", "--sort", "period_desc")
        ranked = output("query", path, *hotspot_args)
        assert "Known periods: 3/3 | Period sum: 9007199254741005" in ranked, ranked
        assert ranked.index("0x1010") < ranked.index("0x1020"), ranked
        fixed = output("query", path, "--view", "cpu.hotspots", "--perf-event", "2", "--sort", "period_desc")
        assert "Known periods: 1/1 | Period sum: 100" in fixed, fixed
        counter_fields = ("--field", "perf.read.nr", "--field", "perf.read.time_enabled_ns",
                          "--field", "perf.read.time_running_ns", "--field", "perf.read.0.value",
                          "--field", "perf.read.0.event", "--field", "perf.read.0.lost",
                          "--field", "perf.read.1.value", "--field", "perf.read.1.event")
        for endian in ("<", ">"):
            for grouped in (False, True):
                counters = root / f"counters-{ord(endian)}-{grouped}.perf.data"
                counters.write_bytes(counter_fixture(endian, grouped))
                trace_markdown = output("query", counters, "--event-id", "9", *counter_fields)
                expected = ("| decoded | 2 | 300 | 250 | 9007199254740993 | 1 | 3 | 9007199254740994 | 2 |"
                            if grouped else "| decoded | 1 | 300 | 250 | 9007199254740993 | 1 | 3 | N/A | N/A |")
                assert expected in trace_markdown, trace_markdown
                stack_page = output("inspect", counters, "--id", "S1")
                assert "| 1 | 0x5678 |" in stack_page, stack_page
        counter_index = root / "counters.etli"
        output("index", counters, "--out", counter_index)
        assert output("query", counter_index, "--event-id", "9", *counter_fields) == trace_markdown
        read_fields = ("--field", "perf.read.nr", "--field", "perf.read.0.id", "--field", "perf.read.0.value",
                       "--field", "perf.read.0.event", "--field", "perf.read.1.value")
        for endian in ("<", ">"):
            for grouped, trailer in ((False, True), (True, True), (False, False)):
                read_trace = root / f"record-read-{ord(endian)}-{grouped}-{trailer}.perf.data"
                read_trace.write_bytes(read_record_fixture(endian, grouped, trailer))
                read_md = output("query", read_trace, "--event-id", "8", *read_fields)
                expected = ("| decoded | 2 | 7 | 123 | 1 | 456 |" if grouped
                            else "| decoded | 1 | 8 | 456 | 2 | N/A |")
                assert expected in read_md, read_md
                assert f"| {'0' if trailer else 'N/A'} | 8 | {'1 cpu-clock' if grouped else '2 task-clock'} | 20 | 21 |" in read_md
                assert "# events" in read_md
        read_index = root / "record-read.etli"
        output("index", read_trace, "--out", read_index)
        assert output("query", read_index, "--event-id", "8", *read_fields) == read_md
        ambiguous_read = root / "ambiguous-read.perf.data"
        ambiguous_read.write_bytes(read_record_fixture("<", False, False, ambiguous=True))
        assert "| opaque | N/A | N/A | N/A | N/A | N/A |" in output("query", ambiguous_read, *read_fields)
        extra_read = root / "extra-read.perf.data"
        extra_read.write_bytes(read_record_fixture("<", False, True, extra=True))
        assert "| partial | N/A | N/A | N/A | N/A | N/A |" in output("query", extra_read, *read_fields)
        stat_fields = ("--field", "perf.stat.value", "--field", "perf.stat.thread_index",
                       "--field", "perf.stat.time_enabled_ns", "--field", "perf.stat.time_running_ns")
        for endian in ("<", ">"):
            stat_trace = root / f"stat-{ord(endian)}.perf.data"
            stat_trace.write_bytes(stat_fixture(endian))
            stat_report = output("query", stat_trace, "--view", "events", "--event-id", "76", *stat_fields)
            assert "| E3 | 250000000 | 76 | 1 page-faults | N/A | 42 | 3 |" in stat_report, stat_report
            assert "| E5 | 500000000 | 76 | 1 page-faults | N/A | 42 | N/A |" in stat_report, stat_report
            assert "| decoded | 9007199254740993 | 0 | 400 | 380 |" in stat_report, stat_report
            assert "| E7 | N/A | 76 | 1 page-faults | N/A | N/A | 4 |" in stat_report, stat_report
        stat_index = root / "stat.etli"
        output("index", stat_trace, "--out", stat_index)
        assert output("query", stat_index, "--view", "events", "--event-id", "76", *stat_fields) == stat_report
        mixed_stat = root / "mixed-stat.perf.data"
        mixed_stat.write_bytes(stat_fixture("<", mixed=True))
        mixed_stat_report = output("query", mixed_stat, "--field", "perf.stat.elapsed_ns")
        assert "| E8 | 0 | 9 |" in mixed_stat_report and "| E4 | N/A | 77 |" in mixed_stat_report
        assert "| decoded | 250000000 |" in mixed_stat_report
        backwards_stat = root / "backwards-stat.perf.data"
        backwards_stat.write_bytes(stat_fixture("<", backwards=True))
        backwards_stat_report = output("query", backwards_stat, "--event-id", "76", *stat_fields)
        assert "| E3 | 250000000 |" in backwards_stat_report and "| E5 | N/A |" in backwards_stat_report
        delta_fields = ("--field", "perf.stat.delta", "--field", "perf.stat.delta_enabled_ns",
                        "--field", "perf.stat.delta_running_ns", "--field", "perf.stat.interval_ns",
                        "--field", "perf.stat.previous_event")
        stat_timeline_base = ("--view", "timeline", "--metric", "perf.stat.delta",
                              "--bucket-ns", "10000", "--metrics", "count,observed,sum,p1,p50,p99",
                              "--sort", "p99:desc")
        stat_timeline_args = (*stat_timeline_base, "--perf-event", "1")
        for endian in ("<", ">"):
            delta_trace = root / f"stat-delta-{ord(endian)}.perf.data"
            delta_trace.write_bytes(stat_fixture(endian, deltas=True))
            delta_report = output("query", delta_trace, "--event-id", "76", *delta_fields)
            assert "| decoded | 7 | 400 | 200 | 1000 | 2 |" in delta_report, delta_report
            assert "| decoded | 5 | 100 | 80 | 1000 | 6 |" in delta_report, delta_report
            assert "| decoded | 0 | 10 | 0 | 1000 | 17 |" in delta_report, delta_report
            missing = [line for line in delta_report.splitlines()
                       if line.endswith("| decoded | N/A | N/A | N/A | N/A | N/A |")]
            assert len(missing) == 8, delta_report
            delta_filtered = output("query", delta_trace, "--event-id", "76", "--where", "perf.stat.delta:exists",
                                    *delta_fields)
            assert "Matched: 3 | Returned: 3" in delta_filtered, delta_filtered
            stat_timeline = output("query", delta_trace, *stat_timeline_args)
            assert "Counter: page-faults (raw counts)." in stat_timeline, stat_timeline
            assert "| 10 | 3 | 12 | 0 | 5 | 7 | E4 |" in stat_timeline, stat_timeline
            assert b"requires one perf_event" in invoke("query", delta_trace, *stat_timeline_base).stderr
            assert "Timed stat deltas: 3 in raw counts" in output("describe", delta_trace, "--view", "timeline")
            assert b"no timed stat deltas" in invoke("query", stat_trace, *stat_timeline_args).stderr
            exact_window = output("query", delta_trace, *stat_timeline_args,
                                  "--from-ns", "2000", "--to-ns", "2001")
            assert "| 2000 | 2001 | 1 | 1 | 7 | 7 | 7 | 7 | E4 |" in exact_window, exact_window
            other_cpu = output("query", delta_trace, *stat_timeline_args, "--cpu", "4")
            assert "| 1 | 0 | N/A | N/A | N/A | N/A |" in other_cpu, other_cpu
        delta_index = root / "stat-delta.etli"
        output("index", delta_trace, "--out", delta_index)
        assert output("query", delta_index, "--event-id", "76", *delta_fields) == delta_report
        assert output("query", delta_index, *stat_timeline_args) == stat_timeline
        fully_running = root / "stat-running.perf.data"
        more_work = root / "stat-more-work.perf.data"
        wrong_event = root / "stat-wrong-event.perf.data"
        fully_running.write_bytes(stat_fixture(">", deltas=True, first_full=True))
        more_work.write_bytes(stat_fixture("<", deltas=True, first_full=True, first_delta=14))
        wrong_event.write_bytes(stat_fixture("<", deltas=True, first_full=True, config=3))
        fault_rule = "memory.page_faults.burst.v1"
        fault_args = ("--view", "findings", "--rule", fault_rule, "--threshold", "7")
        fault_report = output("query", fully_running, *fault_args)
        assert "| 1 | 1000 | 2000 | 7 | E2 | E4 |" in fault_report, fault_report
        assert "Observations: 1 | Candidates: 10 | Without a timed delta: 7 | Clipped: 0 | Incomplete running time: 2" in fault_report
        clipped_fault = output("query", fully_running, *fault_args, "--from-ns", "1500")
        assert "Clipped: 1 | Incomplete running time: 2" in clipped_fault and "Matched: 0" in clipped_fault
        assert "Matched: 0" in output("query", fully_running, *fault_args, "--min-samples", "2")
        assert b"VIEW_UNAVAILABLE" in invoke("query", wrong_event, *fault_args).stderr
        assert b"VIEW_UNAVAILABLE" in invoke("describe", wrong_event, "--view", "findings",
                                              "--rule", fault_rule).stderr
        assert b"INVALID_FILTER" in invoke("describe", fully_running, "--view", "findings",
                                            "--rule", fault_rule, "--pid", "20").stderr
        counter_args = ("--metric", "perf.stat.delta", "--baseline-perf-event", "1",
                        "--candidate-perf-event", "1", "--window", "independent",
                        "--baseline-work", "1", "--candidate-work", "2")
        stat_comparison = output("compare", fully_running, more_work, *counter_args)
        assert "| page-faults (raw counts) | 7 (1/10 observed)" in stat_comparison, stat_comparison
        assert "| 7 | 100% | changed | 2 | 7 | 7 | 0 | 0% |" in stat_comparison, stat_comparison
        assert "Counter running time (ns, baseline/candidate): 400 / 400 | Covered elapsed time across series (ns): 1000 / 1000" in stat_comparison
        assert "Baseline/s" not in stat_comparison
        assert "1 clipped, 2 incomplete running" in output(
            "compare", fully_running, more_work, *counter_args, "--from-ns", "1500")
        assert b"INCOMPATIBLE_CAPTURE" in invoke("compare", fully_running, wrong_event, *counter_args).stderr
        extra_stat_cpu = root / "stat-extra-cpu.perf.data"
        extra_stat_cpu.write_bytes(stat_fixture("<", deltas=True, first_full=True, first_delta=14, extra_cpu=5))
        mixed_scope = invoke("compare", fully_running, extra_stat_cpu, *counter_args)
        assert b"perf stat CPU and thread-slot scopes differ" in mixed_scope.stderr, mixed_scope
        scoped_counter = output("compare", fully_running, extra_stat_cpu, *counter_args, "--cpu", "3")
        assert "Counter series (baseline/candidate): 1 / 1 | CPU: 3" in scoped_counter, scoped_counter
        assert "| page-faults (raw counts) | 7 (1/9 observed)" in scoped_counter, scoped_counter
        assert "| 7 | 100% | changed | 2 | 7 | 7 | 0 | 0% |" in scoped_counter, scoped_counter
        missing_series = root / "stat-measured-cpu.perf.data"
        missing_series.write_bytes(stat_fixture(">", deltas=True, first_full=True, extra_cpu=4))
        assert b"fully running perf stat series differ" in invoke(
            "compare", fully_running, missing_series, *counter_args).stderr
        both_series = output("compare", missing_series, missing_series, *counter_args)
        assert "Counter running time (ns, baseline/candidate): 900 / 900 | Covered elapsed time across series (ns): 2000 / 2000" in both_series
        longer_running = root / "stat-longer.perf.data"
        longer_running.write_bytes(stat_fixture("<", deltas=True, first_full=True, first_delta=14, enabled_delta=1000))
        mixed_delta = root / "mixed-delta.perf.data"
        mixed_delta.write_bytes(stat_fixture("<", mixed=True, deltas=True))
        assert b"no timed stat deltas" in invoke("query", mixed_delta, *stat_timeline_args).stderr
        rss_args = ("--view", "timeline", "--metric", "memory.rss.anon.bytes",
                    "--bucket-ns", "100", "--group-by", "process,property:mm_id",
                    "--pid", "20", "--to-ns", "100",
                    "--metrics", "observed,min,p50,p95,max", "--sort", "p95:desc")
        rss_rule = "memory.rss.anon.growth.v1"
        rss_finding_args = ("--view", "findings", "--rule", rss_rule, "--threshold", "9000",
                            "--min-samples", "2", "--perf-event", "1")
        for endian in ("<", ">"):
            rss_trace = root / f"rss-{ord(endian)}.perf.data"
            rss_trace.write_bytes(rss_fixture(endian))
            rss_report = output("query", rss_trace, *rss_args)
            assert "| 3 | 0 | 4096 | 12288 | 12288 | E4 |" in rss_report, rss_report
            assert "| 1 | 8192 | 8192 | 8192 | 8192 |" in rss_report, rss_report
            assert "32768" not in rss_report and "1099511627776" not in rss_report
            unlimited = output("query", rss_trace, *rss_args, "--to-ns", "200")
            assert "| 1 | 16384 | 16384 | 16384 | 16384 |" in unlimited
            shared = output("query", rss_trace, *rss_args, "--metric", "memory.rss.shared.bytes")
            assert "| 1 | 2048 | 2048 | 2048 | 2048 |" in shared
            assert b"requires group_by process,property:mm_id" in invoke(
                "query", rss_trace, "--view", "timeline", "--metric", "memory.rss.anon.bytes").stderr
            assert b"projected metric unavailable" in invoke(
                "query", rss_trace, *rss_args, "--metrics", "sum").stderr
            assert b"sort field unavailable" in invoke(
                "query", rss_trace, *rss_args, "--sort", "rate:desc").stderr
            rss_finding = output("query", rss_trace, *rss_finding_args)
            assert "| P1 | 77 | 1 | 40 | 120 | 0 | 16384 | 16384 | 4 | E6 | E14 |" in rss_finding, rss_finding
            assert "Matched: 1 |" in rss_finding
            scoped = output("query", rss_trace, *rss_finding_args, "--pid", "20")
            assert "| P1 | 77 | 1 | 40 | 120 | 0 | 16384 | 16384 | 4 | E6 | E14 |" in scoped
            assert "Matched: 0 |" in output("query", rss_trace, *rss_finding_args, "--pid", "30")
            assert "Matched: 0 |" in output("query", rss_trace, *rss_finding_args,
                                            "--pid", "20", "--header-pid", "30")
            early = output("query", rss_trace, *rss_finding_args, "--to-ns", "120")
            assert "Matched: 0 |" in early, early
            sparse = output("query", rss_trace, *rss_finding_args, "--min-samples", "5")
            assert "Matched: 0 |" in sparse, sparse
            for member, peak, rise, pair in (("file", 196608, 131072, "E9 | E15"),
                                             ("shared", 34816, 32768, "E10 | E16")):
                member_growth = output("query", rss_trace, "--view", "findings",
                                       "--rule", f"memory.rss.{member}.growth.v1",
                                       "--threshold", "9000", "--min-samples", "2", "--perf-event", "1")
                assert f"| {peak} | {rise} | 2 | {pair} |" in member_growth, member_growth
                assert "Matched: 1 |" in member_growth
        rss_index = root / "rss.etli"
        output("index", rss_trace, "--out", rss_index)
        assert output("query", rss_index, *rss_args) == rss_report
        assert output("query", rss_index, *rss_finding_args) == rss_finding
        rss_comparison_args = ("--metric", "memory.rss.anon.bytes", "--percentile", "p99",
                               "--window", "independent",
                               "--baseline-process", "P1", "--candidate-process", "P1",
                               "--baseline-mm-id", "77", "--baseline-perf-event", "1")
        rss_comparison = output("compare", rss_index, rss_index, *rss_comparison_args,
                                "--candidate-mm-id", "88")
        assert "| 16384 (4/4 observed) | 8192 (1/1 observed) | -8192 | -50% |" in rss_comparison
        assert "Baseline/s" not in rss_comparison
        empty_rss_side = output("compare", rss_index, rss_index, *rss_comparison_args,
                                "--candidate-mm-id", "999")
        assert "| 16384 (4/4 observed) | N/A | N/A |" in empty_rss_side
        assert b"positive mm_id per side" in invoke("compare", rss_index, rss_index, *rss_comparison_args).stderr
        oversized_counters = root / "oversized-counters.perf.data"
        oversized_counters.write_bytes(counter_fixture("<", True, members=65))
        limited = output("query", oversized_counters, "--field", "perf.read.nr", "--field", "perf.read.63.id",
                         "--field", "perf.read.63.event", "--field", "perf.read.64.value")
        assert "| partial | 65 | 963 | N/A | N/A |" in limited, limited
        assert "| 1 | 0x5678 |" in output("inspect", oversized_counters, "--id", "S1")
        truncated_counters = root / "truncated-counters.perf.data"
        truncated_counters.write_bytes(counter_fixture(">", True, truncated=True))
        assert b"truncated sample counters" in invoke("query", truncated_counters).stderr
        combined = root / "read-and-raw.perf.data"
        combined.write_bytes(dynamic_text_fixture("<", counter_value=123))
        combined_markdown = output("query", combined, "--field", "perf.read.0.value",
                                   "--field", "path", "--field", "related")
        assert "| decoded | 123 | /tmp/captura-µ.txt | mount A |" in combined_markdown, combined_markdown
        many_hotspots = root / "many-hotspots.perf.data"
        groups = 271
        many_hotspots.write_bytes(hotspot_fixture(groups))
        expected_hotspots = [(20 + i % 4, 0x1000 + i * 16, i % 5 + 1, (i % 5 + 1) * (i % 7 + 1))
                             for i in range(groups)]
        for sort in ("native", "period_desc"):
            expected = sorted(expected_hotspots,
                              key=lambda row: (-row[3] if sort == "period_desc" else 0, -row[2], row[0], row[1]))
            observed = []
            cursor = ()
            for _ in range(4):
                page = output("query", many_hotspots, "--view", "cpu.hotspots", "--sort", sort,
                              "--limit", "71", *cursor)
                assert f"Matched: {groups}" in page, page
                observed.extend(hotspot_rows(page))
                next_cursor = re.search(r"^Next cursor: (.+)$", page, re.M)
                cursor = ("--cursor", next_cursor[1]) if next_cursor else ()
            assert not cursor and observed == expected, (sort, observed, expected)
        stack = output("query", path, "--view", "cpu.calltree", "--perf-event", "1")
        assert "0x1010" in stack and "0x1020" in stack, stack
        tree_args = ("--view", "cpu.calltree", "--perf-event", "1")
        function_args = ("--view", "cpu.functions", "--perf-event", "1")
        count_functions = output("query", path, *function_args)
        period_functions = output("query", path, *function_args, "--sort", "period_desc")
        assert count_functions.index("0x1020") < count_functions.index("0x1010")
        assert period_functions.index("0x1010") < period_functions.index("0x1020")
        assert "Selected period sum: 9007199254741005" in period_functions
        assert "| 1 | 9007199254740993 | 1 | E2 |" in period_functions
        assert b"INVALID_FILTER" in invoke("query", path, "--view", "cpu.functions",
                                           "--sort", "period_desc").stderr
        weighted_tree = output("query", path, *tree_args, "--sort", "period_desc")
        assert "Known periods among samples with stacks: 3/3 | Period unit: ns" in weighted_tree
        assert weighted_tree.index("0x1010") < weighted_tree.index("0x1020")
        assert "| 1 | 1 | 9007199254740993 | 1 | 9007199254740993 | 1 | E2 |" in weighted_tree
        assert "| 2 | 2 | 12 | 2 | 12 | 2 |" in weighted_tree
        assert stack.index("0x1020") < stack.index("0x1010")
        assert b"INVALID_FILTER" in invoke("query", path, "--view", "cpu.calltree",
                                           "--sort", "self_period_desc").stderr
        tree_page = output("query", path, *tree_args, "--sort", "self_period_desc", "--limit", "1")
        tree_cursor = re.search(r"^Next cursor: (.+)$", tree_page, re.M)[1]
        assert "0x1010" in tree_page and "0x1020" not in tree_page
        assert b"INVALID_CURSOR" in invoke("query", path, *tree_args, "--sort",
                                           "self_desc", "--cursor", tree_cursor).stderr
        assert "0x1020" in output("query", path, *tree_args, "--sort", "self_period_desc", "--cursor", tree_cursor)
        nested_tree = root / "tree-siblings.data"
        nested_tree.write_bytes(fixture("<", nested_hotspot=True))
        inclusive = output("query", nested_tree, *tree_args, "--sort", "inclusive_desc")
        own = output("query", nested_tree, *tree_args, "--sort", "self_desc")
        assert inclusive.index("0x1040") < inclusive.index("0x1020") < inclusive.index("0x1010")
        assert own.index("0x1010") < own.index("0x1040") < own.index("0x1020")
        summary = output("compare", path, path, "--view", "overview", "--perf-event", "1")
        assert "| CPU samples | 3 | 3 | 0 |" in summary, summary
        varying_rate = root / "varying-rate.data"
        varying_rate.write_bytes(fixture(">", target=499, attr_flags=(10,)))
        compare_args = ("--view", "cpu.hotspots", "--perf-event", "1", "--weight", "period")
        comparison = output("compare", path, varying_rate, *compare_args)
        assert "Perf sampling target (baseline/candidate): period 100 / frequency 499 Hz." in comparison
        assert "Perf sampling targets differ." in comparison
        other_scope = root / "other-scope.data"
        for endian in ("<", ">"):
            other_scope.write_bytes(fixture(endian, attr_flags=(1, 5, 20, 35)))
            description = output("describe", other_scope, "--view", "cpu.hotspots")
            assert "Target period: 100 | inherit | exclude_kernel | exclude_guest | inherit_thread" in description
            assert b"perf event recording scope differs" in invoke("compare", path, other_scope, *compare_args).stderr
            for config_extensions in ((17, 0, 0), (0, 17, 0), (0, 0, 17)):
                other_scope.write_bytes(fixture(endian, config_extensions=config_extensions))
                error = invoke("compare", path, other_scope, *compare_args).stderr
                assert b"perf event config1/config2/config3 differ" in error, error
        sampling_index = root / "sampling.etli"
        output("index", varying_rate, "--out", sampling_index)
        assert output("compare", path, sampling_index, *compare_args) == comparison

        scheduled = root / "schedule.data"
        scheduled.write_bytes(scheduler_fixture("<"))
        switch_args = ("--view", "events", "--perf-event", "1", "--where", "prev_pid:eq:12",
                       "--field", "prev_pid", "--field", "next_pid")
        switches = output("query", scheduled, *switch_args)
        assert re.findall(r"^\| E(\d+) \|", switches, re.M) == ["1", "4"], switches
        running = output("query", scheduled, "--view", "scheduler.running")
        assert "| 0 | 150 | 150 | 2 | 13 |" in running, running
        occupancy_trace = root / "occupancy.perf.data"
        occupancy_trace.write_bytes(trace_fixture("<", "sched",
            (("sched_switch", ("prev_pid", "next_pid", "prev_state")),),
            lambda record, pack: b"".join(
                record(7, when, pack("H2xIII", 101, previous, following, 0))
                for when, previous, following in [(1000, 77, 0), (1075, 0, 77), (1150, 77, 0),
                                                   (1225, 12, 77), (1300, 77, 0), (1340, 0, 12),
                                                   (1390, 12, 0)])))
        occupancy_args = ("--view", "timeline", "--metric", "scheduler.running.ns",
                          "--metrics", "busy_percent", "--sort", "busy_percent:desc")
        busy = output("query", occupancy_trace, *occupancy_args, "--group-by", "cpu", "--bucket", "100ns",
                      "--to-ns", "300")
        assert "| Observed busy (%) | Scheduler coverage (%) |" in busy, busy
        assert re.findall(r"^\| (\d+) \| \d+ \| 2 \| (\d+) \| (\d+) \|", busy, re.M) == [
            ("200", "75", "75"), ("100", "50", "50"), ("0", "25", "100")], busy
        implicit = output("query", occupancy_trace, *occupancy_args[:4], *occupancy_args[6:],
                          "--cpu", "2", "--bucket", "100ns", "--to-ns", "300")
        assert "| Observed busy (%) | Scheduler coverage (%) | Rank evidence |" in implicit, implicit
        idle = output("query", occupancy_trace, *occupancy_args, "--cpu", "2", "--bucket", "100ns",
                      "--from-ns", "10", "--to-ns", "60")
        assert "| 10 | 60 | 0 | 100 |" in idle, idle
        gap = output("query", occupancy_trace, *occupancy_args, "--cpu", "2", "--bucket", "100ns",
                     "--from-ns", "151", "--to-ns", "200")
        assert "| 151 | 200 | N/A | 0 |" in gap, gap
        assert b"require group_by cpu" in invoke("query", occupancy_trace, *occupancy_args).stderr
        busy_threads = output("query", occupancy_trace, "--view", "timeline", "--metric", "scheduler.busy.ns",
                              "--bucket", "400ns", "--cpu", "2", "--group-by", "tid", "--to-ns", "375",
                              "--metrics", "observed,sum", "--sort", "sum:desc")
        assert re.findall(r"^\| 0 \| 375 \| (\d+) \| (\d+) \| (\d+) \| (E\d+) \| (E\d+) \|",
                          busy_threads, re.M) == [("77", "2", "150", "E2", "E3"),
                                                    ("12", "1", "35", "E6", "E7")], busy_threads
        busy_comparison = output("compare", occupancy_trace, occupancy_trace, "--metric", "scheduler.busy.ns",
                                 "--percentile", "p99", "--baseline-tid", "77", "--candidate-tid", "12")
        assert "| scheduler.busy.ns p99 (ns) | 75 (2/2 observed) | 50 (1/1 observed) | -25 |" in busy_comparison
        scoped_samples = root / "schedule-samples.perf.data"
        scoped_samples.write_bytes(trace_fixture("<", "sched",
            (("sched_switch", ("prev_pid", "next_pid", "prev_state", "common_pid")),),
            lambda record, pack: (
                record(7, 1000, pack("H2xIIII", 101, 0, 77, 0, 0), (0, 0)) +
                record(8, 1000, b"", (21, 23), ip=0x1000) +
                record(8, 1040, b"", (21, 23), ip=0x2000) +
                record(8, 1045, b"", (99, 23), ip=0x3000) +
                record(7, 1100, pack("H2xIIII", 101, 77, 0, 0, 77), (21, 23))),
            include_tid=True, profile=True))
        ready = output("query", scheduled, "--view", "scheduler.ready")
        assert "| 100 | 150 | 50 | 100 |" in ready, ready
        candidate_schedule = root / "schedule-candidate.perf.data"
        candidate_schedule.write_bytes(scheduler_fixture("<", tid=22, wakeup=1120))
        scheduler_compare = ("--metric", "scheduler.ready.ns", "--percentile", "p95",
                             "--baseline-tid", "12", "--candidate-tid", "22")
        scheduler_comparison = output("compare", scheduled, candidate_schedule, *scheduler_compare)
        assert " | TID: 12" in scheduler_comparison and " | TID: 22" in scheduler_comparison
        assert "| 50 (1/1 observed) | 30 (1/1 observed) | -20 |" in scheduler_comparison
        assert b"supply two positive scheduler TIDs" in invoke(
            "compare", scheduled, candidate_schedule, *scheduler_compare[:-2]).stderr
        assert b"require an explicit scheduler metric" in invoke(
            "compare", scheduled, candidate_schedule, "--metric", "events",
            "--baseline-tid", "12", "--candidate-tid", "22").stderr
        blocked_trace = root / "blocked.data"
        blocked_trace.write_bytes(scheduler_fixture("<", trailing_wakeup=True, callchains=True))
        blocked_args = ("--view", "scheduler.blocked", "--sort", "duration_desc")
        blocked = output("query", blocked_trace, *blocked_args)
        assert "| 250 | 400 | 150 |" in blocked and "| 0 | 100 | 100 |" in blocked, blocked
        assert "| E4 | E5 |" in blocked and "| E1 | E3 |" in blocked, blocked
        assert "Matched: 2" in blocked
        assert "Matched: 1" in output("query", blocked_trace, *blocked_args, "--from-ns", "100", "--to-ns", "101")
        assert "Matched: 0" in output("query", blocked_trace, *blocked_args, "--to-ns", "100")
        assert "Matched: 1" in output("query", blocked_trace, "--view", "scheduler.ready", "--tid", "12")
        first_blocked = output("query", blocked_trace, *blocked_args, "--limit", "1")
        blocked_cursor = re.search(r"^Next cursor: (.+)$", first_blocked, re.M)[1]
        second_blocked = output("query", blocked_trace, *blocked_args, "--limit", "1", "--cursor", blocked_cursor)
        assert "| E4 | E5 |" in first_blocked and "| E1 | E3 |" in second_blocked
        assert "Has more: false" in second_blocked
        chain = output("inspect", blocked_trace, "--id", "E1")
        assert "Switch-out callchain (leaf first)" in chain and "0xffffffff80001000, 0x4321" in chain
        assert "Switch-out callchain" not in output("inspect", blocked_trace, "--id", "E3")
        assert b"VIEW_UNAVAILABLE" in invoke("query", blocked_trace, "--view", "cpu.hotspots").stderr
        blocked_index = root / "blocked.etli"
        output("index", blocked_trace, "--out", blocked_index)
        assert output("inspect", blocked_index, "--id", "E1") == chain
        offcpu = output("query", blocked_trace, "--view", "offcpu.hotspots")
        assert "Off-CPU attributed (ns): 250 / 250 | Blocked: 100 | Ready: 150" in offcpu
        assert "| 150 | 100 | 50 | E1 | E3 | E2 |" in offcpu
        assert "| 100 | 0 | 100 | E2 | N/A | E4 |" in offcpu
        assert output("query", blocked_index, "--view", "offcpu.hotspots") == offcpu
        assert "Matched: 1" in output("query", blocked_trace, "--view", "offcpu.hotspots",
                                     "--from-ns", "150", "--to-ns", "151")
        offcpu_tree = output("query", blocked_trace, "--view", "offcpu.calltree", "--tid", "12")
        offcpu_own = output("query", blocked_trace, "--view", "offcpu.calltree", "--tid", "12", "--sort", "self_desc")
        assert "Sort: self_desc" in offcpu_own and "Self (ns)" in offcpu_own
        assert "| 1 | 0 | 0 |" in offcpu_tree and "| 2 | 1 | 1 |" in offcpu_tree
        assert "| 150 | 0 | 100 | 50 |" in offcpu_tree and "| 150 | 150 | 100 | 50 |" in offcpu_tree
        prefix_tree = output("query", blocked_trace, "--view", "offcpu.calltree", "--tid", "12", "--max-depth", "1")
        assert "Intervals with depth limited: 1" in prefix_tree and "Matched: 1" in prefix_tree
        assert "| 150 | 0 | 100 | 50 |" in prefix_tree
        timeline_blocked = ("--view", "timeline", "--metric", "scheduler.blocked.ns", "--bucket-ns", "200",
                            "--sort", "p99_desc", "--metrics", "count,sum,p99")
        blocked_buckets = output("query", blocked_index, *timeline_blocked)
        assert "| 400 | 401 | 1 | 150 | 150 | 1 | E5 |" in blocked_buckets, blocked_buckets
        assert "| 0 | 200 | 1 | 100 | 100 | 1 | E3 |" in blocked_buckets, blocked_buckets
        timeline_offcpu = ("--view", "timeline", "--metric", "scheduler.offcpu.ns", "--bucket-ns", "200",
                           "--sort", "p99_desc", "--metrics", "count,observed,sum,p99")
        offcpu_buckets = output("query", blocked_index, *timeline_offcpu)
        assert "| 0 | 200 | 1 | 1 | 150 | 150 | E2 |" in offcpu_buckets, offcpu_buckets
        assert "| 200 | 400 | 1 | 1 | 100 | 100 | E4 |" in offcpu_buckets, offcpu_buckets
        for metric, label in (("scheduler.blocked.ns", "Blocked time (ns)"),
                              ("scheduler.offcpu.ns", "Off-CPU time (ns)")):
            assert f"| {label} | 250 (2/2 observed) | 250 (2/2 observed) | 0 |" in output(
                "compare", blocked_trace, blocked_index, "--view", "overview", "--metric", metric)
        preempted = root / "preempted.data"
        for mask, printing in ((256, "(((0x7f | 0) + 1) << 1)"), (1024, "(1UL << 10)")):
            preempted.write_bytes(preemption_fixture(mask, printing))
            preempted_ready = output("query", preempted, "--view", "scheduler.ready")
            assert "| 0 | 100 | 100 | N/A |" in preempted_ready and "Runnable switch-out" in preempted_ready
            preempted_offcpu = output("query", preempted, "--view", "offcpu.hotspots")
            assert "| 100 | 0 | 100 | E1 | N/A | E2 |" in preempted_offcpu
            assert b"VIEW_UNAVAILABLE" in invoke("query", preempted, "--view", "scheduler.blocked").stderr
        preempt_index = root / "preempted.etli"
        output("index", preempted, "--out", preempt_index)
        assert output("query", preempt_index, "--view", "offcpu.hotspots") == preempted_offcpu
        for printing in ("(1 << 64)", "(0xfffffffffffffffe + 2)", "(0x100 | 0x200)", "unknown_mask"):
            preempted.write_bytes(preemption_fixture(256, printing))
            assert b"VIEW_UNAVAILABLE" in invoke("query", preempted, "--view", "scheduler.ready").stderr
        text_trace = root / "data-loc.data"
        for endian in ("<", ">"):
            text_trace.write_bytes(dynamic_text_fixture(endian))
            dynamic = output("query", text_trace, "--field", "mode", "--field", "path", "--field", "related")
            assert "| decoded | 7 | /tmp/captura-µ.txt | mount A |" in dynamic, dynamic
            assert "| partial | 7 | /tmp/captura-µ.txt | N/A |" in dynamic, dynamic
            assert dynamic.count("| partial | 7 | N/A | mount A |") == 3, dynamic
            pointer_trace = root / "pointer.perf.data"
            pointer_trace.write_bytes(pointer_fixture(endian))
            selection = ("--field", "uaddr", "--field", "compact", "--field", "array",
                         "--where", f"uaddr:eq:{0xFEDCBA9887654321}")
            addresses = output("query", pointer_trace, *selection)
            assert f"| partial | {0xFEDCBA9887654321} | {0xF1234567} | N/A |" in addresses, addresses
            pointer_index = root / ("pointer-little.etli" if endian == "<" else "pointer-big.etli")
            output("index", pointer_trace, "--out", pointer_index)
            assert output("query", pointer_index, *selection) == addresses
            futex = root / "futex.perf.data"
            futex.write_bytes(futex_fixture(endian))
            findings = output("query", futex, "--view", "findings", "--rule", "futex.wait.latency.v1")
            assert "Attempts: 7. Other returns: 1. Unknown entries or returns: 0. Unpaired: 3." in findings, findings
            assert "| 15000000 | 25 | 27 | 0xabcdef123456 | E5 | E6 |" in findings, findings
            assert "| 10000000 | 25 | 27 | 0xabcdef123456 | E1 | E2 |" in findings, findings
            scoped = output("query", futex, "--view", "findings", "--rule", "futex.wait.latency.v1",
                            "--to-ns", "15000000", "--min-samples", "1")
            assert "| 15000000 | 25 | 27 | 0xabcdef123456 | E5 | E6 |" in scoped, scoped
            timeline = ("--view", "timeline", "--metric", "futex.wait.ns", "--bucket", "60ms",
                        "--group-by", "property:uaddr", "--sort", "p99:desc",
                        "--metrics", "observed,p1,p25,p50,p75,p95,p99,max")
            futex_ranked = output("query", futex, *timeline)
            assert f"| u64:{0xABCDEF123456} | 3 | 4000000 | 4000000 | 10000000 | 15000000 | 15000000 | 15000000 | 15000000 | E5 | E6 |" in futex_ranked, futex_ranked
            narrow = output("query", futex, *timeline, "--to-ns", "15000000")
            assert f"| u64:{0xABCDEF123456} | 2 | 10000000 |" in narrow and "| E5 | E6 |" in narrow, narrow
            futex_candidate = root / "futex-candidate.perf.data"
            futex_candidate.write_bytes(futex_fixture(endian, pid=35, scale=2))
            futex_compare = ("compare", futex, futex_candidate, "--metric", "futex.wait.ns",
                             "--window", "independent", "--baseline-to", "15ms", "--candidate-to", "30ms",
                             "--percentile", "p99", "--baseline-header-pid", "25", "--candidate-header-pid", "35")
            comparison = output(*futex_compare)
            assert "Header PIDs (baseline/candidate): 25 / 35." in comparison, comparison
            assert "| futex.wait.ns p99 (ns) | 15000000 (2/2 observed) | 30000000 (2/2 observed) | 15000000 | 100%" in comparison, comparison
            assert "| E5, E6 | E5, E6 |" in comparison, comparison
            single_pid = invoke(*futex_compare[:-2])
            assert b"a positive header PID per side" in single_pid.stderr, single_pid
            futex.write_bytes(futex_fixture(endian, lost=True))
            censored = output("query", futex, "--view", "diagnose", "--header-pid", "25")
            assert "| futex.wait.latency.v1 | Missing evidence |" in censored, censored
            assert "Capture loss or unusable tracepoint identity prevents pairing." in censored, censored
            lost_comparison = output(*futex_compare)
            assert "Pairing censored." in lost_comparison, lost_comparison
            assert "| futex.wait.ns p99 (ns) | N/A (0/2 observed) | 30000000 (2/2 observed) | N/A |" in lost_comparison, lost_comparison
            futex.write_bytes(futex_fixture(endian, thread_exit=True))
            lifetime = output("query", futex, *timeline)
            assert "Unpaired: 4." in lifetime and f"| u64:{0xABCDEF123456} | 2 | 10000000 |" in lifetime, lifetime
            futex_etli = root / ("lifetime-little.etli" if endian == "<" else "lifetime-big.etli")
            output("index", futex, "--out", futex_etli)
            assert output("query", futex_etli, *timeline, "--storage", "disk") == lifetime
        futex.write_bytes(futex_fixture("<", flood=True))
        crowded = output("query", futex, "--view", "findings", "--rule", "futex.wait.latency.v1")
        assert "Attempts: 7. Other returns: 1. Unknown entries or returns: 0. Unpaired: 3." in crowded, crowded
        assert f"| 15000000 | 25 | 27 | 0xabcdef123456 | E{32_000 + 5} | E{32_000 + 6} |" in crowded, crowded
        dynamic_index = root / "data-loc.etli"
        output("index", text_trace, "--out", dynamic_index)
        selection = ("--where", 'path:eq:"/tmp/captura-µ.txt"', "--field", "related")
        filtered = output("query", dynamic_index, *selection)
        assert filtered == output("query", text_trace, *selection)
        assert "Matched: 2" in filtered and "Property filter undecidable: 3" in filtered, filtered
        notices = root / "notices.data"
        notices.write_bytes(scheduler_notices_fixture(">"))
        wakeups = output("query", notices, "--view", "scheduler.wakeups", "--header-tid", "19")
        assert "| 0 | Wakeup | 12 |" in wakeups and "| 10 | Wakeup new | 13 |" in wakeups
        assert "| 19 | 2 | 4 | E1 |" in wakeups and "| 19 | 2 | 6 | E2 |" in wakeups
        assert "Matched: 0" in output("query", notices, "--view", "scheduler.wakeups", "--tid", "19")
        migration = output("query", notices, "--view", "scheduler.migrations", "--tid", "12",
                           "--where", "dest_cpu:eq:7", "--from-ns", "20", "--to-ns", "21")
        assert "| 20 | Migrate | 12 |" in migration and "| 19 | 2 | 4 | 7 | E3 |" in migration
        assert "Matched: 1" in migration and "Identity filter unresolved: 0" in migration
        all_moves = output("query", notices, "--view", "scheduler.migrations")
        assert "| 30 | Migrate | N/A |" in all_moves and "| 19 | 2 | N/A | 7 | E4 |" in all_moves
        notices_index = root / "notices.etli"
        output("index", notices, "--out", notices_index)
        assert output("query", notices_index, "--view", "scheduler.migrations") == all_moves
        edge_args = ("--view", "scheduler.migrations", "--group-by", "tid,from_cpu,to_cpu",
                     "--metrics", "count,share", "--sort", "count:desc")
        migrations_by_edge = output("query", notices, *edge_args)
        assert "Selected scheduler tracepoints: 2" in migrations_by_edge
        assert "tid=12, from&#95;cpu=4, to&#95;cpu=7 | 1 |" in migrations_by_edge
        assert "tid=N/A, from&#95;cpu=N/A, to&#95;cpu=7 | 1 |" in migrations_by_edge
        assert output("query", notices_index, *edge_args) == migrations_by_edge
        wakeup_groups = output("query", notices_index, "--view", "scheduler.wakeups",
                               "--group-by", "tid,to_cpu", "--metrics", "count")
        assert "tid=12, to&#95;cpu=4 | 1 | E1 |" in wakeup_groups
        assert "tid=13, to&#95;cpu=6 | 1 | E2 |" in wakeup_groups
        assert b"group dimension unavailable" in invoke(
            "query", notices_index, "--view", "scheduler.wakeups", "--group-by", "from_cpu").stderr
        ready_rank = output("query", scheduled, "--view", "timeline", "--metric",
                            "scheduler.ready.ns", "--bucket-ns", "100",
                            "--sort", "p99_desc", "--limit", "1", "--tid", "12")
        assert "| 100 | 200 | 1 | 1 | 50 | 50 | 50 | 50 | 50 | E3 | E2 | E3 | E2 |" in ready_rank, ready_rank
        group_args = ("--view", "events", "--event-id", "9", "--perf-event", "1",
                      "--group-by", "event,property:prev_pid", "--limit", "1")
        grouped_switches = output("query", scheduled, *group_args)
        assert "Grouped by event, property:prev&#95;pid" in grouped_switches, grouped_switches
        assert "property:prev&#95;pid=i64:12 | 2 | E1 |" in grouped_switches, grouped_switches
        assert "Records represented on this page: 2 / 3 | Groups outside this page: 1" in grouped_switches
        cursor = re.search(r"^Next cursor: (.+)$", grouped_switches, re.M)[1]
        tail = output("query", scheduled, *group_args, "--cursor", cursor)
        assert "property:prev&#95;pid=i64:13 | 1 | E2 |" in tail and "Has more: false" in tail
        distinct_options = ("--view", "events", "--event-id", "9", "--perf-event", "1",
                            "--group-by", "event", "--distinct-by", "property:prev_pid",
                            "--metrics", "count,distinct_count,known_count,missing_count", "--sort", "distinct_count:desc")
        distinct_switches = output("query", scheduled, *distinct_options)
        assert "| 3 | 2 | 3 | 0 | E1 |" in distinct_switches, distinct_switches
        invalid_group = invoke("query", scheduled, "--group-by", "event,event")
        assert b"duplicate group dimension" in invalid_group.stderr
        assert b"group dimension unavailable" in invoke("query", scheduled, "--group-by", "device").stderr
        assert b"positive bucket width" in invoke("query", scheduled, "--group-by", "time_bucket").stderr
        temporal = output("query", scheduled, "--event-id", "9", "--group-by", "time_bucket,cpu",
                          "--bucket-ns", "100", "--sort", "time_asc")
        assert temporal.index("time&#95;bucket=0 ns") < temporal.index("time&#95;bucket=100 ns")
        temporal_desc = output("query", scheduled, "--event-id", "9", "--group-by", "time_bucket,cpu",
                               "--bucket-ns", "100", "--sort", "time_desc")
        assert temporal_desc.index("time&#95;bucket=100 ns") < temporal_desc.index("time&#95;bucket=0 ns")
        timeline_desc = output("query", scheduled, "--view", "timeline", "--metric", "events",
                               "--bucket-ns", "100", "--sort", "time_desc", "--limit", "1")
        assert re.findall(r"^\| (\d+) \|", timeline_desc, re.M) == ["200"], timeline_desc
        mixed = output("query", path, "--view", "cpu.hotspots", "--group-by", "metric", "--sort", "count_desc")
        assert "| 1 cpu-clock | 3 | 0 | N/A |" in mixed and "| 2 task-clock | 1 | 0 | N/A |" in mixed
        top_period = output("query", path, "--view", "cpu.hotspots", "--perf-event", "1",
                            "--group-by", "stack", "--coverage-by", "period",
                            "--target-coverage", "99.99")
        assert "Sort: period_desc" in top_period
        assert "Coverage (period): 9007199254740993 / 9007199254741005" in top_period
        projected_cpu_args = ("--view", "cpu.hotspots", "--perf-event", "1",
                              "--group-by", "stack", "--sort", "period_desc", "--limit", "1")
        cpu_projection = output("query", path, *projected_cpu_args, "--metrics", "samples,period")
        assert "| Group | Samples | Period sum | Evidence |" in cpu_projection
        assert "9007199254740993" in cpu_projection and "Known periods |" not in cpu_projection
        projection_cursor = re.search(r"^Next cursor: (.+)$", cpu_projection, re.M)[1]
        assert b"INVALID_CURSOR" in invoke("query", path, *projected_cpu_args, "--metrics",
                                           "period,samples", "--cursor", projection_cursor).stderr
        assert b"duplicate projected metric" in invoke(
            "query", path, *projected_cpu_args, "--metrics", "period,period").stderr
        assert "Coverage target 99.99%: reached" in top_period and "Has more: false" in top_period
        mixed_period = invoke("query", path, "--view", "cpu.hotspots", "--group-by", "metric",
                              "--coverage-by", "period", "--target-coverage", "80")
        assert b"select one perf_event" in mixed_period.stderr
        scheduled_be = root / "schedule-be.data"
        scheduled_be.write_bytes(scheduler_fixture(">"))
        assert output("query", scheduled_be, *switch_args) == switches

        big = root / "big.data"
        big.write_bytes(fixture(">"))
        assert output("query", big, *event_args) == events
        damaged = root / "damaged.data"
        damaged.write_bytes(data[:-1])
        assert b"PERF_INVALID" in invoke("query", damaged).stderr
        bad_offset = bytearray(data)
        struct.pack_into("<Q", bad_offset, 40, 2**64 - 8)
        damaged.write_bytes(bad_offset)
        assert b"PERF_INVALID" in invoke("query", damaged).stderr

        index = root / "capture.etli"
        output("index", path, "--out", index)
        archive = index.read_bytes()
        assert archive[:8] == b"ETL2MDI8"
        assert archive[8:40] == hashlib.sha256(data).digest()
        assert archive[-32:] == hashlib.sha256(archive[:-32]).digest()
        assert output("query", index, *event_args) == events
        assert output("query", path, "--index", index, *hotspot_args) == ranked
        assert output("query", index, "--storage", "disk", "--view", "cpu.calltree",
                      "--perf-event", "1") == stack
        stale_error = invoke("query", big, "--index", index).stderr
        assert b"INDEX_STALE" in stale_error and b"etl2md index SOURCE --out NEW.etli" in stale_error
        padded = root / "padded.data"
        padded_bytes = data + b"\0" * (2 * 1024 * 1024 + 17)
        padded.write_bytes(padded_bytes)
        padded_index = root / "padded.etli"
        output("index", padded, "--out", padded_index)
        assert padded_index.read_bytes()[8:40] == hashlib.sha256(padded_bytes).digest()
        assert output("query", padded, "--index", padded_index, *event_args) == events
        with padded.open("r+b") as stream:
            stream.seek(-1, 2)
            stream.write(b"\1")
        assert b"INDEX_STALE" in invoke("query", padded, "--index", padded_index, *event_args).stderr
        bulk_trace = root / "bulk.perf.data"
        bulk_trace.write_bytes(trace_fixture(
            "<", "test", (("bulk", ("value",)),),
            lambda record, pack: b"".join(record(7, timestamp, pack("H2xi", 101, timestamp))
                                          for timestamp in range(18_000))))
        bulk_index = root / "bulk.etli"
        output("index", bulk_trace, "--out", bulk_index)
        bulk_archive = bulk_index.read_bytes()
        assert len(bulk_archive) > 1024 * 1024
        bulk_args = ("--view", "events", "--limit", "2", "--storage", "disk")
        assert output("query", bulk_index, *bulk_args) == output("query", bulk_trace, *bulk_args)
        bulk_index.write_bytes(bulk_archive[:-1] + bytes([bulk_archive[-1] ^ 1]))
        assert b"INDEX_INVALID" in invoke("query", bulk_index, *bulk_args).stderr
        assert b"INDEX_EXISTS" in invoke("index", big, "--out", index).stderr
        assert index.read_bytes() == archive
        race = root / "race.etli"
        with subprocess.Popen([exe, "index", path, "--out", race],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as first, \
             subprocess.Popen([exe, "index", big, "--out", race],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as second:
            _, first_error = first.communicate(timeout=10)
            _, second_error = second.communicate(timeout=10)
            assert sorted((first.returncode, second.returncode)) == [0, 1]
            assert b"INDEX_EXISTS" in first_error + second_error
        winning_source = path if first.returncode == 0 else big
        assert output("query", winning_source, "--index", race, *event_args) == events
        assert not list(root.glob("etl2md-index-*"))
        corrupt = root / "corrupt.etli"
        corrupt.write_bytes(archive[:-1] + bytes([archive[-1] ^ 1]))
        assert b"INDEX_INVALID" in invoke("query", corrupt).stderr
        future = b"ETL2MDI9" + archive[8:-32]
        corrupt.write_bytes(future + hashlib.sha256(future).digest())
        version_error = invoke("query", corrupt).stderr
        assert b"unsupported ETLI version" in version_error and b"etl2md index SOURCE --out NEW.etli" in version_error
        unrelated = b"INVALID!" + archive[8:-32]
        corrupt.write_bytes(unrelated + hashlib.sha256(unrelated).digest())
        assert b"invalid ETLI signature" in invoke("query", corrupt).stderr
        payload = bytearray(archive[:-32])
        period = struct.pack("<Q", 2**53 + 1)
        offset = payload.index(period) + len(period)
        assert struct.unpack_from("<I", payload, offset)[0] == 1
        struct.pack_into("<I", payload, offset, 999)
        corrupt.write_bytes(payload + hashlib.sha256(payload).digest())
        assert b"perf event reference is invalid" in invoke("query", corrupt).stderr

        scheduler_index = root / "schedule.etli"
        output("index", scheduled_be, "--out", scheduler_index, "--storage", "disk")
        assert output("query", scheduler_index, *switch_args) == switches
        assert output("query", scheduler_index, "--view", "scheduler.running") == running
        assert output("query", scheduler_index, "--view", "scheduler.ready") == ready

        io_trace = root / "io.data"
        io_trace.write_bytes(file_fixture("<"))
        more_io_trace = root / "io-longer.perf.data"
        more_io_trace.write_bytes(file_fixture("<", write_bytes=80, tail=162))
        comparison = output("compare", io_trace, more_io_trace, "--metric", "file.write.bytes",
                            "--window", "independent", "--baseline-work", "1",
                            "--candidate-work", "2", "--histogram-bounds", "0,40,80")
        assert "Baseline window (ns): [0, 81)" in comparison, comparison
        assert "Candidate window (ns): [0, 243)" in comparison, comparison
        assert "| 40 | 100% | changed | 2 | 493827160.494 | 329218106.996 | -164609053.498 | 40 | 40 | 0 | 0% |" in comparison, comparison
        assert "| 0 / 1 / 0 / 0 | 0 / 0 / 1 / 0 |" in comparison, comparison
        io_overview = output("compare", io_trace, more_io_trace)
        assert "| CPU samples | N/A | N/A |" in io_overview
        assert "| File write transferred bytes | 40 (1/3 observed) | 80 (1/3 observed) |" in io_overview
        scoped_io = root / "scoped-compare.perf.data"
        scoped_io.write_bytes(file_fixture("<", fd_history=True))
        descriptor_options = ("--metric", "file.write.bytes", "--baseline-fd", "3", "--candidate-fd", "0")
        selected = output("compare", scoped_io, scoped_io, *descriptor_options,
                          "--baseline-process", "P1", "--candidate-process", "P1", "--histogram-bounds", "40")
        assert "Baseline file descriptor: 3\nCandidate file descriptor: 0\n" in selected
        assert "| File write transferred bytes | 40 (1/1 observed) | N/A (0/1 observed) | N/A |" in selected
        assert "| 1 / 0 | 0 / 0 |" in selected
        assert b"known process or thread instance" in invoke(
            "compare", scoped_io, scoped_io, *descriptor_options).stderr
        assert b"known process or thread instance" in invoke("compare", scoped_io, scoped_io, *descriptor_options,
            "--baseline-process", "P1", "--candidate-process", "P99").stderr
        io_args = ("--view", "file.io", "--sort", "duration_desc")
        file_io = output("query", io_trace, *io_args)
        fd_args = ("--view", "file.io", "--fd", "3", "--pid", "20")
        scoped_fd = output("query", io_trace, *fd_args)
        assert "Selected file operations: 2" in scoped_fd and "File filter undecidable: 1" in scoped_fd
        fd_groups = output("query", io_trace, "--view", "file.io", "--group-by", "fd")
        for key, count in (("3", 2), ("4", 1), ("0", 1), ("N/A", 1)):
            assert f"| {key} | {count} |" in fd_groups, fd_groups
        fd_page = output("query", io_trace, *fd_args, "--limit", "1")
        fd_cursor = re.search(r"^Next cursor: (.+)$", fd_page, re.M)[1]
        assert b"CURSOR" in invoke("query", io_trace, "--view", "file.io", "--fd", "4",
                                   "--pid", "20", "--cursor", fd_cursor).stderr
        zero_fd = output("query", io_trace, "--view", "file.io", "--fd", "0")
        assert "Selected file operations: 1" in zero_fd and "| 60 | Write |" in zero_fd
        writes = (*io_args, "--operation", "write")
        failed_write = output("query", io_trace, *writes, "--file-status", "failed")
        assert "Selected file operations: 1" in failed_write and "| E3 | E4 |" in failed_write
        assert "Status filter undecidable: 1" in failed_write
        unknown_write = output("query", io_trace, *writes, "--file-status", "unknown")
        assert "Selected file operations: 1" in unknown_write and "| 60 | Write |" in unknown_write
        assert "Status filter undecidable: 0" in unknown_write
        assert "Selected file operations: 2" in output("query", io_trace, "--view", "file.io",
                                                      "--file-status", "unknown")
        assert b"CURSOR" in invoke("query", io_trace, *fd_args, "--file-status", "success",
                                  "--cursor", fd_cursor).stderr
        assert b"INVALID_FILTER" in invoke("query", io_trace, "--file-status", "failed").stderr
        assert b"INVALID_FILTER" in invoke("query", io_trace, *writes, "--file-status", "maybe").stderr
        assert b"INVALID_FILTER" in invoke("compare", io_trace, io_trace, "--file-status", "failed").stderr
        assert b"fd requires perf file.io" in invoke("query", io_trace, "--fd", "3").stderr
        assert b"fd requires perf file.io" in invoke("query", io_trace, "--view", "file.io",
                                                     "--fd", "2147483648").stderr
        positioned = root / "positioned.perf.data"
        positioned.write_bytes(positioned_io_fixture())
        vector_catalog = output("describe", positioned, "--view", "file.io")
        assert re.findall(r"^- (\d+) .* \| file.io entry$", vector_catalog, re.M) == ["1", "3", "5", "7"]
        vectors = output("query", positioned, "--view", "file.io")
        assert "Paired completions: 4 | Known transfers: 3 | Observed failures: 1" in vectors, vectors
        assert "Exits without a verified entry: 1" in vectors, vectors
        assert "N/A / N/A | Observed transferred bytes (read/write): 40 / 60" in vectors, vectors
        assert "| 40 | Read | N/A | 0 | 50 | 10 | 0 |" in vectors, vectors
        v2 = output("query", positioned, "--view", "file.io", "--perf-event", "7")
        assert "Paired completions: 1 | Known transfers: 0 | Observed failures: 1" in v2, v2
        assert "| 60 | Write | N/A | N/A | 70 | 10 | 9 |" in v2, v2
        assert "| 80 | Write | N/A | N/A | N/A | N/A | N/A |" in v2, v2
        assert b"requires a supported syscall entry" in invoke(
            "query", positioned, "--view", "file.io", "--perf-event", "8").stderr
        large_args = ("--view", "file.io", "--limit", "2")
        narrow_args = ("--from-ns", "1280", "--to-ns", "2560")
        for endian in ("<", ">"):
            large = root / f"large-{ord(endian)}.perf.data"
            large.write_bytes(large_file_requests(endian))
            all_large = output("query", large, *large_args)
            assert "Requested bytes for known counts (read/write): 0 / Overflow" in all_large
            assert "| 0 | Write | 18446744073709551605 |" in all_large
            narrow = output("query", large, *large_args, *narrow_args)
            assert "(read/write): N/A / 18446744073709551610" in narrow, narrow
            assert "| 1280 | Write | 18446744073709551610 |" in narrow
            scanned = output("query", large, *large_args, *narrow_args, "--operation", "write")
            assert "(read/write): N/A / 18446744073709551610" in scanned, scanned
            sample_large = output("query", large, *large_args, "--from-ns", "2560", "--to-ns", "3840")
            assert "(read/write): N/A / 5368709120" in sample_large, sample_large
        io_rank_args = ("--view", "file.io", "--operation", "write", "--sort", "bytes_desc",
                        "--limit", "128", "--max-bytes", "32768")
        cursor = ()
        for _ in range(3):
            page = output("query", large, *io_rank_args, *cursor)
            next_cursor = re.search(r"^Next cursor: (.+)$", page, re.M)
            cursor = ("--cursor", next_cursor[1]) if next_cursor else ()
        assert not cursor and "Matched: 384 | Returned: 128" in page, page
        assert [int(value) for value in re.findall(r"^\| (\d+) \| Write \|", page, re.M)] == list(range(2560, 3840, 10))
        assert "Paired completions: 3" in file_io and "Observed failures: 1" in file_io, file_io
        assert "Exits without a verified entry: 3" in file_io, file_io
        assert "200 / 151 | Observed transferred bytes (read/write): N/A / 40" in file_io, file_io
        assert "| 2 | Write | 50 | N/A | 20 | 18 | 5 |" in file_io, file_io
        assert "| 0 | Write | 100 | 40 | 10 | 10 | 0 |" in file_io, file_io
        assert "| 30 | Sync | N/A | N/A | 35 | 5 | 0 |" in file_io, file_io
        assert "| 60 | Write | 1 | N/A | N/A | N/A | N/A |" in file_io, file_io
        write_timeline = output("query", io_trace, "--view", "timeline",
                                "--metric", "file.write.bytes", "--bucket-ns", "10",
                                "--sort", "failures:desc,above_threshold:desc",
                                "--threshold", "39", "--limit", "1")
        assert "| Known status | Failures | Above 39 |" in write_timeline, write_timeline
        assert "| 0 | 10 | 2 | 1 | 40 | 40 | 40 | 40 | 4000000000 | 2 | 1 | 1 |" in write_timeline
        latency_fields = ["count", "observed", "p50", "p99", "known_status", "failures"]
        latency_args = ("--view", "timeline", "--bucket-ns", "10",
                        "--metrics", ",".join(latency_fields), "--sort", "p99:desc",
                        "--limit", "8")
        write_latency_args = (*latency_args, "--metric", "file.write.ns", "--perf-event", "1")
        write_latency = output("query", io_trace, *write_latency_args)
        assert "| 0 | 10 | 2 | 2 | 10 | 18 | 2 | 1 | E3 | E4 |" in write_latency, write_latency
        assert "| 60 | 70 | 1 | 0 | N/A | N/A | 0 | N/A | N/A | E10 |" in write_latency, write_latency
        assert "| p99 (ns) | Known status | Failures | Request evidence | Evidence |" in write_latency
        dispersion_args = ("--view", "timeline", "--metric", "file.write.ns", "--bucket-ns", "10",
                           "--perf-event", "1", "--metrics", "mean,variance,stddev", "--sort", "stddev:desc")
        write_dispersion = output("query", io_trace, *dispersion_args)
        assert "| mean (ns) | Variance (ns²) | Stddev (ns) | Observed |" in write_dispersion
        assert "| 0 | 10 | 14 | 16 | 4 | 2 |" in write_dispersion
        assert "| 60 | 70 | N/A | N/A | N/A | 0 |" in write_dispersion
        assert b"sort field unavailable" in invoke(
            "query", io_trace, "--view", "timeline", "--metric", "events", "--sort", "variance:desc").stderr
        sync_latency = output("query", io_trace, *latency_args, "--metric", "file.sync.ns", "--fd", "3")
        assert "| 30 | 40 | 1 | 1 | 5 | 5 | 1 | 0 | E5 | E6 |" in sync_latency, sync_latency
        assert b"sort field unavailable" in invoke(
            "query", io_trace, *write_latency_args, "--sort", "rate:desc").stderr
        total_latency = output("compare", io_trace, io_trace, "--metric", "file.write.ns",
                               "--from-ns", "0", "--to-ns", "10")
        assert "| Sum of file write latencies (ns) | 28 (2/2 observed) | 28 (2/2 observed) | 0 |" in total_latency, total_latency
        grouped_timeline_args = ("--view", "timeline", "--metric", "file.write.bytes",
                                 "--bucket-ns", "10", "--sort", "failures:desc",
                                 "--group-by", "status", "--limit", "1")
        grouped_timeline = output("query", io_trace, *grouped_timeline_args)
        assert "| 0 | 10 | failed | 1 | 0 | N/A | N/A | N/A | N/A | N/A | 1 | 1 |" in grouped_timeline
        grouped_cursor = re.search(r"^Next cursor: (.+)$", grouped_timeline, re.M)[1]
        grouped_tail = output("query", io_trace, *grouped_timeline_args, "--cursor", grouped_cursor)
        assert "| 0 | 10 | success | 1 | 1 | 40 |" in grouped_tail
        assert b"CURSOR" in invoke(
            "query", io_trace, *grouped_timeline_args, "--group-by", "cpu",
            "--cursor", grouped_cursor).stderr
        assert b"does not support coverage" in invoke(
            "query", io_trace, *grouped_timeline_args, "--target-coverage", "80").stderr
        projected_timeline = output("query", io_trace, "--view", "timeline", "--metric",
                                   "file.write.bytes", "--bucket-ns", "10",
                                   "--metrics", "p99,observed,failures,above_threshold",
                                   "--threshold", "39", "--limit", "1")
        assert "| Start (ns) | End (ns) | p99 (bytes) | Observed | Failures | Above 39 (bytes) | Evidence |" in projected_timeline
        assert "| 0 | 10 | 40 | 1 | 1 | 1 | E2 |" in projected_timeline, projected_timeline
        scoped_timeline_args = ("--view", "timeline", "--metric", "file.write.bytes",
                                "--bucket-ns", "10", "--from-ns", "0", "--to-ns", "10",
                                "--metrics", "count,observed,sum,failures", "--limit", "1")
        filtered_timeline = output("query", io_trace, *scoped_timeline_args,
                                   "--perf-event", "1", "--fd", "3")
        assert "| 0 | 10 | 1 | 1 | 40 | 0 |" in filtered_timeline, filtered_timeline
        failed_timeline = output("query", io_trace, *scoped_timeline_args, "--fd", "4")
        assert "| 0 | 10 | 1 | 0 | N/A | 1 |" in failed_timeline, failed_timeline
        file_quantiles = ["known_durations", "p1", "p25", "p50", "p75", "p95", "p99"]
        quantile_report = output("query", io_trace, "--view", "file.io", "--group-by", "thread",
                                 "--metrics", ",".join(file_quantiles), "--sort", "p75:desc")
        assert "| N/A | 3 | 5 | 5 | 10 | 18 | 18 | 18 | E4 |" in quantile_report, quantile_report
        no_quantiles = output("query", io_trace, "--view", "file.io", "--group-by", "thread",
                              "--from-ns", "59", "--metrics", "known_durations,p1,p25,p75")
        assert "| N/A | 0 | N/A | N/A | N/A |" in no_quantiles, no_quantiles
        implicit_file_quantiles = output("query", io_trace, "--view", "file.io", "--group-by", "thread",
                                         "--metrics", "count,p99")
        assert "| Records | p99 (ns) | Known durations | Evidence |" in implicit_file_quantiles
        assert "| N/A | 5 | 18 | 3 | E4 |" in implicit_file_quantiles, implicit_file_quantiles
        implicit_timeline_quantiles = output(
            "query", io_trace, "--view", "timeline", "--metric", "file.write.bytes",
            "--bucket-ns", "10", "--from-ns", "60", "--to-ns", "70", "--metrics", "p99")
        assert "| p99 (bytes) | Observed | Evidence |" in implicit_timeline_quantiles
        assert "| 60 | 70 | N/A | 0 |" in implicit_timeline_quantiles
        rate_args = ("--view", "timeline", "--metric", "file.write.bytes", "--bucket-ns", "10",
                     "--from-ns", "0", "--to-ns", "8", "--metrics", "rate")
        implicit_rate = output("query", io_trace, *rate_args)
        assert "| Rate (bytes/s) | sum (bytes) | Observed | Evidence |" in implicit_rate
        assert "| 0 | 8 | 5000000000 | 40 | 1 |" in implicit_rate, implicit_rate
        assert b"requires a supported syscall entry" in invoke(
            "query", io_trace, *scoped_timeline_args, "--perf-event", "2").stderr
        assert b"fd requires perf file.io" in invoke(
            "query", io_trace, "--view", "timeline", "--metric", "events", "--fd", "3").stderr
        assert b"above_threshold requires a timeline threshold" in invoke(
            "query", io_trace, "--view", "timeline", "--metric", "file.write.bytes",
            "--sort", "above_threshold:desc").stderr
        threshold_args = ("--view", "timeline", "--metric", "file.write.bytes", "--bucket-ns", "10",
                          "--sort", "at_or_above_threshold:desc", "--threshold", "40")
        thresholds = output("query", io_trace, *threshold_args,
                            "--metrics", "above_threshold,at_or_above_threshold")
        assert "| Above 40 (bytes) | At least 40 (bytes) | Observed |" in thresholds
        assert "| 0 | 10 | 0 | 1 | 1 | E2 |" in thresholds
        assert "| 10 | 20 | 0 | 0 | 0 | N/A |" in thresholds
        assert "| 60 | 70 | N/A | N/A | 0 |" in thresholds
        assert "| At least 40 |" in output("query", io_trace, *threshold_args)
        assert b"at_or_above_threshold requires a timeline threshold" in invoke(
            "query", io_trace, "--view", "timeline", "--metric", "file.write.bytes",
            "--metrics", "at_or_above_threshold").stderr
        file_burst = output("query", io_trace, "--view", "findings", "--rule",
                            "file.write.rate.v1", "--min-samples", "1", "--bucket-ns", "10")
        assert "| 0 | 10 | 1 | 40 | 4000000000 | E1 | E2 |" in file_burst
        diagnosis = output("query", io_trace, "--view", "diagnose")
        assert "| file.write.rate.v1 | Insufficient observations |" in diagnosis
        assert "| usb.transfer.latency.v1 | Missing evidence |" in diagnosis
        assert "| file.sync.latency.v1 | Threshold not met | 10000000 ns | 1 | 1 | 0 |" in diagnosis
        sync_only = output("query", io_trace, *io_args, "--operation", "sync")
        assert "Selected file operations: 1" in sync_only and "| 30 | Sync |" in sync_only, sync_only
        sync_rule = ("--view", "findings", "--rule", "file.sync.latency.v1")
        slow_sync = output("query", io_trace, *sync_rule, "--threshold", "5",
                           "--from-ns", "30", "--to-ns", "31", "--fd", "3")
        assert "| 30 | Sync | N/A | N/A | 35 | 5 |" in slow_sync and "| E5 | E6 |" in slow_sync
        assert "Matched: 0" in output("query", io_trace, *sync_rule, "--threshold", "6")
        assert "Matched: 0" in output("query", io_trace, *sync_rule, "--threshold", "5", "--to-ns", "30")
        assert "Matched: 0" in output("query", io_trace, *sync_rule, "--threshold", "5", "--min-samples", "2")
        assert "Matched: 0" in output("query", io_trace, *sync_rule, "--threshold", "5", "--fd", "4")
        assert "Matched: 1" in output("query", io_trace, *sync_rule, "--threshold", "5", "--file-status", "success")
        assert "Matched: 0" in output("query", io_trace, *sync_rule, "--threshold", "5", "--file-status", "failed")
        grouped = output("query", io_trace, *io_args, "--group-by", "thread")
        assert "| N/A | 5 | 3 | 1 | 1 | 40 | 3 |" in grouped, grouped
        stats_args = (*io_args, "--group-by", "thread", "--duration-stats", "true")
        duration_stats = output("query", io_trace, *stats_args)
        assert "population variance" in duration_stats
        assert "| 2 | 33 | 5 | 11 | 28.667 | 5.354 | 18 | 18 | E6 | E4 | E4 |" in duration_stats, duration_stats
        missing = output("query", io_trace, *stats_args, "--from-ns", "59")
        assert "| 1 | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A |" in missing
        status_groups = output("query", io_trace, "--view", "file.io", "--group-by",
                               "operation,status", "--sort", "p99_desc")
        assert "| operation=write, status=failed | 1 | 1 | 1 | 0 | N/A | 1 | 18 | 18 | 18 | 18 | E4 | E4 |" in status_groups
        share_projection = output("query", io_trace, "--view", "file.io", "--group-by",
                                  "operation,status", "--metrics", "bytes,share",
                                  "--coverage-by", "bytes")
        assert "| operation=write, status=failed | N/A | N/A | E4 |" in share_projection
        assert "| operation=write, status=success | 40 | 100 | E2 |" in share_projection
        multi_args = ("--view", "file.io", "--group-by", "operation,status",
                      "--sort", "p999:asc,count:desc")
        ordered = output("query", io_trace, *multi_args)
        assert "Sort: p999:asc, count:desc" in ordered
        assert "population variance" in ordered
        labels = re.findall(r"^\| (operation=.*?) \|", ordered, re.M)
        assert labels == ["operation=sync, status=success", "operation=write, status=success",
                          "operation=write, status=failed", "operation=read, status=N/A",
                          "operation=write, status=N/A"], ordered
        first = output("query", io_trace, *multi_args, "--limit", "1")
        multi_cursor = re.search(r"^Next cursor: (.+)$", first, re.M)[1]
        assert b"CURSOR" in invoke("query", io_trace, "--view", "file.io", "--group-by",
                                   "operation,status", "--sort", "count:desc,p999:asc",
                                   "--cursor", multi_cursor).stderr
        assert b"duplicate sort field" in invoke(
            "query", io_trace, *multi_args, "--sort", "max:asc,duration:desc").stderr
        assert b"sort keys require group_by" in invoke(
            "query", io_trace, "--view", "file.io", "--sort", "count:desc").stderr
        tied_bytes = output("query", io_trace, "--view", "file.io", "--group-by",
                            "operation,status", "--sort", "bytes:desc,count:desc",
                            "--coverage-by", "bytes", "--target-coverage", "100")
        assert "Coverage (bytes): 40 / 40" in tied_bytes and "Returned: 1" in tied_bytes
        by_bytes = output("query", io_trace, "--view", "file.io", "--group-by", "operation,status",
                          "--coverage-by", "bytes", "--target-coverage", "100")
        assert "Coverage (bytes): 40 / 40" in by_bytes
        assert "Known values: 1 | Unknown values: 4" in by_bytes and "Returned: 1" in by_bytes
        no_weight = output("query", io_trace, "--view", "file.io", "--operation", "sync",
                           "--group-by", "operation", "--coverage-by", "bytes",
                           "--target-coverage", "100")
        assert "no positive measured total" in no_weight and "Returned: 0" in no_weight
        io_be = root / "io-be.data"
        io_be.write_bytes(file_fixture(">"))
        io_index = root / "io.etli"
        output("index", io_be, "--out", io_index)
        assert output("query", io_index, *io_args) == file_io
        fd_history = root / "fd-history.perf.data"
        fd_history.write_bytes(file_fixture(">", fd_history=True))
        fd_history_index = fd_history.with_suffix(".etli")
        output("index", fd_history, "--out", fd_history_index)
        lost_io = root / "io-lost.data"
        lost_io.write_bytes(file_fixture("<", lost=True))
        censored = output("query", lost_io, *io_args)
        assert "Paired completions: 0" in censored and "Pairing withheld" in censored, censored

        block_trace = root / "block.data"
        block_trace.write_bytes(block_fixture("<"))
        disk = output("query", block_trace, "--view", "disk.io", "--sort", "bytes_desc")
        assert "disk event candidates: 5 | Undecoded or unusable: 1" in disk, disk
        assert "Paired starts in selection: 0 | Read bytes: 4096 | Written bytes: 8192" in disk, disk
        assert "Known transfers: 2 | Known status: 4 | Failed completions: 1" in disk, disk
        assert "| 2 | Write | 8:48 | 8192 | 0 | N/A | 2 | E3 |" in disk, disk
        assert "| 1 | Write | 8:48 | N/A | -5 | N/A | 2 | E2 |" in disk, disk
        disk_groups = output("query", block_trace, "--view", "disk.io", "--sort", "bytes_desc",
                             "--group-by", "device,operation")
        assert "| device=8:48, operation=write | 2 | 2 | 1 | 1 | 8192 |" in disk_groups
        assert b"duration_stats requires grouped I/O" in invoke(
            "query", block_trace, "--view", "disk.io", "--group-by", "device",
            "--duration-stats", "true").stderr
        timeline_catalog = output("describe", block_trace, "--view", "timeline")
        assert "disk.write.bytes (" in timeline_catalog and "disk.write.ns (" not in timeline_catalog
        assert b"VIEW_UNAVAILABLE" in invoke(
            "query", block_trace, "--view", "timeline", "--metric", "disk.write.ns").stderr
        disk_comparison = output("compare", block_trace, block_trace, "--metric", "disk.write.bytes",
                                 "--histogram-bounds", "0,8192")
        assert "| Disk write bytes | 8192 (1/2 observed) | 8192 (1/2 observed) | 0 |" in disk_comparison
        assert "| 0 / 1 / 0 | 0 / 1 / 0 |" in disk_comparison
        failed_disk = output("query", block_trace, "--view", "disk.io", "--disk-operation", "write",
                             "--disk-status", "failed")
        assert "Selected disk completions: 1" in failed_disk and "| -5 |" in failed_disk
        successful_disk_comparison = output("compare", block_trace, block_trace, "--metric",
                                            "disk.write.bytes", "--disk-status", "success")
        assert "| Disk write bytes | 8192 (1/1 observed) | 8192 (1/1 observed) | 0 |" in successful_disk_comparison
        block_index = root / "block.etli"
        output("index", block_trace, "--out", block_index)
        assert output("query", block_index, "--view", "disk.io", "--sort", "bytes_desc") == disk
        two_devices = root / "two-devices.perf.data"
        two_devices.write_bytes(block_fixture(">", second_device=True))
        first_device, second_device = (8 << 20) + 48, (8 << 20) + 64
        disk_device_args = ("--baseline-disk-device", str(first_device),
                            "--candidate-disk-device", str(second_device))
        comparison_args = (*disk_device_args, "--metric", "disk.write.bytes", "--disk-status", "success")
        scoped_disks = output("compare", two_devices, two_devices, *comparison_args)
        assert f"Baseline disk device: {first_device} | Candidate disk device: {second_device}" in scoped_disks
        assert "| Disk write bytes | 8192 (1/1 observed) | 4096 (1/1 observed) | -4096 |" in scoped_disks
        for invalid in (disk_device_args, (*disk_device_args, "--metric", "file.write.bytes"),
                        (*disk_device_args[:2], "--metric", "disk.write.bytes")):
            assert b"INVALID_FILTER" in invoke("compare", two_devices, two_devices, *invalid).stderr

        with subprocess.Popen([exe, "mcp", "--stdio", "--input-root", root,
                               "--output-root", artifacts], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as server:
            request_id = 0

            def request(method, params, notify=False):
                nonlocal request_id
                msg = dict(jsonrpc="2.0", method=method, params=params)
                if not notify:
                    request_id += 1
                    msg["id"] = request_id
                server.stdin.write(json.dumps(msg).encode() + b"\n")
                server.stdin.flush()
                if not notify:
                    response = json.loads(server.stdout.readline())
                    assert response["id"] == request_id and "error" not in response, response
                    return response["result"]

            def tool_result(name, **arguments):
                result = request("tools/call", dict(name=name, arguments=arguments))
                assert not result["isError"], result
                return result

            def tool(name, **arguments):
                return tool_result(name, **arguments)["content"][0]["text"]

            def run_starter(capture, source, metric, **selection):
                result = tool_result("describe", capture=capture, view="timeline", metric=metric, **selection)
                info = result["structuredContent"]
                assert info["available"] and info["metric"] == metric
                description = result["content"][0]["text"]
                assert (artifacts / info["artifact"]).read_bytes() == description.encode()
                cli_selection = ("--perf-event", str(selection["perf_event"])) if selection else ()
                cli_description = output("describe", source, "--view", "timeline", "--metric", metric,
                                         *cli_selection)
                assert re.sub(r"^Artifact: .+\n", "", description, flags=re.M) == cli_description
                command = re.search(r"^Example: etl2md query CAPTURE (.+)$", cli_description, re.M)[1]
                [action] = info["followups"]
                assert action["tool"] == "query" and action["arguments"]["capture"] == capture
                rendered = tool(action["tool"], **action["arguments"])
                normalize = lambda page: re.sub(r"^(Artifact|Next cursor): .+\n", "", page, flags=re.M)
                assert normalize(rendered) == normalize(output("query", source, *command.split()))
                return action["arguments"]

            try:
                request("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                           clientInfo=dict(name="perf-test", version="1")))
                request("notifications/initialized", {}, notify=True)
                occupancy = tool_result("open_capture", path=occupancy_trace.name)["structuredContent"]["capture"]
                starter = tool_result("describe", capture=occupancy, view="timeline",
                                      metric="scheduler.running.ns")["structuredContent"]
                [step] = starter["followups"]
                parameters = step["arguments"]
                assert parameters["group_by"] == ["cpu"] and parameters["sort"][0]["field"] == "busy_percent"
                parameters.update(options=parameters["options"] | {"bucket_ns": "100"},
                                  filter={"to_ns": "300"}, metrics=["busy_percent"], include_rows=True)
                view = tool_result(step["tool"], **parameters)["structuredContent"]
                assert [item["metrics"] for item in view["rows"]] == [
                    {"busy_percent": 75, "coverage_percent": 75},
                    {"busy_percent": 50, "coverage_percent": 50},
                    {"busy_percent": 25, "coverage_percent": 100}], view
                [detail] = [step["arguments"] for step in view["followups"]
                            if step["arguments"].get("view") == "scheduler.running"]
                assert detail["filter"] == {"cpu": 2, "from_ns": "200", "to_ns": "300"}, detail
                assert "| 225 | 300 | 75 | 2 | 77 |" in tool("query", **detail)
                [rank_threads] = [step["arguments"] for step in view["followups"]
                                  if step["arguments"].get("options", {}).get("metric") == "scheduler.busy.ns"]
                assert rank_threads["filter"] == detail["filter"] and rank_threads["group_by"] == ["tid"], rank_threads
                ranked_threads = tool_result("query", **rank_threads)["structuredContent"]
                assert len(ranked_threads["rows"]) == 1, ranked_threads
                [leader] = ranked_threads["rows"]
                assert (leader["tid"], leader["metrics"]["sum"], leader["switch_in_evidence"], leader["evidence"]) == (
                    77, "75", "E4", "E5"), leader
                assert all(step["arguments"].get("view") != "cpu.hotspots" for step in ranked_threads["followups"])
                [thread_detail] = [step["arguments"] for step in ranked_threads["followups"]
                                   if step["arguments"].get("view") == "scheduler.running"]
                assert thread_detail["filter"] == detail["filter"] | {"tid": 77}, thread_detail
                tool("close_capture", capture=occupancy)
                source = tool_result("open_capture", path=scoped_samples.name)["structuredContent"]["capture"]
                ranking = tool_result(
                    "query", capture=source, view="timeline", options={"metric":"scheduler.busy.ns", "bucket_ns":"100"},
                    group_by=["tid"], metrics=["sum"], sort=[{"field":"sum", "order":"desc"}])["structuredContent"]
                [sample_action] = [step["arguments"] for step in ranking["followups"]
                                   if step["arguments"].get("view") == "cpu.hotspots"]
                assert sample_action["filter"] == {"cpu": 2, "from_ns": "1", "to_ns": "100",
                                                   "header_pid": 21, "sample_tid": 23, "perf_event": 2}, sample_action
                hotspots = tool("query", **sample_action)
                assert "Selected decoded CPU samples: 1" in hotspots and "| 23 | 0x2000 | 1 |" in hotspots, hotspots
                tool("close_capture", capture=source)
                futex.write_bytes(futex_fixture("<"))
                futex_candidate.write_bytes(futex_fixture("<", pid=35, scale=2, scheduler=True))
                futex_index = root / "futex.etli"
                output("index", futex_candidate, "--out", futex_index)
                left = tool_result("open_capture", path=futex.name)["structuredContent"]["capture"]
                right = tool_result("open_capture", path=futex_index.name)["structuredContent"]["capture"]
                waits = tool_result(
                    "compare", baseline=left, candidate=right, view="overview", metric="futex.wait.ns", percentile="p99",
                    baseline_header_pid=25, candidate_header_pid=35, window="independent",
                    baseline_to_ns="15000000", candidate_to_ns="30000000", include_rows=True)["structuredContent"]
                assert waits["baseline"]["header_pid"] == 25 and waits["candidate"]["header_pid"] == 35, waits
                [row] = waits["rows"]
                assert (row["unit"], row["delta"], row["delta_percent"], row["ratio"]) == ("ns", "15000000", 100, 2), row
                for key in ("baseline", "candidate"):
                    side = row[key]
                    assert side["observed"] == side["records"] == "2", row
                    assert side["futex_coverage"]["successful_pairs"] == side["futex_coverage"]["attempts"] == "2", row
                inspections = [step["arguments"] for step in waits["followups"] if step["tool"] == "inspect"]
                assert [(args["capture"], args["id"]) for args in inspections] == [
                    (left, "E5"), (left, "E6"), (right, "E5"), (right, "E9")], inspections
                for args in inspections:
                    assert args["id"] in tool("inspect", **args)
                [scheduler] = [step["arguments"] for step in waits["followups"] if step["tool"] == "query"]
                assert scheduler["capture"] == right and scheduler["view"] == "scheduler.blocked", scheduler
                assert scheduler["filter"]["tid"] == 350, scheduler
                blocked = tool_result("query", **scheduler)["structuredContent"]
                assert blocked["matched_count"] == 1, blocked
                [switch] = [step["arguments"] for step in blocked["followups"] if step["arguments"].get("id") == "E6"]
                event = tool_result("inspect", **switch, include_event=True)["structuredContent"]["event"]
                assert event["switch_out_callchain"]["frames"] == [str(0x4321)], event
                tool("close_capture", capture=left)
                tool("close_capture", capture=right)
                opened = tool("open_capture", path=path.name)
                handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                calltree = tool_result("describe", capture=handle, view="cpu.calltree")["structuredContent"]
                assert {"period_desc", "self_period_desc", "inclusive_desc", "self_desc"} <= set(calltree["sort"])
                perf_tree = tool_result("query", capture=handle, view="cpu.calltree",
                                        filter={"perf_event": 1}, sort="period_desc")
                assert re.sub(r"^Artifact: .+\n", "", perf_tree["content"][0]["text"], flags=re.M) == weighted_tree
                assert any(step["arguments"].get("id") == "E2"
                           for step in perf_tree["structuredContent"]["followups"])
                metric_catalog = tool_result("describe", capture=handle, view="perf.metrics")["structuredContent"]
                assert metric_catalog["perf_event_count"] == 2 and "perf_events" not in metric_catalog
                [catalog_action] = metric_catalog["followups"]
                catalog_args = dict(catalog_action["arguments"], limit=1, include_rows=True, max_bytes=1024)
                first_page = tool_result("query", **catalog_args)
                first = first_page["structuredContent"]
                assert first["matched_count"] == 2 and first["rows"][0]["perf_event"] == 1
                assert "next_cursor" in first
                second_page = tool_result("query", **catalog_args, cursor=first["next_cursor"])
                second = second_page["structuredContent"]
                assert not second["has_more"] and second["rows"][0]["perf_event"] == 2
                assert len(second_page["content"][0]["text"].encode()) <= 1024
                [action] = second["followups"]
                assert action["arguments"] == {"capture": handle, "view": "cpu.hotspots", "perf_event": 2}
                matched = tool("query", capture=handle, view="perf.metrics", filter={"text": "task-clock"})
                assert re.sub(r"^Artifact: .+\n", "", matched, flags=re.M) == output(
                    "query", path, "--view", "perf.metrics", "--text", "task-clock")
                invalid = request("tools/call", dict(name="query", arguments=dict(
                    catalog_args, cursor=first["next_cursor"], filter={"text": "task-clock"})))
                assert invalid["isError"] and "CURSOR" in invalid["content"][0]["text"]
                invalid = request("tools/call", dict(name="query", arguments=dict(catalog_args, max_bytes=96)))
                assert invalid["isError"] and "BUDGET_EXCEEDED" in invalid["content"][0]["text"]
                hotspot = tool_result("describe", capture=handle, view="cpu.hotspots", perf_event=2)
                [action] = hotspot["structuredContent"]["followups"]
                assert action == {"tool": "query", "arguments": {"capture": handle, "view": "cpu.hotspots",
                                  "limit": 5, "filter": {"perf_event": 2}, "sort": "period_desc"}}
                assert "Period sum: 100" in tool(action["tool"], **action["arguments"])
                assert re.sub(r"^Artifact: .+\n", "", hotspot["content"][0]["text"], flags=re.M) == output(
                    "describe", path, "--view", "cpu.hotspots", "--perf-event", "2")
                chosen = run_starter(handle, path, "cpu.samples", perf_event=2)
                assert chosen["filter"] == {"perf_event": 2}
                cpu_rule = "cpu.hotspot.share.v1"
                for selection, event in (({}, 1), ({"perf_event": 2}, 2)):
                    described = tool_result("describe", capture=handle, view="findings", rule=cpu_rule, **selection)
                    [action] = described["structuredContent"]["followups"]
                    assert action["arguments"]["filter"] == {"perf_event": event}
                    assert tool_result(action["tool"], **action["arguments"])["structuredContent"]["returned_count"] <= 5
                for arguments in (dict(view="timeline", metric="cpu.samples", perf_event=3),
                                  dict(view="timeline", metric="events", perf_event=1),
                                  dict(view="timeline", perf_event=1)):
                    rejected = request("tools/call", dict(name="describe", arguments=dict(
                        capture=handle, **arguments)))
                    assert rejected["isError"] and "perf" in rejected["content"][0]["text"]
                counter_open = tool("open_capture", path=counter_index.name)
                counter_handle = re.search(r"^Capture: (C\d+)$", counter_open, re.M)[1]
                counter_page = tool("query", capture=counter_handle, view="events", filter={"event_id":9},
                                    fields=list(counter_fields[1::2]))
                assert re.sub(r"^Artifact: .+\n", "", counter_page, flags=re.M) == trace_markdown
                tool("close_capture", capture=counter_handle)
                read_open = tool("open_capture", path=read_index.name)
                read_handle = re.search(r"^Capture: (C\d+)$", read_open, re.M)[1]
                read_page = tool("query", capture=read_handle, view="events", filter={"event_id":8},
                                 fields=list(read_fields[1::2]))
                assert re.sub(r"^Artifact: .+\n", "", read_page, flags=re.M) == read_md
                tool("close_capture", capture=read_handle)
                stat_open = tool("open_capture", path=stat_index.name)
                stat_handle = re.search(r"^Capture: (C\d+)$", stat_open, re.M)[1]
                invalid_hotspot = request("tools/call", dict(name="describe", arguments=dict(
                    capture=stat_handle, view="cpu.hotspots", perf_event=1)))
                assert invalid_hotspot["isError"] and "no decoded CPU samples" in invalid_hotspot["content"][0]["text"]
                stat_page = tool("query", capture=stat_handle, view="events", filter={"event_id":76},
                                 fields=list(stat_fields[1::2]))
                assert re.sub(r"^Artifact: .+\n", "", stat_page, flags=re.M) == stat_report
                tool("close_capture", capture=stat_handle)
                delta_open = tool("open_capture", path=delta_index.name)
                delta_handle = re.search(r"^Capture: (C\d+)$", delta_open, re.M)[1]
                delta_page = tool("query", capture=delta_handle, view="events",
                                  filter={"event_id":76,"where":[{"field":"perf.stat.delta","op":"exists"}]},
                                  fields=list(delta_fields[1::2]))
                assert re.sub(r"^Artifact: .+\n", "", delta_page, flags=re.M) == delta_filtered
                delta_catalog = tool_result("describe", capture=delta_handle, view="timeline")["structuredContent"]
                assert delta_catalog["timeline_required_filters"] == {"perf.stat.delta": ["perf_event"]}
                [counter] = delta_catalog["perf_events"]
                assert counter["timed_stat_deltas"] == "3" and counter["stat_delta_unit"] == "raw counts"
                assert "rate" not in delta_catalog["timeline_sort_fields"]["perf.stat.delta"]
                assert delta_catalog["timeline_measurements"]["perf.stat.delta"] == {
                    "unit": "counter", "aggregation_kind": "counter_delta", "time_anchor": "round_end"}
                counter_description = tool_result("describe", capture=delta_handle, view="timeline",
                    metric="perf.stat.delta", perf_event=1)["structuredContent"]
                assert counter_description["unit"] == "raw counts" and counter_description["time_anchor"] == "round_end"
                starter = run_starter(delta_handle, delta_index, "perf.stat.delta", perf_event=1)
                assert starter["filter"] == {"perf_event": 1}
                counter_row = tool_result("query", capture=delta_handle, view="perf.metrics",
                                          filter={"text": "page-faults"}, include_rows=True)["structuredContent"]
                assert counter_row["rows"][0]["timed_stat_deltas"] == "3"
                [action] = counter_row["followups"]
                assert action["arguments"] == {"capture": delta_handle, "view": "timeline",
                                               "metric": "perf.stat.delta", "perf_event": 1}
                summed = tool_result("query", capture=delta_handle, view="timeline",
                    filter={"perf_event": 1}, options={"metric": "perf.stat.delta", "bucket_ns": "10000"},
                    metrics=["count", "observed", "sum"], sort=[{"field": "sum", "order": "desc"}],
                    include_rows=True)
                assert "| 10 | 3 | 12 | E4 |" in summed["content"][0]["text"]
                first_bucket = summed["structuredContent"]["rows"][0]
                assert first_bucket["previous_reading_evidence"] == "E2" and first_bucket["evidence"] == "E4"
                cumulative, delta = [action["arguments"] for action in summed["structuredContent"]["followups"]
                                     if action["tool"] == "inspect"]
                assert [cumulative["id"], delta["id"]] == ["E2", "E4"]
                assert "| 7 | 1000 | 2 |" in tool("inspect", **delta)
                rpc_timeline = tool_result("query", capture=delta_handle, view="timeline",
                    filter={"perf_event": 1}, options={"metric": "perf.stat.delta", "bucket_ns": "10000"},
                    metrics=["count", "observed", "sum", "p1", "p50", "p99"],
                    sort=[{"field": "p99", "order": "desc"}], include_rows=True)
                assert re.sub(r"^Artifact: .+\n", "", rpc_timeline["content"][0]["text"], flags=re.M) == stat_timeline
                summary = rpc_timeline["structuredContent"]
                assert summary["timeline_counter"] == {"perf_event": 1, "name": "page-faults", "unit": "raw counts"}
                assert summary["timeline_unit"] == "raw counts"
                [inspect_args] = [action["arguments"] for action in summary["followups"]
                                  if action["tool"] == "inspect"]
                assert inspect_args["id"] == "E4" and "perf.stat.previous_event" in inspect_args["fields"]
                inspected_delta = tool("inspect", **inspect_args)
                assert "| 7 | 1000 | 2 |" in inspected_delta, inspected_delta
                tool("close_capture", capture=delta_handle)
                tool("close_capture", capture=handle)
                opened = tool("open_capture", path=fully_running.name)
                first_counter = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                counter_starter = tool_result("describe", capture=first_counter, view="findings", rule=fault_rule)
                [action] = counter_starter["structuredContent"]["followups"]
                assert action["arguments"]["filter"] == {"perf_event": 1}
                action["arguments"]["options"]["threshold"] = "7"
                burst = tool_result(action["tool"], **action["arguments"])
                found = burst["structuredContent"]
                assert found["counter_coverage"] == {"without_delta": "7", "clipped": "0",
                                                      "incomplete_running": "2", "observations": "1",
                                                      "candidates": "10"}
                assert found["page_fault_burst"] == {"perf_event": 1, "from_ns": "1000", "read_ns": "2000",
                                                     "faults": "7", "previous_reading_evidence": "E2", "evidence": "E4"}
                reading, previous, current = found["followups"]
                assert reading["arguments"]["filter"] == {"perf_event": 1, "from_ns": "2000", "to_ns": "2001"}
                assert "| 1 | 7 |" in tool(reading["tool"], **reading["arguments"])
                assert previous["arguments"]["id"] == "E2" and current["arguments"]["id"] == "E4"
                assert "perf.stat.value" in previous["arguments"]["fields"]
                diagnostic = tool_result("query", capture=first_counter, view="diagnose")["structuredContent"]
                [rule] = [row for row in diagnostic["diagnosis"] if row["rule"] == fault_rule]
                assert rule["state"] == "threshold_not_met" and rule["observations"] == "1"
                opened = tool("open_capture", path=more_work.name)
                second_counter = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                comparison_result = tool_result("compare", baseline=first_counter, candidate=second_counter,
                    view="overview", metric="perf.stat.delta", window="independent", include_rows=True,
                    baseline_perf_event=1, candidate_perf_event=1, baseline_work="1", candidate_work="2")
                counter_info = comparison_result["structuredContent"]
                [counter_row] = counter_info["rows"]
                assert counter_row["baseline"]["counter_coverage"] == {
                    "without_delta": "7", "clipped": "0", "incomplete_running": "2"}
                assert counter_row["per_work"]["delta"] == 0 and counter_row["unit"] == "raw counts"
                assert counter_row["baseline"]["counter_running_series_ns"] == "400"
                assert counter_row["baseline"]["counter_elapsed_series_ns"] == "1000"
                assert re.sub(r"^Artifact: .+\n", "", comparison_result["content"][0]["text"],
                              flags=re.M) == stat_comparison
                for action, value in zip(counter_info["followups"], (7, 14), strict=True):
                    assert f"| {value} |" in tool(action["tool"], **action["arguments"])
                tool("close_capture", capture=second_counter)
                extra_handle = tool_result("open_capture", path=extra_stat_cpu.name)["structuredContent"]["capture"]
                scoped = tool_result("compare", baseline=first_counter, candidate=extra_handle, view="overview",
                    metric="perf.stat.delta", window="independent", include_rows=True, filter={"cpu":3},
                    baseline_perf_event=1, candidate_perf_event=1, baseline_work="1", candidate_work="2")
                assert re.sub(r"^Artifact: .+\n", "", scoped["content"][0]["text"], flags=re.M) == scoped_counter
                for side in ("baseline", "candidate"):
                    info = scoped["structuredContent"][side]
                    assert info["cpu"] == 3 and info["counter_series"] == "1", info
                tool("close_capture", capture=extra_handle)
                longer = tool_result("open_capture", path=longer_running.name)["structuredContent"]["capture"]
                timed = tool_result("compare", baseline=first_counter, candidate=longer, view="overview",
                                    metric="perf.stat.delta", baseline_perf_event=1, candidate_perf_event=1,
                                    include_rows=True)["structuredContent"]
                [timed_row] = timed["rows"]
                assert timed_row["delta"] == "7" and timed_row["candidate"]["counter_running_series_ns"] == "1000"
                assert timed_row["per_counter_running_second"] == {
                    "baseline": 17500000, "candidate": 14000000, "delta": -3500000, "delta_percent": -20}, timed_row
                tool("close_capture", capture=longer)
                tool("close_capture", capture=first_counter)
                opened = tool("open_capture", path=path.name)
                handle = re.search(r"^Capture: (C\d+)$", opened, re.M)[1]
                rss_open = tool("open_capture", path=rss_index.name)
                rss_handle = re.search(r"^Capture: (C\d+)$", rss_open, re.M)[1]
                rss_catalog = tool_result("describe", capture=rss_handle, view="timeline")["structuredContent"]
                rss_metric = "memory.rss.anon.bytes"
                rss_groups = ["process", "property:mm_id"]
                assert rss_catalog["timeline_required_group_by"][rss_metric] == rss_groups
                assert "sum" not in rss_catalog["timeline_projection_metrics"][rss_metric]
                starter = run_starter(rss_handle, rss_index, rss_metric)
                assert starter["group_by"] == rss_groups and starter["filter"] == {"perf_event": 1}
                rss_rpc_comparison = tool_result("compare", baseline=rss_handle, candidate=rss_handle, view="overview",
                    metric=rss_metric, percentile="p99", window="independent", include_rows=True,
                    baseline_process="P1", candidate_process="P1", baseline_mm_id=77,
                    candidate_mm_id=88, baseline_perf_event=1)
                assert re.sub(r"^Artifact: .+\n", "", rss_rpc_comparison["content"][0]["text"], flags=re.M) == rss_comparison
                info = rss_rpc_comparison["structuredContent"]
                assert info["candidate"]["mm_id"] == 88 and info["candidate"]["perf_event"] == 1
                [row] = info["rows"]
                assert row["unit"] == "bytes" and row["delta"] == "-8192" and "per_second" not in row
                assert row["baseline"]["observed"] == "4" and row["candidate"]["observed"] == "1"
                for action, size in zip(info["followups"], (16384, 8192), strict=True):
                    assert f"| {size} |" in tool(action["tool"], **action["arguments"])
                unavailable = request("tools/call", dict(name="describe", arguments={
                    "capture": rss_handle, "view": "timeline", "metric": "usb.transfer.ns"}))
                assert unavailable["isError"] and "VIEW_UNAVAILABLE" in unavailable["content"][0]["text"]
                rule_catalog = tool_result("describe", capture=rss_handle, view="findings")["structuredContent"]
                rss_filters = ["from_ns", "to_ns", "process", "pid", "header_pid", "perf_event"]
                assert [entry["filters"] for entry in rule_catalog["finding_rules"]
                        if entry["rule"].startswith("memory.rss.")] == [rss_filters] * 3
                rule_starter = tool_result("describe", capture=rss_handle, view="findings",
                                           rule=rss_rule, pid=20, perf_event=1)
                description = output("describe", rss_index, "--view", "findings", "--rule", rss_rule,
                                     "--pid", "20", "--perf-event", "1")
                assert re.sub(r"^Artifact: .+\n", "", rule_starter["content"][0]["text"], flags=re.M) == description
                rule_data = rule_starter["structuredContent"]
                assert rule_data["rule"] == rss_rule and rule_data["unit"] == "bytes"
                unavailable_rule = request("tools/call", dict(name="describe", arguments={
                    "capture": rss_handle, "view": "findings", "rule": "usb.transfer.latency.v1"}))
                assert unavailable_rule["isError"] and "VIEW_UNAVAILABLE" in unavailable_rule["content"][0]["text"]
                [action] = rule_data["followups"]
                assert action["arguments"]["filter"] == {"perf_event": 1, "pid": 20}
                action["arguments"]["options"].update(threshold="9000", min_samples="2")
                growth = tool_result(action["tool"], **action["arguments"])
                cli_growth = output("query", rss_index, *rss_finding_args, "--pid", "20", "--limit", "5")
                assert re.sub(r"^Artifact: .+\n", "", growth["content"][0]["text"], flags=re.M) == cli_growth
                info = growth["structuredContent"]
                finding = info["rss_growth"]
                assert finding["low_bytes"] == "0" and finding["growth_bytes"] == "16384"
                assert finding["low_evidence"] == "E6" and finding["evidence"] == "E14"
                detail, low, peak = info["followups"]
                assert detail["arguments"]["filter"]["pid"] == 20
                assert detail["arguments"]["filter"]["where"] == [{"field": "mm_id", "op": "eq", "value": 77}]
                assert detail["arguments"]["filter"]["from_ns"] == "40"
                assert detail["arguments"]["filter"]["to_ns"] == "121"
                assert "memory.rss.anon.bytes" in tool(detail["tool"], **detail["arguments"])
                assert "| 0 | 1 | 77 | 1 |" in tool(low["tool"], **low["arguments"])
                assert "| 16384 | 1 | 77 | 1 |" in tool(peak["tool"], **peak["arguments"])
                for member, member_id, size, pair in (("file", 0, 196608, ("E9", "E15")),
                                                       ("shared", 3, 34816, ("E10", "E16"))):
                    rule = f"memory.rss.{member}.growth.v1"
                    metric = f"memory.rss.{member}.bytes"
                    flagged = tool_result("query", capture=rss_handle, view="findings",
                                          filter={"perf_event": 1},
                                          options={"rule": rule, "threshold": "9000", "min_samples": "2"})
                    structured = flagged["structuredContent"]
                    assert structured["rss_growth"]["metric"] == metric
                    assert structured["rss_growth"]["peak_bytes"] == str(size)
                    detail, low, peak = structured["followups"]
                    assert detail["arguments"]["options"]["metric"] == metric
                    assert detail["arguments"]["filter"]["where"] == [{"field": "mm_id", "op": "eq", "value": 77}]
                    assert (low["arguments"]["id"], peak["arguments"]["id"]) == pair
                    assert metric in tool(detail["tool"], **detail["arguments"])
                    assert f"| {size} | {member_id} | 77 | 1 |" in tool(peak["tool"], **peak["arguments"])
                rss_query = tool_result("query", capture=rss_handle, view="timeline",
                    options={"metric": rss_metric, "bucket_ns": "100"},
                    filter={"pid": 20, "to_ns": "100"}, group_by=rss_groups,
                    metrics=["observed", "min", "p50", "p95", "max"],
                    sort=[{"field": "p95", "order": "desc"}], include_rows=True)
                assert re.sub(r"^Artifact: .+\n", "", rss_query["content"][0]["text"], flags=re.M) == rss_report
                summary = rss_query["structuredContent"]
                assert summary["rows"][0]["evidence"] == "E4"
                [refine] = [step["arguments"] for step in summary["followups"] if step["tool"] == "query"]
                assert refine["filter"]["where"] == [{"field": "mm_id", "op": "eq", "value": 77}]
                refined = tool_result("query", **refine)["structuredContent"]
                assert sum(int(row["metrics"]["observed"]) for row in refined["rows"]) == 3
                [evidence] = [step["arguments"] for step in summary["followups"] if step["tool"] == "inspect"]
                assert "| 12288 | 1 | 77 | 1 |" in tool("inspect", **evidence)
                tool("close_capture", capture=rss_handle)
                many = tool("open_capture", path=many_hotspots.name)
                many_handle = re.search(r"^Capture: (C\d+)$", many, re.M)[1]
                ranked_args = dict(capture=many_handle, view="cpu.hotspots", sort="period_desc", limit=71)
                observed = []
                for page_number in range(4):
                    page = tool_result("query", **ranked_args)
                    info = page["structuredContent"]
                    assert info["matched_count"] == groups
                    observed.extend(hotspot_rows(page["content"][0]["text"]))
                    if page_number < 3:
                        ranked_args["cursor"] = info["next_cursor"]
                    else:
                        assert not info["has_more"]
                assert observed == sorted(expected_hotspots, key=lambda row: (-row[3], -row[2], row[0], row[1]))
                tool("close_capture", capture=many_handle)
                description = tool_result("describe", capture=handle, view="events")
                described = description["content"][0]["text"]
                assert "Source: Linux perf" in described and "1 cpu-clock" in described, described
                catalog = description["structuredContent"]
                assert catalog["source"] == "perf" and catalog["clock_origin_ns"] == "100", catalog
                assert "property:<name>" in catalog["group_by"], catalog
                assert catalog["perf_events"][0]["sampled_period_unit"] == "ns", catalog
                assert catalog["perf_events"][0]["sampled_period_source"] == "sample"
                assert catalog["perf_events"][0]["recording"] == {
                    "mode": "period", "target": "100", "scope_flags": [],
                    "config1": "0", "config2": "0", "config3": "0"}
                assert catalog["perf_events"][1]["sampled_period_unit"] == "ns", catalog
                assert catalog["perf_events"][1]["sampled_period_source"] == "fixed_attribute"
                fixed_sample = tool_result("inspect", capture=handle, id="E3", include_event=True)
                assert fixed_sample["structuredContent"]["event"]["sample"]["period"] == "100"
                unscoped = tool_result("query", capture=handle, view="diagnose")["structuredContent"]
                assert any(action["tool"] == "describe" and action["arguments"]["view"] == "cpu.hotspots"
                           for action in unscoped["followups"])
                assert all(action["arguments"]["view"] != "cpu.functions" for action in unscoped["followups"])
                scope = {"perf_event": 1, "from_ns": "30", "to_ns": "31"}
                scoped = tool_result("query", capture=handle, view="diagnose",
                                     filter=scope, limit=2)["structuredContent"]
                [function_action] = [action for action in scoped["followups"]
                                     if action["arguments"]["view"] == "cpu.functions"]
                assert function_action == {"tool": "query", "arguments": {
                    "capture": handle, "view": "cpu.functions", "limit": 3, "filter": scope}}
                assert "Selected decoded CPU samples: 1" in tool(
                    function_action["tool"], **function_action["arguments"])
                queried = tool_result("query", capture=handle, view="cpu.hotspots",
                                      sort="period_desc", filter={"perf_event": 1})
                assert queried["structuredContent"]["coverage"]["reported_losses"] == 17, queried
                page = queried["content"][0]["text"]
                artifact = re.search(r"^Artifact: (.+)$", page, re.M)[1]
                assert (artifacts / artifact).read_bytes() == page.encode()
                assert re.sub(r"^Artifact: .+\n", "", page, flags=re.M) == ranked
                [hotspot_action] = queried["structuredContent"]["followups"]
                assert hotspot_action["tool"] == "inspect"
                assert hotspot_action["arguments"]["capture"] == handle
                plain_evidence = tool_result(hotspot_action["tool"], **hotspot_action["arguments"])
                assert "structuredContent" not in plain_evidence
                evidence = tool_result(hotspot_action["tool"], **hotspot_action["arguments"],
                                       include_event=True)
                evidence_info = evidence["structuredContent"]
                event = evidence_info["event"]
                assert event["id"] == hotspot_action["arguments"]["id"]
                assert event["time_ns"] == "30" and event["perf_event"] == 1
                assert event["sample"] == {"instruction_pointer": "4112", "period": "9007199254740993"}
                assert event["stack"].startswith("S")
                assert (artifacts / evidence_info["artifact"]).read_bytes() == evidence["content"][0]["text"].encode()
                invalid = request("tools/call", dict(name="inspect", arguments=dict(
                    capture=handle, id=event["stack"], include_event=True)))
                assert invalid.get("isError") and "include_event requires an E ID" in invalid["content"][0]["text"]
                tool("close_capture", capture=handle)
                scheduled_open = tool("open_capture", path=scheduler_index.name)
                handle = re.search(r"^Capture: (C\d+)$", scheduled_open, re.M)[1]
                blocked_catalog = tool_result("describe", capture=handle, view="scheduler.blocked")["structuredContent"]
                assert blocked_catalog["available"] and blocked_catalog["time_anchor"] == "wakeup"
                blocked_page = tool_result("query", capture=handle, view="scheduler.blocked",
                                           sort="duration_desc", filter={"tid":12}, limit=1)
                assert "| 0 | 100 | 100 |" in blocked_page["content"][0]["text"]
                assert blocked_page["structuredContent"]["blocked_coverage"] == blocked_catalog["coverage"]
                actions = blocked_page["structuredContent"]["followups"]
                assert [action["arguments"]["id"] for action in actions] == ["E1", "E3"]
                for action in actions:
                    tool(action["tool"], **action["arguments"])
                grouped_result = tool_result("query", capture=handle, view="events",
                                             filter={"event_id": 9, "perf_event": 1},
                                             group_by=["event", "property:prev_pid"], limit=1)
                assert grouped_result["structuredContent"]["group_coverage"] == {
                    "selected_records": 3, "represented_records": 2,
                    "matched_groups": 2, "returned_groups": 1}
                assert grouped_result["structuredContent"]["followups"][0]["arguments"]["id"] == "E1"
                event_catalog = tool_result("describe", capture=handle, view="events")["structuredContent"]
                assert "property:<name>" in event_catalog["distinct_by"]
                distinct_page = tool_result("query", capture=handle, view="events", group_by=["event"],
                    options={"distinct_by": "property:prev_pid"}, filter={"event_id": 9, "perf_event": 1},
                    metrics=["count", "distinct_count", "known_count", "missing_count"], include_rows=True,
                    sort=[{"field": "distinct_count", "order": "desc"}])
                assert re.sub(r"^Artifact: .+\n", "", distinct_page["content"][0]["text"], flags=re.M) == distinct_switches
                distinct_content = distinct_page["structuredContent"]
                assert distinct_content["distinct_by"] == "property:prev_pid"
                assert distinct_content["rows"][0]["metrics"] == {
                    "count": "3", "distinct_count": "2", "known_count": "3", "missing_count": "0"}
                share_args = dict(capture=handle, view="events", limit=1, metrics=["share"], include_rows=True,
                                  filter={"event_id": 9, "perf_event": 1},
                                  group_by=["event", "property:prev_pid"])
                share_page = tool_result("query", **share_args)
                assert "Coverage (records): 2 / 3" in share_page["content"][0]["text"]
                share_info = share_page["structuredContent"]
                assert share_info["projected_metrics"] == ["share", "count"]
                assert share_info["rows"][0]["metrics"]["count"] == "2"
                share_tail = tool_result("query", **share_args, cursor=share_info["next_cursor"])
                assert "Coverage (records): 1 / 3" in share_tail["content"][0]["text"]
                for page, weight, through, shown, omitted, truncated in (
                    (share_info, "2", "2", 66.66, 33.33, True),
                    (share_tail["structuredContent"], "1", "3", 33.33, 66.66, False),
                ):
                    coverage = page["group_coverage"]
                    assert coverage["measure"] == "records" and coverage["selected_weight"] == "3"
                    assert coverage["known_values"] == 3 and coverage["unknown_values"] == 0
                    assert coverage["omitted_groups"] == 1 and coverage["policy_excluded_groups"] == 0
                    assert (coverage["displayed_weight"], coverage["weight_through_page"], coverage["displayed_share"],
                            coverage["omitted_share"], coverage["truncated"]) == (weight, through, shown, omitted, truncated)
                coverage_args = dict(capture=handle, view="events", limit=1,
                                     filter={"event_id": 9, "perf_event": 1},
                                     group_by=["event", "property:prev_pid"],
                                     options={"target_coverage": "66.67", "coverage_by": "records"})
                head = tool_result("query", **coverage_args)["structuredContent"]
                assert head["group_coverage"]["displayed_share"] == 66.66
                assert not head["group_coverage"]["target_reached"] and head["has_more"]
                assert head["group_coverage"]["truncated"]
                tail = tool_result("query", **coverage_args, cursor=head["next_cursor"])["structuredContent"]
                assert tail["group_coverage"]["target_reached"] and not tail["has_more"]
                assert not tail["group_coverage"]["truncated"]
                assert tail["group_coverage"]["selected_weight"] == "3"
                assert tail["group_coverage"]["weight_through_page"] == "3"
                availability = tool_result("describe", capture=handle, view="timeline")
                timeline_fields = availability["structuredContent"]["timeline_sort_fields"]
                assert "p99" in timeline_fields["scheduler.ready.ns"]
                assert "p99" not in timeline_fields["events"]
                assert availability["structuredContent"]["timeline_group_fields"][
                    "scheduler.ready.ns"] == ["process", "thread", "cpu"]
                top = tool_result("query", capture=handle, view="timeline", sort="p99_desc",
                                  filter={"tid": 12}, limit=1,
                                  options={"metric": "scheduler.ready.ns", "bucket_ns": "100"})
                detail, followup, ready_evidence, switch_evidence = top["structuredContent"]["followups"]
                assert ready_evidence["arguments"]["id"] == "E3" and switch_evidence["arguments"]["id"] == "E2"
                assert detail["arguments"]["view"] == "scheduler.ready" and detail["arguments"]["sort"] == "duration_desc"
                assert "| E3 | E2 |" in tool(detail["tool"], **detail["arguments"])
                narrowed = followup["arguments"]
                assert narrowed["filter"] == {"tid": 12, "from_ns": "100", "to_ns": "200"}
                assert narrowed["options"] == {"metric": "scheduler.ready.ns", "bucket_ns": "10"}
                drilldown = tool(followup["tool"], **narrowed)
                assert "Effective window (ns): [100, 200)" in drilldown and "| 150 | 160 | 1 | 1 | 50 |" in drilldown
                by_cpu = tool_result("query", capture=handle, view="timeline", sort="p99_desc",
                                     group_by=["cpu"], filter={"tid": 12}, limit=1,
                                     options={"metric": "scheduler.ready.ns", "bucket_ns": "100"})
                by_cpu_info = by_cpu["structuredContent"]
                assert by_cpu_info["matched_count"] == by_cpu_info["returned_count"] == 1
                assert "group_coverage" not in by_cpu_info
                assert "| 100 | 200 | 2 | 1 | 1 | 50 |" in by_cpu["content"][0]["text"]
                cpu_detail, cpu_followup, *_ = by_cpu_info["followups"]
                assert cpu_detail["arguments"]["filter"] == {"tid": 12, "cpu": 2, "from_ns": "100", "to_ns": "200"}
                assert "| E3 | E2 |" in tool(cpu_detail["tool"], **cpu_detail["arguments"])
                cpu_refine = cpu_followup["arguments"]
                assert cpu_refine["filter"] == {"tid": 12, "cpu": 2, "from_ns": "100", "to_ns": "200"}
                assert cpu_refine["group_by"] == ["cpu"]
                assert "| 150 | 160 | 2 | 1 | 1 | 50 |" in tool("query", **cpu_refine)
                by_event = tool_result("query", capture=handle, view="timeline",
                                       group_by=["event"], limit=1,
                                       options={"metric": "events", "bucket_ns": "100"})
                [event_action] = by_event["structuredContent"]["followups"]
                assert event_action["tool"] == "inspect"
                tool(event_action["tool"], **event_action["arguments"])
                candidate_open = tool("open_capture", path=candidate_schedule.name)
                candidate_handle = re.search(r"^Capture: (C\d+)$", candidate_open, re.M)[1]
                compared = tool_result("compare", baseline=handle, candidate=candidate_handle, view="overview",
                                       metric="scheduler.ready.ns", percentile="p95", baseline_tid=12,
                                       candidate_tid=22, include_rows=True)
                assert re.sub(r"^Artifact: .+\n", "", compared["content"][0]["text"], flags=re.M) == scheduler_comparison
                info = compared["structuredContent"]
                assert info["baseline"]["tid"] == 12 and info["candidate"]["tid"] == 22
                assert [action["arguments"]["capture"] for action in info["followups"]] == [
                    handle, handle, candidate_handle, candidate_handle]
                for action in info["followups"]:
                    assert action["arguments"]["id"] in tool(action["tool"], **action["arguments"])
                tool("close_capture", capture=candidate_handle)
                tool("close_capture", capture=handle)
                opened_notices = tool("open_capture", path=notices_index.name)
                handle = re.search(r"^Capture: (C\d+)$", opened_notices, re.M)[1]
                move = tool_result("query", capture=handle, view="scheduler.migrations",
                                   filter={"tid": 12, "header_tid": 19}, limit=1)
                [move_action] = move["structuredContent"]["followups"]
                assert move_action["arguments"]["id"] == "E3"
                tool(move_action["tool"], **move_action["arguments"])
                move_catalog = tool_result("describe", capture=handle, view="scheduler.migrations")["structuredContent"]
                assert {"tid", "from_cpu", "to_cpu"} <= set(move_catalog["group_by"])
                edges = tool_result("query", capture=handle, view="scheduler.migrations",
                                    group_by=["tid", "from_cpu", "to_cpu"], metrics=["count", "share"],
                                    sort=[{"field": "count", "order": "desc"}], include_rows=True)
                assert re.sub(r"^Artifact: .+\n", "", edges["content"][0]["text"], flags=re.M) == migrations_by_edge
                grouped_rows = edges["structuredContent"]["rows"]
                assert [(row["metrics"]["count"], row["evidence"]) for row in grouped_rows] == [("1", "E4"), ("1", "E3")]
                assert all(action["tool"] != "query" for action in edges["structuredContent"]["followups"])
                where = [{"field": "dest_cpu", "op": "eq", "value": 7},
                         {"field": "pid", "op": "eq", "value": 12}]
                bucket = tool_result(
                    "query", capture=handle, view="scheduler.migrations",
                    group_by=["tid", "from_cpu", "to_cpu", "time_bucket"], metrics=["count"],
                    options={"bucket_ns": "16"}, max_bytes=4096, max_tokens=1000,
                    filter={"header_tid": 19, "from_ns": "19", "to_ns": "100", "where": where},
                )["structuredContent"]
                [detail] = [action["arguments"] for action in bucket["followups"] if action["tool"] == "query"]
                assert detail == {
                    "capture": handle, "view": "scheduler.migrations", "sort": "time_asc", "limit": 10,
                    "max_bytes": 4096, "max_tokens": 1000,
                    "filter": {"tid": 12, "header_tid": 19, "from_ns": "19", "to_ns": "32",
                               "where": where + [{"field": "orig_cpu", "op": "eq", "value": 4}]},
                }
                detail_text = tool("query", **detail)
                assert "Selected scheduler tracepoints: 1" in detail_text and "E3" in detail_text
                wakeups = tool_result("query", capture=handle, view="scheduler.wakeups",
                                      group_by=["tid", "to_cpu"], filter={"tid": 13})["structuredContent"]
                [wake_detail] = [action["arguments"] for action in wakeups["followups"] if action["tool"] == "query"]
                assert wake_detail["filter"] == {"tid": 13, "where": [{"field": "target_cpu", "op": "eq", "value": 6}]}
                assert "Selected scheduler tracepoints: 1" in tool("query", **wake_detail)
                tool("close_capture", capture=handle)
                opened_blocked = tool("open_capture", path=blocked_index.name)
                handle = re.search(r"^Capture: (C\d+)$", opened_blocked, re.M)[1]
                stack_notice = tool_result("inspect", capture=handle, id="E1", include_event=True)
                event = stack_notice["structuredContent"]["event"]
                assert event["switch_out_callchain"] == {
                    "frames": [str(0xffffffff80001000), str(0x4321)], "total_frames": 2}
                assert "sample" not in event
                weighted = tool_result("query", capture=handle, view="offcpu.hotspots", limit=1)["structuredContent"]
                assert weighted["offcpu_coverage"]["attributed"] == {
                    "intervals": 2, "offcpu_ns": "250", "blocked_ns": "100", "ready_ns": "150"}
                assert [item["arguments"]["id"] for item in weighted["followups"]] == ["E1", "E3", "E2"]
                for metric, detail_view, lower, upper in (
                    ("scheduler.blocked.ns", "scheduler.blocked", "400", "401"),
                    ("scheduler.offcpu.ns", "offcpu.hotspots", "0", "200"),
                ):
                    peak = tool_result("query", capture=handle, view="timeline", sort="p99_desc",
                                       options=dict(metric=metric, bucket_ns="200"), metrics=["p99"],
                                       include_rows=True, limit=1)["structuredContent"]
                    assert peak["rows"][0]["metrics"]["p99"] == "150"
                    detail = peak["followups"][0]["arguments"]
                    assert detail["view"] == detail_view
                    assert detail["filter"] == {"from_ns": lower, "to_ns": upper}
                    assert tool_result("query", **detail)["structuredContent"]["returned_count"] == 1
                tool("close_capture", capture=handle)
                handle = re.search(r"^Capture: (C\d+)$",
                                   tool("open_capture", path=positioned.name), re.M)[1]
                syscall_catalog = tool_result("describe", capture=handle, view="file.io")["structuredContent"]
                entries = {event["perf_event"] for event in syscall_catalog["perf_events"]
                           if event.get("file_io_entry")}
                assert entries == {1, 3, 5, 7}, syscall_catalog
                vector_page = tool("query", capture=handle, view="file.io", filter={"perf_event": 7})
                assert re.sub(r"^Artifact: .+\n", "", vector_page, flags=re.M) == v2
                tool("close_capture", capture=handle)
                handle = re.search(r"^Capture: (C\d+)$", tool("open_capture", path=large.name), re.M)[1]
                mcp_large = tool_result("query", capture=handle, view="file.io", limit=2)["structuredContent"]
                assert mcp_large["requested_bytes"] == {
                    "read": {"bytes": "0", "known_operations": 1, "overflow": False},
                    "write": {"bytes": None, "known_operations": 384, "overflow": True}}
                mcp_slice = tool_result("query", capture=handle, view="file.io", limit=2,
                                        filter={"from_ns":"1280", "to_ns":"2560"})["structuredContent"]
                assert mcp_slice["requested_bytes"] == {
                    "read": {"bytes": None, "known_operations": 0, "overflow": False},
                    "write": {"bytes": "18446744073709551610", "known_operations": 128, "overflow": False}}
                tool("close_capture", capture=handle)
                opened_dynamic = tool("open_capture", path=dynamic_index.name)
                handle = re.search(r"^Capture: (C\d+)$", opened_dynamic, re.M)[1]
                dynamic_page = tool_result("query", capture=handle, view="events", fields=["related"],
                                           filter={"where":[{"field":"path", "op":"eq",
                                                              "value":"/tmp/captura-µ.txt"}]})
                assert dynamic_page["structuredContent"]["matched_count"] == 2
                assert dynamic_page["structuredContent"]["undecidable_count"] == 3
                tool("close_capture", capture=handle)
                reopened = tool("open_capture", path=path.name, index=index.name, storage="disk")
                handle = re.search(r"^Capture: (C\d+)$", reopened, re.M)[1]
                indexed = tool_result("query", capture=handle, view="cpu.hotspots",
                                      sort="period_desc", filter={"perf_event": 1})
                indexed_markdown = indexed["content"][0]["text"]
                assert re.sub(r"^Artifact: .+\n", "", indexed_markdown, flags=re.M) == ranked
                projection_args = dict(capture=handle, view="cpu.hotspots", filter={"perf_event": 1},
                                       group_by=["stack"], sort="period_desc", limit=1,
                                       metrics=["samples", "period"], include_rows=True)
                projected = tool_result("query", **projection_args)
                meta = projected["structuredContent"]
                assert meta["projected_metrics"] == ["samples", "period"]
                assert meta["rows"][0]["metrics"]["period"] == "9007199254740993"
                assert "Period sum | Evidence" in projected["content"][0]["text"]
                more = tool_result("query", **projection_args, cursor=meta["next_cursor"])
                assert more["structuredContent"]["rows"][0]["metrics"]["period"] != "9007199254740993"
                tool("close_capture", capture=handle)
                for source in (fd_history, fd_history_index):
                    opened = tool_result("open_capture", path=source.name)["structuredContent"]
                    descriptor = tool_result("query", capture=opened["capture"], view="file.io",
                                             filter={"fd": 3}, limit=1)["structuredContent"]
                    transitions = [step for step in descriptor["followups"]
                                   if step["arguments"].get("view") == "events"]
                    assert len(transitions) == 3, descriptor
                    for step, event, field, total in zip(transitions, (7, 9, 8), ("ret", "ret", "fd"), (2, 1, 1)):
                        args = step["arguments"]
                        assert args["filter"] == {"process": "P1", "perf_event": event, "to_ns": "200",
                                                  "where": [{"field": field, "op": "eq", "value": 3}]}
                        assert args["fields"] == [field] and args["limit"] == 5 and args["sort"] == "time_desc"
                        result = tool_result(step["tool"], **args)
                        assert result["structuredContent"]["matched_count"] == total
                        cli = output("query", source, "--view", "events", "--process", "P1",
                                     "--perf-event", str(event), "--to-ns", "200",
                                     "--where", f"{field}:eq:3", "--field", field, "--limit", "5",
                                     "--sort", "time_desc")
                        assert re.sub(r"^Artifact: .+\n", "", result["content"][0]["text"], flags=re.M) == cli
                    tool("close_capture", capture=opened["capture"])
                opened_io = tool("open_capture", path=io_index.name)
                handle = re.search(r"^Capture: (C\d+)$", opened_io, re.M)[1]
                status_query = tool_result("query", capture=handle, view="file.io", sort="duration_desc",
                                           filter={"operation": "write", "file_status": "failed"})
                assert re.sub(r"^Artifact: .+\n", "", status_query["content"][0]["text"], flags=re.M) == failed_write
                assert status_query["structuredContent"]["status_undecidable_count"] == 1
                status_comparison = tool_result("compare", baseline=handle, candidate=handle,
                                                view="overview", metric="file.write.bytes", filter={"file_status": "success"},
                                                include_rows=True)["structuredContent"]["rows"][0]
                assert status_comparison["baseline"]["value"] == "40"
                assert status_comparison["baseline"]["records"] == "1"
                assert status_comparison["baseline"]["status_undecidable"] == "1"
                censored_status = tool_result("compare", baseline=handle, candidate=handle,
                    view="overview", metric="file.write.bytes", include_rows=True,
                    filter={"file_status": "success", "from_ns": "60", "to_ns": "70"})
                censored_side = censored_status["structuredContent"]["rows"][0]["baseline"]
                assert censored_side["value"] is None and censored_side["status_undecidable"] == "1"
                status_timeline = tool_result(
                    "query", capture=handle, view="timeline", group_by=["status"],
                    filter={"from_ns": "0", "to_ns": "2"},
                    options={"metric": "file.write.ns", "bucket_ns": "10"})
                [detail] = [step["arguments"] for step in status_timeline["structuredContent"]["followups"]
                            if step["arguments"].get("view") == "file.io"]
                assert detail["filter"]["file_status"] == "success"
                assert "Selected file operations: 1" in tool("query", **detail)
                candidate_io = tool("open_capture", path=more_io_trace.name)
                candidate_handle = re.search(r"^Capture: (C\d+)$", candidate_io, re.M)[1]
                compared = tool_result("compare", baseline=handle, candidate=candidate_handle,
                                       view="overview", metric="file.write.bytes", window="independent",
                                       baseline_work="1", candidate_work="2", include_rows=True,
                                       histogram_bounds=["0", "40", "80"])
                rpc_comparison = compared["content"][0]["text"]
                assert re.sub(r"^Artifact: .+\n", "", rpc_comparison, flags=re.M) == comparison
                structured = compared["structuredContent"]
                assert structured["baseline"]["duration_ns"] == "81"
                assert structured["candidate"]["duration_ns"] == "243"
                assert structured["returned_count"] == structured["matched_count"] == 1
                [row] = structured["rows"]
                assert row["metric"] == "file.write.bytes" and row["unit"] == "bytes"
                assert row["baseline"]["value"] == "40" and row["candidate"]["value"] == "80"
                assert row["baseline"]["observed"] == "1" and row["baseline"]["records"] == "3"
                assert structured["histogram_bounds"] == ["0", "40", "80"]
                assert row["baseline"]["histogram_counts"] == ["0", "1", "0", "0"]
                assert row["candidate"]["histogram_counts"] == ["0", "0", "1", "0"]
                assert row["delta"] == "40" and row["ratio"] == 2 and row["per_work"]["delta"] == 0
                assert row["per_second"]["candidate"] < row["per_second"]["baseline"]
                followups = structured["followups"]
                assert [step["arguments"]["capture"] for step in followups] == [handle, candidate_handle]
                for step in followups:
                    assert step["arguments"]["id"] in tool(step["tool"], **step["arguments"])
                tool("close_capture", capture=candidate_handle)
                scoped_handle = re.search(r"^Capture: (C\d+)$", tool("open_capture", path=scoped_io.name), re.M)[1]
                scoped_comparison = tool_result("compare", baseline=scoped_handle, candidate=scoped_handle,
                    view="overview", metric="file.write.bytes", baseline_process="P1", candidate_process="P1",
                    baseline_fd=3, candidate_fd=0, include_rows=True, histogram_bounds=["40"])
                assert re.sub(r"^Artifact: .+\n", "", scoped_comparison["content"][0]["text"], flags=re.M) == selected
                scoped_details = scoped_comparison["structuredContent"]
                assert scoped_details["baseline"]["fd"] == 3 and scoped_details["candidate"]["fd"] == 0
                actions = [step["arguments"] for step in scoped_details["followups"] if step["tool"] == "query"]
                assert [action["filter"]["fd"] for action in actions] == [3, 0]
                for action in actions:
                    selector = action["filter"]
                    assert selector["process"] == "P1" and selector["operation"] == "write"
                    assert action["sort"] == "bytes_desc"
                    assert "Selected file operations: 1" in tool("query", **action)
                tool("close_capture", capture=scoped_handle)
                overview_diagnosis = tool_result("query", capture=handle, view="diagnose")
                assert re.sub(r"^Artifact: .+\n", "", overview_diagnosis["content"][0]["text"], flags=re.M) == diagnosis
                states = {row["rule"]: row for row in overview_diagnosis["structuredContent"]["diagnosis"]}
                assert states["file.write.rate.v1"]["state"] == "insufficient_observations"
                assert states["file.write.rate.v1"]["observations"] == "1"
                assert states["file.sync.latency.v1"]["measurement"] is None
                assert states["usb.transfer.latency.v1"]["observations"] is None
                assert states["usb.transfer.latency.v1"]["measurement"] is None
                scoped_diagnosis = tool_result("query", capture=handle, view="diagnose", filter={"pid": 20})
                scoped = scoped_diagnosis["structuredContent"]
                scoped_rows = {row["rule"]: row for row in scoped["diagnosis"]}
                assert scoped["unresolved_identity_count"] is None and scoped["undecidable_count"] is None
                assert {"disk.write.rate.v1", "usb.transfer.latency.v1"}.isdisjoint(scoped_rows)
                assert scoped_rows["file.sync.latency.v1"]["observations"] == "1"
                assert scoped_rows["file.sync.latency.v1"]["unresolved_identity_count"] == 0
                assert all(step["arguments"]["filter"] == {"pid": 20} for step in scoped["followups"])
                assert re.sub(r"^Artifact: .+\n", "", scoped_diagnosis["content"][0]["text"], flags=re.M) == \
                    output("query", io_trace, "--view", "diagnose", "--pid", "20")
                [action, sync_action] = overview_diagnosis["structuredContent"]["followups"]
                assert sync_action["arguments"]["options"] == {"rule": "file.sync.latency.v1"}
                slow = tool_result(sync_action["tool"], **{
                    **sync_action["arguments"], "options": {"rule": "file.sync.latency.v1", "threshold": "5"},
                    "filter": {"from_ns": "30", "to_ns": "31", "fd": 3}})
                slow_markdown = re.sub(r"^Artifact: .+\n", "", slow["content"][0]["text"], flags=re.M)
                assert slow_markdown == slow_sync
                sync_details = slow["structuredContent"]["followups"]
                [sync_detail] = [step for step in sync_details if step["tool"] == "query"]
                assert sync_detail["arguments"]["filter"] == {
                    "operation": "sync", "from_ns": "30", "to_ns": "31", "fd": 3}
                assert "| E5 | E6 |" in tool(sync_detail["tool"], **sync_detail["arguments"])
                assert [step["arguments"]["id"] for step in sync_details if step["tool"] == "inspect"] == ["E5", "E6"]
                sync_rank = tool_result(
                    "query", capture=handle, view="timeline", group_by=["fd"], include_rows=True,
                    filter={"from_ns": "30", "to_ns": "31", "perf_event": 3},
                    options={"metric": "file.sync.ns", "bucket_ns": "10", "threshold": "5"},
                    sort=[{"field": "at_or_above_threshold", "order": "desc"}],
                    metrics=["above_threshold", "at_or_above_threshold"], limit=1, max_bytes=4096,
                )["structuredContent"]
                assert sync_rank["rows"][0]["metrics"] == {
                    "above_threshold": "0", "at_or_above_threshold": "1", "observed": "1"}
                [action_for_sync] = [step["arguments"] for step in sync_rank["followups"]
                                     if step["arguments"].get("view") == "findings"]
                assert action_for_sync == {
                    "capture": handle, "view": "findings", "limit": 1, "max_bytes": 4096,
                    "filter": {"from_ns": "30", "to_ns": "31", "perf_event": 3, "fd": 3},
                    "options": {"rule": "file.sync.latency.v1", "threshold": "5"},
                }
                confirmed_sync = tool_result("query", **action_for_sync)
                assert "| 30 | Sync | N/A | N/A | 35 | 5 |" in confirmed_sync["content"][0]["text"]
                assert [step["arguments"]["id"] for step in confirmed_sync["structuredContent"]["followups"]
                        if step["tool"] == "inspect"] == ["E5", "E6"]
                assert confirmed_sync["structuredContent"]["matched_count"] == 1
                rules = tool_result("describe", capture=handle, view="findings")["structuredContent"]["finding_rules"]
                sync_rule_fields = next(item["filters"] for item in rules if item["rule"] == "file.sync.latency.v1")
                assert {"fd", "perf_event", "from_ns", "to_ns", "file_status"} <= set(sync_rule_fields)
                assert action == {"tool": "query", "arguments": {"capture": handle, "view": "findings", "limit": 3,
                                  "options": {"rule": "file.write.rate.v1"}}}
                arguments = action["arguments"]
                arguments["options"].update(min_samples="1", bucket_ns="10")
                detailed = tool_result(action["tool"], **arguments)
                followup = detailed["structuredContent"]["followups"][0]["arguments"]
                assert followup["view"] == "timeline"
                assert followup["filter"] == {"from_ns": "0", "to_ns": "10"}
                assert followup["options"] == {"metric": "file.write.bytes", "bucket_ns": "1"}
                assert "Effective window (ns): [0, 10)" in tool("query", **followup)
                rpc_io = tool_result("query", capture=handle, view="file.io",
                                     sort="duration_desc", filter={"operation": "sync"})
                rpc_markdown = rpc_io["content"][0]["text"]
                assert re.sub(r"^Artifact: .+\n", "", rpc_markdown, flags=re.M) == sync_only
                assert [step["arguments"]["id"] for step in
                        rpc_io["structuredContent"]["followups"]] == ["E5", "E6"]
                rpc_stats = tool("query", capture=handle, view="file.io",
                                 sort="duration_desc", group_by=["thread"],
                                 options={"duration_stats": True})
                assert re.sub(r"^Artifact: .+\n", "", rpc_stats, flags=re.M) == duration_stats
                fields = tool_result("describe", capture=handle, view="file.io")
                assert "fd" in fields["structuredContent"]["group_by"]
                assert fields["structuredContent"]["coverage"]["known_descriptors"] == "4"
                filtered_fds = tool_result("query", capture=handle, view="file.io", filter={"fd":3,"pid":20})
                assert filtered_fds["structuredContent"]["undecidable_count"] == 1
                assert re.sub(r"^Artifact: .+\n", "", filtered_fds["content"][0]["text"], flags=re.M) == scoped_fd
                catalog = fields["structuredContent"]
                assert "p999" in catalog["group_sort_fields"]
                assert catalog["available"] and catalog["time_anchor"] == "syscall_entry"
                assert "operation" in catalog["filters"] and "path" not in catalog["filters"]
                assert catalog["coverage"]["operations"] == "5"
                assert catalog["coverage"]["known_durations"] == "3"
                assert catalog["coverage"]["known_bytes"] == "1" and catalog["coverage"]["known_status"] == "3"
                assert "share" in catalog["group_metrics"] and "p999" in catalog["group_metrics"]
                timeline_projection = tool_result("query", capture=handle, view="timeline",
                    options={"metric": "file.write.bytes", "bucket_ns": "10", "threshold": "39"},
                    metrics=["p99", "observed", "failures", "above_threshold"], limit=1,
                    include_rows=True)
                [row] = timeline_projection["structuredContent"]["rows"]
                assert row == {"from_ns": "0", "to_ns": "10", "evidence": "E2",
                               "metrics": {"p99": "40", "observed": "1", "failures": "1",
                                           "above_threshold": "1"}}
                assert timeline_projection["structuredContent"]["timeline_unit"] == "bytes"
                timeline_catalog = tool_result("describe", capture=handle, view="timeline")
                assert {"fd", "perf_event"} <= set(timeline_catalog["structuredContent"]["timeline_file_filters"])
                timeline_fields = timeline_catalog["structuredContent"]["timeline_sort_fields"]
                assert timeline_catalog["structuredContent"]["timeline_measurements"]["file.write.bytes"] == {
                    "unit": "bytes", "aggregation_kind": "transfer_size", "time_anchor": "request"}
                assert {"p1", "p25", "p75"} <= set(timeline_fields["file.write.bytes"])
                assert "at_or_above_threshold" in timeline_fields["file.write.bytes"]
                counted = tool_result(
                    "query", capture=handle, view="timeline", limit=1, include_rows=True,
                    options={"metric": "file.write.bytes", "bucket_ns": "10", "threshold": "40"},
                    sort=[{"field": "at_or_above_threshold", "order": "desc"}],
                    metrics=["above_threshold", "at_or_above_threshold"])["structuredContent"]
                assert counted["projected_metrics"] == ["above_threshold", "at_or_above_threshold", "observed"]
                assert counted["rows"][0]["metrics"] == {
                    "above_threshold": "0", "at_or_above_threshold": "1", "observed": "1"}
                assert not {"p1", "p25", "p75"} & set(timeline_fields["events"])
                latency = tool_result("query", capture=handle, view="timeline",
                    options={"metric": "file.write.ns", "bucket_ns": "10"}, filter={"perf_event": 1},
                    sort=[{"field": "p99", "order": "desc"}], metrics=latency_fields,
                    limit=8, include_rows=True)
                timeline_body = lambda report: re.sub(r"^(?:Artifact|Next cursor): .+\n", "", report, flags=re.M)
                assert timeline_body(latency["content"][0]["text"]) == timeline_body(write_latency)
                info = latency["structuredContent"]
                assert info["rows"][0]["request_evidence"] == "E3"
                assert info["rows"][0]["evidence"] == "E4"
                assert [step["arguments"]["id"] for step in info["followups"]
                        if step["tool"] == "inspect"] == ["E3", "E4"]
                [detail] = [step["arguments"] for step in info["followups"]
                            if step["arguments"].get("view") == "file.io"]
                assert detail["filter"] == {"perf_event": 1, "from_ns": "0", "to_ns": "10", "operation": "write"}
                rows = tool("query", **detail)
                assert "| 2 | Write |" in rows and "18 | 5 |" in rows
                dispersion = tool_result(
                    "query", capture=handle, view="timeline", filter={"perf_event": 1},
                    options={"metric": "file.write.ns", "bucket_ns": "10"}, metrics=["mean", "variance", "stddev"],
                    sort=[{"field": "stddev", "order": "desc"}], include_rows=True)
                assert timeline_body(dispersion["content"][0]["text"]) == timeline_body(write_dispersion)
                info = dispersion["structuredContent"]
                assert info["projected_metrics"] == ["mean", "variance", "stddev", "observed"]
                top = info["rows"][0]
                assert top["from_ns"] == "0" and top["metrics"] == {
                    "mean": 14.0, "variance": 16.0, "stddev": 4.0, "observed": "2"}
                missing = next(row for row in info["rows"] if row["from_ns"] == "60")
                assert missing["metrics"] == {
                    "mean": None, "variance": None, "stddev": None, "observed": "0"}
                dispersion_args = dict(
                    capture=handle, view="timeline", options={"metric": "file.write.ns", "bucket_ns": "10"},
                    metrics=["stddev"], sort=[{"field": "stddev", "order": "desc"}], limit=1)
                peak = tool_result("query", **dispersion_args, filter={"perf_event": 1})["structuredContent"]
                assert peak["dispersion_extremes"] == {
                    "min": {"value": "10", "first_event": "E1", "event": "E2"},
                    "max": {"value": "18", "first_event": "E3", "event": "E4"},
                }
                [detail] = [step["arguments"] for step in peak["followups"]
                            if step["arguments"].get("view") == "file.io"]
                assert detail["limit"] == 2 and detail["filter"] == {
                    "from_ns": "0", "to_ns": "10", "operation": "write", "perf_event": 1}
                detail_result = tool_result("query", **detail)
                assert detail_result["structuredContent"]["returned_count"] == 2
                assert any(step["arguments"].get("view") == "timeline" for step in peak["followups"])
                inspections = [step["arguments"] for step in peak["followups"] if step["tool"] == "inspect"]
                assert [args["id"] for args in inspections] == ["E1", "E2", "E3", "E4"]
                for args in inspections:
                    assert args["id"] in tool("inspect", **args)
                single = tool_result("query", **dispersion_args,
                                     filter={"perf_event": 1, "fd": 3})["structuredContent"]
                assert single["dispersion_extremes"]["min"] == single["dispersion_extremes"]["max"]
                assert [step["arguments"]["id"] for step in single["followups"]
                        if step["tool"] == "inspect"] == ["E1", "E2"]
                [single_detail] = [step["arguments"] for step in single["followups"] if step["tool"] == "query"]
                assert single_detail["view"] == "file.io" and single_detail["filter"]["fd"] == 3
                assert tool_result("query", **single_detail)["structuredContent"]["returned_count"] == 1
                filtered_quantiles = tool("query", capture=handle, view="file.io", group_by=["thread"],
                                          metrics=file_quantiles, sort=[{"field": "p75", "order": "desc"}])
                assert re.sub(r"^Artifact: .+\n", "", filtered_quantiles, flags=re.M) == quantile_report
                percentiles = tool_result("query", capture=handle, view="timeline",
                    filter={"from_ns": "0", "to_ns": "10", "fd": 3},
                    options={"metric": "file.write.bytes", "bucket_ns": "10"},
                    metrics=["observed", "p1", "p25", "p75"], limit=1, include_rows=True,
                    sort=[{"field": "p25", "order": "desc"}])
                [top] = percentiles["structuredContent"]["rows"]
                assert top["metrics"] == {"observed": "1", "p1": "40", "p25": "40", "p75": "40"}
                assert top["evidence"] == "E2"
                implicit_file = tool_result("query", capture=handle, view="file.io", group_by=["thread"],
                                            metrics=["count", "p99"], include_rows=True)
                assert timeline_body(implicit_file["content"][0]["text"]) == implicit_file_quantiles
                info = implicit_file["structuredContent"]
                assert info["projected_metrics"] == ["count", "p99", "known_durations"]
                assert info["rows"][0]["metrics"] == {"count": "5", "p99": "18", "known_durations": "3"}
                byte_share = tool_result("query", capture=handle, view="file.io", group_by=["thread"],
                                         metrics=["share", "p99"], options={"coverage_by": "bytes"},
                                         include_rows=True)["structuredContent"]
                assert byte_share["projected_metrics"] == ["share", "p99", "bytes", "known_durations"]
                assert byte_share["rows"][0]["metrics"] == {
                    "share": 100.0, "p99": "18", "bytes": "40", "known_durations": "3"}
                assert byte_share["group_coverage"]["selected_weight"] == "40"
                assert byte_share["group_coverage"]["unknown_values"] == 4
                implicit_timeline = tool_result(
                    "query", capture=handle, view="timeline", metrics=["p99"], include_rows=True,
                    filter={"from_ns": "60", "to_ns": "70"},
                    options={"metric": "file.write.bytes", "bucket_ns": "10"})
                assert timeline_body(implicit_timeline["content"][0]["text"]) == implicit_timeline_quantiles
                info = implicit_timeline["structuredContent"]
                assert info["projected_metrics"] == ["p99", "observed"]
                assert info["rows"][0]["metrics"] == {"p99": None, "observed": "0"}
                rpc_rate = tool_result("query", capture=handle, view="timeline", metrics=["rate"],
                                       options={"metric": "file.write.bytes", "bucket_ns": "10"},
                                       filter={"from_ns": "0", "to_ns": "8"}, include_rows=True)
                assert timeline_body(rpc_rate["content"][0]["text"]) == implicit_rate
                info = rpc_rate["structuredContent"]
                assert info["projected_metrics"] == ["rate", "sum", "observed"]
                assert info["rows"][0]["metrics"] == {"rate": 5_000_000_000, "sum": "40", "observed": "1"}
                scoped = tool("query", capture=handle, view="timeline",
                              filter={"from_ns": "0", "to_ns": "10", "perf_event": 1, "fd": 3},
                              options={"metric": "file.write.bytes", "bucket_ns": "10"},
                              metrics=["count", "observed", "sum", "failures"], limit=1)
                assert re.sub(r"^Artifact: .+\n", "", scoped, flags=re.M) == filtered_timeline
                zero_bucket = tool_result("query", capture=handle, view="timeline",
                                          filter={"from_ns": "60", "to_ns": "70", "perf_event": 1},
                                          options={"metric": "file.write.bytes", "bucket_ns": "10"},
                                          group_by=["fd"], metrics=["count", "observed"])
                [refine] = [step["arguments"] for step in zero_bucket["structuredContent"]["followups"]
                            if step["tool"] == "query"]
                assert refine["filter"] == {"from_ns": "60", "to_ns": "70", "perf_event": 1, "fd": 0}
                assert "| 60 | 61 | 0 | 1 | 0 |" in tool("query", **refine)
                absent = tool_result("describe", capture=handle, view="usb.io")["structuredContent"]
                assert not absent["available"] and absent["coverage"]["operations"] == "0"
                rpc_ordered = tool("query", capture=handle, view="file.io",
                                   group_by=["operation", "status"],
                                   sort=[{"field": "p999", "order": "asc"},
                                         {"field": "count", "order": "desc"}])
                assert re.sub(r"^Artifact: .+\n", "", rpc_ordered, flags=re.M) == ordered
                tool("close_capture", capture=handle)
                opened_disk = tool("open_capture", path=block_index.name)
                handle = re.search(r"^Capture: (C\d+)$", opened_disk, re.M)[1]
                block = tool_result("describe", capture=handle, view="disk.io")["structuredContent"]
                assert block["time_anchor"] == "completion" and block["available"]
                assert "duration_ns" not in block["metrics"] and "duration_desc" not in block["sort"]
                assert block["coverage"]["known_durations"] == "0"
                assert block["coverage"]["known_bytes"] == "2" and block["coverage"]["known_status"] == "4"
                assert "disk_status" in block["filters"]
                rpc_disk = tool("query", capture=handle, view="disk.io",
                                filter={"disk_operation": "write", "disk_status": "failed"})
                assert re.sub(r"^Artifact: .+\n", "", rpc_disk, flags=re.M) == failed_disk
                tool("close_capture", capture=handle)
                opened_disks = tool("open_capture", path=two_devices.name)
                handle = re.search(r"^Capture: (C\d+)$", opened_disks, re.M)[1]
                comparison = tool_result("compare", baseline=handle, candidate=handle, view="overview",
                                         metric="disk.write.bytes", filter={"disk_status": "success"},
                                         baseline_disk_device=first_device,
                                         candidate_disk_device=second_device, include_rows=True)
                assert re.sub(r"^Artifact: .+\n", "", comparison["content"][0]["text"], flags=re.M) == scoped_disks
                info = comparison["structuredContent"]
                assert info["baseline"]["disk_device"] == first_device
                assert info["candidate"]["disk_device"] == second_device
                details = [step["arguments"] for step in info["followups"] if step["tool"] == "query"]
                assert [action["filter"]["disk_device"] for action in details] == [first_device, second_device]
                for action, transferred in zip(details, (8192, 4096)):
                    assert action["filter"]["disk_status"] == "success"
                    assert action["filter"]["disk_operation"] == "write"
                    report = tool("query", **action)
                    assert f"Written bytes: {transferred}" in report
                    assert "Selected disk completions: 1" in report
                tool("close_capture", capture=handle)
                server.stdin.close()
                assert server.wait(timeout=10) == 0
            finally:
                if server.poll() is None:
                    server.kill()


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
