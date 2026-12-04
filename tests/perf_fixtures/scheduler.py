from .wire import trace_fixture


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
