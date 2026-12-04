"""Measure compressed byte-range access to an ETLI without changing its format."""

import argparse
import hashlib
import json
import math
import mmap
from pathlib import Path
import random
import statistics
import struct
import tempfile
from time import perf_counter_ns
import tracemalloc
import zlib


DIRECTORY_ENTRY = struct.Struct("<QII")  # Offset, stored length, decoded length.
SCAN_CHUNK = 1024 * 1024


def block_codec(name):
    if name == "lz4":
        import lz4
        import lz4.block

        return f"lz4 {lz4.__version__}, fast", lz4.block.compress, lz4.block.decompress
    if name == "zstd":
        import zstandard

        return (f"zstandard {zstandard.__version__}, level 1", zstandard.ZstdCompressor(level=1).compress,
                zstandard.ZstdDecompressor().decompress)
    return f"zlib {zlib.ZLIB_RUNTIME_VERSION}, level 1", lambda block: zlib.compress(block, level=1), zlib.decompress


def timed_scan(blocks):
    before = perf_counter_ns()
    digest = hashlib.sha256()
    for data in blocks:
        digest.update(data)
    return (perf_counter_ns() - before) / 1e6, digest.hexdigest()


def scan_raw(source):
    return timed_scan(source[offset:offset + SCAN_CHUNK]
                      for offset in range(0, len(source), SCAN_CHUNK))


def timings(samples_ns):
    ordered = sorted(samples_ns)
    return {f"p{rank}_us": ordered[math.ceil(rank * len(ordered) / 100) - 1] / 1000
            for rank in (50, 95, 99)}


def sample_windows(size, count):
    randomizer = random.Random(3184)
    return {width: [randomizer.randrange(size - width + 1) for _ in range(count)]
            for width in (4096, 65536) if width <= size}


def window_heap_peak(offsets, width, read):
    # Measure separately so allocation tracing doesn't skew latency.
    tracemalloc.start()
    try:
        for offset in offsets:
            read(offset, width)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def profile_windows(source, windows, read):
    metrics = {}
    for width, offsets in windows.items():
        elapsed, stored, decoded = [], [], []
        for offset in offsets:
            expected = source[offset:offset + width]
            before = perf_counter_ns()
            value, fetched, expanded = read(offset, width)
            elapsed.append(perf_counter_ns() - before)
            if value != expected:
                raise ValueError(f"byte range differs at {offset} ({width} bytes)")
            stored.append(fetched)
            decoded.append(expanded)
        metrics[str(width)] = {**timings(elapsed), "median_stored_bytes": statistics.median(stored),
                               "median_decoded_bytes": statistics.median(decoded),
                               "max_decoded_bytes": max(decoded),
                               "new_python_heap_peak_bytes": window_heap_peak(offsets, width, read)}
    return metrics


def profile_blocks(source, windows, block_size, expected_sha256, repeats, encode, decode):
    with tempfile.TemporaryFile() as file:
        directory = bytearray()
        before = perf_counter_ns()
        for start in range(0, len(source), block_size):
            block = source[start:start + block_size]
            encoded = encode(block)
            directory.extend(DIRECTORY_ENTRY.pack(file.tell(), len(encoded), len(block)))
            file.write(encoded)
        file.flush()
        encode_ms = (perf_counter_ns() - before) / 1e6
        block_count = len(directory) // DIRECTORY_ENTRY.size

        with mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as packed:
            def block_at(index):
                start, stored, size = DIRECTORY_ENTRY.unpack_from(directory, index * DIRECTORY_ENTRY.size)
                data = decode(packed[start:start + stored])
                if len(data) != size:
                    raise ValueError(f"decoded block {index} has unexpected length")
                return data, stored

            def read(offset, width):
                result = bytearray()
                stored_bytes = decoded_bytes = 0
                first, last = offset // block_size, (offset + width - 1) // block_size
                for index in range(first, last + 1):
                    data, stored = block_at(index)
                    start = index * block_size
                    result.extend(data[max(0, offset - start):offset + width - start])
                    stored_bytes += stored
                    decoded_bytes += len(data)
                return result, stored_bytes, decoded_bytes

            scan = []
            for _ in range(repeats):
                elapsed, digest = timed_scan(block_at(i)[0] for i in range(block_count))
                if digest != expected_sha256:
                    raise ValueError("decoded file SHA-256 differs from source")
                scan.append(elapsed)
            return {"block_bytes": block_size, "blocks": block_count,
                    "packed_bytes": len(packed) + len(directory), "directory_bytes": len(directory),
                    "encode_ms": encode_ms, "scan_sha256_p50_ms": statistics.median(scan),
                    "max_single_decoded_block_bytes": min(block_size, len(source)),
                    "windows": profile_windows(source, windows, read)}


def profile(path, sizes, window_count, repeats, encode, decode):
    with path.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as source:
        if not source[:8].startswith(b"ETL2MDI"):
            raise ValueError(f"{path} is not an ETLI file")
        windows = sample_windows(len(source), window_count)
        scans = [scan_raw(source) for _ in range(repeats)]
        digest = scans[0][1]
        if any(checksum != digest for _, checksum in scans):
            raise ValueError(f"{path} changed during the benchmark")
        return {"file": str(path), "source_bytes": len(source), "sha256": digest,
                "raw_scan_sha256_p50_ms": statistics.median(elapsed for elapsed, _ in scans),
                "raw_windows": profile_windows(source, windows,
                                               lambda offset, width: (source[offset:offset + width], width, 0)),
                "compressed": [profile_blocks(source, windows, size, digest, repeats, encode, decode)
                               for size in sizes]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", nargs="+", type=Path)
    parser.add_argument("--block-kib", nargs="+", type=int, default=[64, 256, 1024])
    parser.add_argument("--windows", type=int, default=256)
    parser.add_argument("--scans", type=int, default=3)
    parser.add_argument("--codec", choices=("zlib", "lz4", "zstd"), default="zlib",
                        help="Codec for independent blocks. LZ4 and Zstd require optional Python packages.")
    args = parser.parse_args()
    if not all(1 <= size <= 65536 for size in args.block_kib) or min(args.windows, args.scans) < 1:
        parser.error("use block sizes from 1 to 65536 KiB and positive window and scan counts")
    sizes = [size * 1024 for size in args.block_kib]
    try:
        codec, encode, decode = block_codec(args.codec)
    except ImportError as exc:
        parser.error(str(exc))
    run = {"codec": codec, "window_trials": args.windows,
           "scan_trials": args.scans, "cases": [profile(path, sizes, args.windows, args.scans, encode, decode)
                                                for path in args.index]}
    print(json.dumps(run, indent=2))


if __name__ == "__main__":
    main()
