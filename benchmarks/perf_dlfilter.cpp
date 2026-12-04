// Build as a shared object using perf_dlfilter.h from the Linux perf tools.
#include <cstddef>
#include <cstdint>
#include <cstdio>

extern "C" {
#include <perf_dlfilter.h>
}

extern "C" int filter_event_early(void *, const perf_dlfilter_sample *sample,
                                  void *) {
    if (sample->size < offsetof(perf_dlfilter_sample, event) ||
        (sample->raw_callchain_nr && !sample->raw_callchain) ||
        (sample->raw_size && !sample->raw_data)) {
        return -1;
    }

    // Native-endian scratch format for the benchmark runner on the same host.
    const std::uint64_t header[] = {sample->ip,
                                    static_cast<std::uint32_t>(sample->pid),
                                    static_cast<std::uint32_t>(sample->tid),
                                    static_cast<std::uint32_t>(sample->cpu),
                                    sample->time,
                                    sample->id,
                                    sample->period,
                                    sample->weight,
                                    sample->data_src,
                                    sample->raw_callchain_nr,
                                    sample->raw_size};
    constexpr auto fields = sizeof(header) / sizeof(header[0]);
    if (std::fwrite(header, sizeof(header[0]), fields, stdout) != fields ||
        (sample->raw_callchain_nr &&
         std::fwrite(sample->raw_callchain, sizeof(*sample->raw_callchain),
                     sample->raw_callchain_nr,
                     stdout) != sample->raw_callchain_nr) ||
        (sample->raw_size && std::fwrite(sample->raw_data, 1, sample->raw_size,
                                         stdout) != sample->raw_size)) {
        return -1;
    }
    return 1; // The callback already emitted the sample. Suppress the normal
              // text row.
}
