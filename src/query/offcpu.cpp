#include "offcpu.hpp"

#include "selection.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <tuple>

namespace etl2md {
namespace {

constexpr std::size_t max_rows = 65'536;

void add_weight(OffcpuWeight &total, const OffcpuWeight &weight) {
    total.blocked_ns += weight.blocked_ns;
    total.ready_ns += weight.ready_ns;
    total.intervals += weight.intervals;
}

struct Frame {
    std::uint64_t address;
    SymbolAddress location;
    auto operator<=>(const Frame &) const = default;
};

} // namespace

bool offcpu_available(const CaptureSnapshot &capture) {
    return capture.switch_out_callchains() != 0 &&
        std::ranges::any_of(capture.scheduler().ready_intervals(), [&](const auto &row) {
            return capture.switch_out_path(offcpu_start(row).sequence) != nullptr;
        });
}

Result<void> populate_offcpu(const CaptureSnapshot &capture, const QuerySpec &spec,
                             QueryResult &result, std::stop_token stop) {
    const bool tree = spec.view == View::offcpu_calltree;
    const bool own = spec.sort == QuerySort::self_desc;
    const auto intervals = capture.scheduler().ready_intervals();
    const auto from = spec.filter.from_ns.value_or(0);
    const auto to = spec.filter.to_ns.value_or(unknown_time);
    const auto time = [](const ReadyInterval &row) { return row.latency.last.ns; };
    OffcpuSummary summary;
    std::vector<OffcpuRow> nodes;
    std::map<std::pair<StackScope, std::vector<Frame>>, std::size_t> paths;
    std::map<std::tuple<std::uint32_t, StackScope, Frame>, std::uint32_t> branches;
    for (auto it = std::ranges::lower_bound(intervals, from, {}, time);
         it != intervals.end() && time(*it) < to; ++it) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: off-CPU query cancelled");
        }
        const auto &row = it->latency;
        if (!matches_operation(row, spec.filter, result)) {
            continue;
        }
        const auto start = offcpu_start(*it);
        if (start.ns == unknown_time) {
            ++summary.missing_switch_out;
            continue;
        }
        const OffcpuWeight weight{row.first.ns - start.ns, row.last.ns - row.first.ns, 1};
        if (weight.total_ns() > std::numeric_limits<std::uint64_t>::max() - summary.observed.total_ns()) {
            return std::unexpected("BUDGET_EXCEEDED: off-CPU duration exceeds 64-bit total");
        }
        add_weight(summary.observed, weight);
        const auto *path = capture.switch_out_path(start.sequence);
        if (!path) {
            continue;
        }
        add_weight(summary.attributed, weight);
        const auto scope = path->scope;
        const OffcpuEvidence evidence{start, it->ready_from_switch ? EventTime{} : row.first, row.last};
        const auto frame_at = [&](std::uint64_t address) {
            return Frame{address, capture.symbol_address(*path, address)};
        };
        if (!tree) {
            std::vector<Frame> frames;
            frames.reserve(path->frames.size());
            for (const auto address : path->frames) {
                frames.push_back(frame_at(address));
            }
            const auto [entry, inserted] = paths.try_emplace(std::pair{scope, std::move(frames)}, nodes.size());
            if (inserted) {
                if (nodes.size() == max_rows) {
                    return std::unexpected("BUDGET_EXCEEDED: too many off-CPU paths; narrow the selection");
                }
                const auto &path_frames = entry->first.second;
                const auto &leaf = path_frames.front();
                SymbolAddress representative{};
                if (const auto &symbols = capture.symbols()) {
                    const auto frame = std::ranges::find_if(path_frames, [&](const auto &item) {
                        return symbols->at(item.location) != nullptr;
                    });
                    if (frame != path_frames.end()) {
                        representative = frame->location;
                    }
                }
                nodes.push_back({.scope = scope, .address = leaf.address, .location = leaf.location,
                                 .representative = representative, .depth = path->frames.size(),
                                 .inclusive = {}, .self = {}, .evidence = evidence});
            }
            add_weight(nodes[entry->second].inclusive, weight);
            continue;
        }

        const auto depth_limit = std::min(path->frames.size(), spec.max_depth);
        summary.depth_limited += depth_limit != path->frames.size();
        std::uint32_t parent = 0;
        for (std::size_t depth = 0; depth < depth_limit; ++depth) {
            const auto frame = frame_at(path->frames[path->frames.size() - depth - 1]);
            const auto key = std::tuple{parent, scope, frame};
            const auto [entry, inserted] = branches.try_emplace(key, static_cast<std::uint32_t>(nodes.size() + 1));
            if (inserted) {
                if (nodes.size() == max_rows) {
                    return std::unexpected("BUDGET_EXCEEDED: too many off-CPU call tree nodes; narrow the selection");
                }
                nodes.push_back({.scope = scope, .address = frame.address, .location = frame.location,
                                 .representative = {},
                                 .id = entry->second, .parent = parent, .depth = depth,
                                 .inclusive = {}, .self = {}, .evidence = evidence});
            }
            auto &node = nodes[entry->second - 1];
            add_weight(node.inclusive, weight);
            if (depth + 1 == path->frames.size()) {
                if (own && node.self.intervals == 0) {
                    node.evidence = evidence;
                }
                add_weight(node.self, weight);
            }
            parent = node.id;
        }
    }
    result.offcpu_summary = summary;
    result.matched_items = nodes.size();
    std::size_t position = 0;
    const auto append = [&](const OffcpuRow &row) {
        if (position++ >= result.offset && result.items.size() < spec.limit) {
            result.items.emplace_back(row);
        }
    };
    const auto order = [&](const OffcpuRow &a, const OffcpuRow &b) {
        const auto a_time = (own ? a.self : a.inclusive).total_ns();
        const auto b_time = (own ? b.self : b.inclusive).total_ns();
        if (a_time != b_time) {
            return a_time > b_time;
        }
        return std::tie(a.scope, a.location, a.address, a.evidence.start) <
               std::tie(b.scope, b.location, b.address, b.evidence.start);
    };
    if (!tree) {
        std::ranges::sort(nodes, order);
        for (const auto &row : nodes) {
            append(row);
        }
    } else {
        std::vector<std::vector<std::uint32_t>> children(nodes.size() + 1);
        for (const auto &node : nodes) {
            children[node.parent].push_back(node.id);
        }
        const auto visit = [&](auto &&self, std::uint32_t parent) -> void {
            auto &group = children[parent];
            std::ranges::sort(group, [&](auto a, auto b) { return order(nodes[a - 1], nodes[b - 1]); });
            for (const auto id : group) {
                append(nodes[id - 1]);
                self(self, id);
            }
        };
        visit(visit, 0);
    }
    return {};
}

} // namespace etl2md
