#include "calltree.hpp"

#include <algorithm>
#include <map>
#include <tuple>

namespace etl2md {
namespace {

constexpr std::size_t max_nodes = 65'536;

} // namespace

Result<CallTree> build_calltree(const StackIndex &stacks,
                                std::span<const PathSamples> frequencies,
                                std::size_t max_depth, std::stop_token stop, QuerySort sort) {
    CallTree tree;
    const bool weighted = calltree_sorts_by_period(sort);
    const bool own = sort == QuerySort::self_desc || sort == QuerySort::self_period_desc;
    std::vector<CallTreeRow> nodes;
    std::map<std::tuple<std::uint32_t, StackScope, std::uint64_t>,
             std::uint32_t>
        index;
    for (const auto &samples : frequencies) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: call tree cancelled");
        }
        const auto &path = *stacks.path(samples.stack);
        const auto depth_limit = std::min(path.frames.size(), max_depth);
        if (depth_limit < path.frames.size()) {
            tree.depth_limited_samples += samples.count;
        }
        std::uint32_t parent = 0;
        for (std::size_t depth = 0; depth < depth_limit; ++depth) {
            const auto address = path.frames[path.frames.size() - 1 - depth];
            const auto key = std::tuple{parent, path.scope, address};
            const auto [entry, inserted] = index.try_emplace(
                key, static_cast<std::uint32_t>(nodes.size() + 1));
            if (inserted) {
                if (nodes.size() == max_nodes) {
                    return std::unexpected("BUDGET_EXCEEDED: too many call "
                                           "tree nodes; narrow the selection");
                }
                nodes.push_back({.address = address,
                                 .scope = path.scope,
                                 .evidence = samples.first_sample,
                                 .stack = samples.stack,
                                 .id = entry->second,
                                 .parent = parent,
                                 .depth = depth});
            }
            auto &node = nodes[entry->second - 1];
            node.inclusive += samples.count;
            if (weighted) {
                if (!own && node.inclusive_period.known == 0 && samples.period.known) {
                    node.evidence = samples.first_period_sample;
                    node.stack = samples.stack;
                }
                node.inclusive_period.sum += samples.period.sum;
                node.inclusive_period.known += samples.period.known;
            }
            if (depth + 1 == path.frames.size()) {
                if (own && (node.self == 0 || (weighted && node.self_period.known == 0 && samples.period.known))) {
                    node.evidence = samples.first_period_sample ? samples.first_period_sample : samples.first_sample;
                    node.stack = samples.stack;
                }
                node.self += samples.count;
                if (weighted) {
                    node.self_period.sum += samples.period.sum;
                    node.self_period.known += samples.period.known;
                }
            }
            parent = node.id;
        }
    }
    std::vector<std::vector<std::uint32_t>> children(nodes.size() + 1);
    for (const auto &node : nodes) {
        children[node.parent].push_back(node.id);
    }
    tree.rows.reserve(nodes.size());
    const auto rank = [&](const CallTreeRow &row) -> std::optional<std::uint64_t> {
        const auto count = own ? row.self : row.inclusive;
        if (!weighted) {
            return count;
        }
        const auto &period = own ? row.self_period : row.inclusive_period;
        return period.known || count == 0 ? std::optional(period.sum) : std::nullopt;
    };
    const auto append = [&](auto &&self, std::uint32_t parent) -> void {
        auto &group = children[parent];
        std::ranges::sort(group, [&](auto lhs, auto rhs) {
            const auto &a = nodes[lhs - 1];
            const auto &b = nodes[rhs - 1];
            const auto a_value = rank(a);
            const auto b_value = rank(b);
            if (a_value != b_value) {
                return a_value > b_value;
            }
            return std::tie(a.scope, a.address) < std::tie(b.scope, b.address);
        });
        for (const auto id : group) {
            tree.rows.push_back(nodes[id - 1]);
            self(self, id);
        }
    };
    append(append, 0);
    return tree;
}

} // namespace etl2md
