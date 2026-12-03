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
                                std::size_t max_depth, std::stop_token stop) {
    CallTree tree;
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
            if (depth + 1 == path.frames.size()) {
                node.self += samples.count;
            }
            parent = node.id;
        }
    }
    std::vector<std::vector<std::uint32_t>> children(nodes.size() + 1);
    for (const auto &node : nodes) {
        children[node.parent].push_back(node.id);
    }
    tree.rows.reserve(nodes.size());
    const auto append = [&](auto &&self, std::uint32_t parent) -> void {
        auto &group = children[parent];
        std::ranges::sort(group, [&](auto lhs, auto rhs) {
            const auto &a = nodes[lhs - 1];
            const auto &b = nodes[rhs - 1];
            if (a.inclusive != b.inclusive) {
                return a.inclusive > b.inclusive;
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
