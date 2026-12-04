#pragma once

#include "etl2md/query.hpp"
#include "ready_statistics.hpp"

#include <array>
#include <map>
#include <set>

namespace etl2md {

struct EtwEventGroup {
    ProviderId provider;
    std::uint16_t event;
    std::uint8_t version, opcode, level;
    auto operator<=>(const EtwEventGroup &) const = default;
};

struct PerfEventGroup {
    std::uint32_t metric;
    std::uint16_t record;
    auto operator<=>(const PerfEventGroup &) const = default;
};

struct UsbHandleGroup {
    UsbProvider provider;
    std::uint64_t device, pipe;
    auto operator<=>(const UsbHandleGroup &) const = default;
};

struct FunctionGroup {
    std::uint32_t module, rva;
    std::string_view name;
    auto operator<=>(const FunctionGroup &) const = default;
};

using GroupValue =
    std::variant<std::monostate, bool, std::int64_t, std::uint64_t, double,
                 std::string_view, EtwEventGroup, PerfEventGroup,
                 UsbHandleGroup, FunctionGroup, SourceLine>;
inline constexpr std::size_t max_group_fields = 4;
using GroupKey = std::array<GroupValue, max_group_fields>;

struct GroupObservations {
    std::uint64_t evidence{};
    IoStatus status{};
    std::optional<std::uint64_t> bytes{}, elapsed{}, period{};
    bool has_source_line{};
};

class Groups {
  public:
    [[nodiscard]] Result<void> add(const GroupKey &key,
                                   const GroupObservations &observed,
                                   const GroupValue *distinct = nullptr);
    [[nodiscard]] Result<void> page(const CaptureSnapshot &capture,
                                    const QuerySpec &spec, QueryResult &result,
                                    std::stop_token stop);

  private:
    struct Group {
        GroupRow row;
        std::vector<ReadyObservation> durations;
        std::size_t ordinal{};
    };
    std::map<GroupKey, Group> groups_;
    std::set<std::pair<std::size_t, GroupValue>> distinct_;
};

[[nodiscard]] std::vector<std::string_view> event_distinct_fields();
[[nodiscard]] Result<void> validate_groups(const CaptureSnapshot &capture,
                                           const QuerySpec &spec);
[[nodiscard]] GroupKey group_key(const CaptureSnapshot &capture,
                                 const QuerySpec &spec, const Event &event,
                                 LifetimeIndex::LookupCache *cache = nullptr,
                                 bool *has_source_line = nullptr,
                                 GroupValue *distinct = nullptr);
[[nodiscard]] GroupKey group_key(const QuerySpec &spec, const UsbOperation &row,
                                 IoStatus status);
[[nodiscard]] GroupKey group_key(const FileIndex &files, const QuerySpec &spec,
                                 const FileOperation &row, IoStatus status);
[[nodiscard]] GroupKey group_key(const QuerySpec &spec,
                                 const DiskOperation &row, IoStatus status);
[[nodiscard]] GroupKey group_key(const QuerySpec &spec,
                                 const ScheduledInterval &row);
[[nodiscard]] GroupKey group_key(const QuerySpec &spec, const SchedulerNoticeRow &row);
[[nodiscard]] View timeline_source_view(TimelineMetric metric);
[[nodiscard]] std::string group_label(const CaptureSnapshot &capture, View view,
                                      std::span<const GroupField> fields, const GroupKey &key);

} // namespace etl2md
