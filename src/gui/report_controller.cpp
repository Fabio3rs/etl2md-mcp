#include "report_controller.hpp"

#include "etl2md/index.hpp"

#include <QClipboard>
#include <QGuiApplication>
#include <QSaveFile>
#include <QtConcurrentRun>

#include <algorithm>
#include <charconv>
#include <exception>

namespace {

QString from_utf8(std::string_view value) {
    return QString::fromUtf8(value.data(),
                             static_cast<qsizetype>(value.size()));
}

template <class T>
bool read_number(const QString &text, std::optional<T> &result) {
    const auto bytes = text.trimmed().toLatin1();
    if (bytes.isEmpty()) {
        return true;
    }
    T value{};
    const auto end = bytes.constData() + bytes.size();
    const auto parsed = std::from_chars(bytes.constData(), end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        return false;
    }
    result = value;
    return true;
}

} // namespace

ReportController::ReportController(QObject *parent) : QObject(parent) {
    connect(&worker_, &QFutureWatcher<JobResult>::finished, this, [this] {
        auto result = worker_.result();
        busy_ = false;
        if (stop_.stop_requested()) {
            fail(tr("Operation cancelled."));
            return;
        }
        if (!result) {
            fail(from_utf8(result.error()));
            return;
        }
        switch (result->navigation) {
        case Navigation::first:
            previous_.clear();
            break;
        case Navigation::next:
            previous_.push_back(query_.cursor);
            break;
        case Navigation::previous:
            previous_.pop_back();
            break;
        }
        const bool newCapture = capture_ != result->capture;
        capture_ = std::move(result->capture);
        fileName_ = std::move(result->fileName);
        query_ = std::move(result->query);
        page_ = std::move(result->page);
        if (newCapture) {
            emit captureChanged();
        }
        emit changed();
    });
}

ReportController::~ReportController() {
    stop_.request_stop();
    worker_.waitForFinished();
}

QString ReportController::markdown() const { return from_utf8(page_.text); }

int ReportController::previewWidth() const {
    const std::string_view markdown = page_.text;
    const auto header = markdown.find("\n|");
    if (header == std::string_view::npos) {
        return 0;
    }
    const auto row = markdown.substr(header + 1);
    const auto separators =
        std::ranges::count(row.substr(0, row.find('\n')), '|');
    return separators > 9 ? 100 * static_cast<int>(separators - 1) : 0;
}

bool ReportController::perf() const {
    return opened() &&
           capture_->metadata().source == etl2md::CaptureSource::perf;
}

QStringList ReportController::perfEvents() const {
    QStringList names{tr("All perf events")};
    if (perf()) {
        for (const auto &metric : capture_->metadata().perf_metrics) {
            names.append(QStringLiteral("%1 · %2")
                             .arg(names.size())
                             .arg(from_utf8(metric.name)));
        }
    }
    return names;
}

void ReportController::fail(QString error) {
    error_ = std::move(error);
    emit changed();
}

void ReportController::start(std::function<JobResult(std::stop_token)> job) {
    stop_ = std::stop_source{};
    busy_ = true;
    error_.clear();
    emit changed();
    worker_.setFuture(
        QtConcurrent::run([job = std::move(job), token = stop_.get_token()] {
            try {
                return job(token);
            } catch (const std::exception &error) {
                return JobResult(std::unexpected(std::string(error.what())));
            }
        }));
}

void ReportController::open(const QUrl &file) {
    if (busy_) {
        return;
    }
    if (!file.isLocalFile()) {
        fail(tr("Choose a local capture file."));
        return;
    }
    const auto name = file.toLocalFile();
    start([name](std::stop_token stop) -> JobResult {
        const std::filesystem::path path(name.toStdU16String());
        auto opened =
            etl2md::open_capture_file(path, etl2md::EventBacking::disk, stop);
        if (!opened) {
            return std::unexpected(std::move(opened.error()));
        }
        auto capture =
            std::make_shared<const etl2md::CaptureSnapshot>(std::move(*opened));
        etl2md::QuerySpec query{etl2md::View::overview};
        auto page = etl2md::query_markdown(*capture, query, {}, stop);
        if (!page) {
            return std::unexpected(std::move(page.error()));
        }
        return Report{std::move(capture), std::move(query), std::move(*page),
                      name, Navigation::first};
    });
}

void ReportController::run(const QString &view, const QString &search,
                           const QString &pid, const QString &from,
                           const QString &to, const QString &group,
                           const QString &sort, const QString &measure,
                           const QString &target, const QString &analysis,
                           int perfEvent, int limit) {
    if (busy_ || !opened()) {
        return;
    }
    const auto parsedView = etl2md::parse_view(view.toStdString());
    if (!parsedView) {
        fail(from_utf8(parsedView.error()));
        return;
    }
    etl2md::QuerySpec query{*parsedView};
    if (query.view == etl2md::View::overview) {
        request(std::move(query), Navigation::first);
        return;
    }
    if (!search.trimmed().isEmpty()) {
        auto value = search.trimmed().toStdString();
        if (query.view == etl2md::View::file_io) {
            query.filter.path = std::move(value);
        } else {
            query.filter.text = std::move(value);
        }
    }
    if (!read_number(pid, query.filter.pid) ||
        !read_number(from, query.filter.from_ns) ||
        !read_number(to, query.filter.to_ns)) {
        fail(tr("PID and time bounds must be non-negative integers."));
        return;
    }
    if (perf() && perfEvent > 0) {
        query.filter.perf_event = static_cast<std::uint32_t>(perfEvent);
    }
    if (query.view == etl2md::View::timeline && !analysis.isEmpty()) {
        const auto metric =
            etl2md::parse_timeline_metric(analysis.toStdString());
        if (!metric) {
            fail(from_utf8(metric.error()));
            return;
        }
        query.metric = *metric;
    }
    if (query.view == etl2md::View::findings && !analysis.isEmpty()) {
        const auto rule = etl2md::parse_finding_rule(analysis.toStdString());
        if (!rule) {
            fail(from_utf8(rule.error()));
            return;
        }
        query.rule = *rule;
    }
    if (query.metric && etl2md::timeline_rss_member(*query.metric)) {
        using etl2md::GroupDimension;
        using enum etl2md::QueryMeasure;
        query.group_by = {{GroupDimension::process, {}}, {GroupDimension::property, "mm_id"}};
        query.metrics = {observed, p50, p95, p99, max};
        if (sort.isEmpty()) {
            query.sort_keys = {{etl2md::GroupSortField::p99, etl2md::SortOrder::desc}};
        }
    } else if (!group.trimmed().isEmpty()) {
        auto parsed = etl2md::parse_group_by(group.trimmed().toStdString());
        if (!parsed) {
            fail(from_utf8(parsed.error()));
            return;
        }
        query.group_by = std::move(*parsed);
    }
    if (query.metric && etl2md::timeline_has_evidence_pair(*query.metric)) {
        using enum etl2md::QueryMeasure;
        query.metrics = {observed, p50, p95, p99, max};
        if (sort.isEmpty()) {
            query.sort_keys = {{etl2md::GroupSortField::p99, etl2md::SortOrder::desc}};
        }
    }
    if (!sort.isEmpty()) {
        const auto parsed = etl2md::parse_query_sort(sort.toStdString());
        if (!parsed) {
            fail(from_utf8(parsed.error()));
            return;
        }
        query.sort = *parsed;
    }
    if (!target.trimmed().isEmpty()) {
        const auto percent =
            etl2md::parse_coverage_percent(target.trimmed().toStdString());
        const auto weight =
            etl2md::parse_coverage_measure(measure.toStdString());
        if (!percent || !weight) {
            fail(from_utf8(!percent ? percent.error() : weight.error()));
            return;
        }
        query.coverage.by = *weight;
        query.coverage.target_bps = *percent;
    }
    if (limit < 1 || limit > 100) {
        fail(tr("Choose between 1 and 100 rows per page."));
        return;
    }
    query.limit = static_cast<std::size_t>(limit);
    query.max_bytes = etl2md::max_page_bytes;
    request(std::move(query), Navigation::first);
}

void ReportController::request(etl2md::QuerySpec query, Navigation navigation) {
    start([capture = capture_, name = fileName_, query = std::move(query),
           navigation](std::stop_token stop) mutable -> JobResult {
        auto page = etl2md::query_markdown(*capture, query, {}, stop);
        if (!page) {
            return std::unexpected(std::move(page.error()));
        }
        return Report{std::move(capture), std::move(query), std::move(*page),
                      name, navigation};
    });
}

void ReportController::next() {
    if (!busy_ && hasNext()) {
        auto query = query_;
        query.cursor = page_.next_cursor;
        request(std::move(query), Navigation::next);
    }
}

void ReportController::previous() {
    if (!busy_ && !previous_.empty()) {
        auto query = query_;
        query.cursor = previous_.back();
        request(std::move(query), Navigation::previous);
    }
}

void ReportController::cancel() { stop_.request_stop(); }

void ReportController::save(const QUrl &file) {
    if (!opened() || !file.isLocalFile()) {
        return;
    }
    QSaveFile output(file.toLocalFile());
    const auto size = static_cast<qint64>(page_.text.size());
    if (!output.open(QIODevice::WriteOnly) ||
        output.write(page_.text.data(), size) != size || !output.commit()) {
        fail(output.errorString());
    }
}

void ReportController::copy() const {
    QGuiApplication::clipboard()->setText(markdown());
}

QString ReportController::describe(const QString &view) const {
    const auto parsed = etl2md::parse_view(view.toStdString());
    return opened() && parsed
               ? from_utf8(etl2md::describe_query_view(*capture_, *parsed))
               : QString{};
}

QStringList ReportController::groups(const QString &view) const {
    QStringList choices{tr("No grouping")};
    const auto parsed = etl2md::parse_view(view.toStdString());
    if (opened() && parsed) {
        for (const auto dimension :
             etl2md::query_group_dimensions(*capture_, *parsed)) {
            // Dimensions requiring arguments are described in the view guide.
            if (dimension != "time_bucket" &&
                dimension.find_first_of(":(") == std::string_view::npos) {
                choices.append(from_utf8(dimension));
            }
        }
    }
    return choices;
}

QStringList ReportController::analyses(const QString &view) const {
    QStringList choices;
    if (opened() && view == QStringLiteral("timeline")) {
        for (const auto metric : etl2md::timeline_metrics) {
            if (etl2md::timeline_metric_available(*capture_, metric)) {
                choices.append(from_utf8(etl2md::timeline_metric_name(metric)));
            }
        }
    } else if (opened() && view == QStringLiteral("findings")) {
        for (const auto rule : etl2md::finding_rules) {
            if (etl2md::finding_rule_available(*capture_, rule)) {
                choices.append(from_utf8(etl2md::finding_rule_name(rule)));
            }
        }
    }
    return choices;
}
