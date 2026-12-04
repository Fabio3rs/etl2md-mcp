#pragma once

#include "etl2md/query.hpp"

#include <QFutureWatcher>
#include <QObject>
#include <QStringList>
#include <QUrl>
#include <QtQml/qqmlregistration.h>

#include <functional>
#include <memory>

class ReportController : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Provided by the application")
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool opened READ opened NOTIFY captureChanged)
    Q_PROPERTY(bool perf READ perf NOTIFY captureChanged)
    Q_PROPERTY(QString fileName READ fileName NOTIFY captureChanged)
    Q_PROPERTY(QString markdown READ markdown NOTIFY changed)
    Q_PROPERTY(int previewWidth READ previewWidth NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(int page READ page NOTIFY changed)
    Q_PROPERTY(bool hasNext READ hasNext NOTIFY changed)
    Q_PROPERTY(QStringList perfEvents READ perfEvents NOTIFY captureChanged)

  public:
    explicit ReportController(QObject *parent = nullptr);
    ~ReportController() override;

    [[nodiscard]] bool busy() const { return busy_; }
    [[nodiscard]] bool opened() const { return capture_ != nullptr; }
    [[nodiscard]] bool perf() const;
    [[nodiscard]] QString fileName() const { return fileName_; }
    [[nodiscard]] QString markdown() const;
    [[nodiscard]] int previewWidth() const;
    [[nodiscard]] QString error() const { return error_; }
    [[nodiscard]] int page() const {
        return static_cast<int>(previous_.size()) + 1;
    }
    [[nodiscard]] bool hasNext() const { return !page_.next_cursor.empty(); }
    [[nodiscard]] QStringList perfEvents() const;

    Q_INVOKABLE void open(const QUrl &file);
    Q_INVOKABLE void run(const QString &view, const QString &search,
                         const QString &pid, const QString &from,
                         const QString &to, const QString &group,
                         const QString &sort, const QString &measure,
                         const QString &target, const QString &analysis,
                         int perfEvent, int limit);
    Q_INVOKABLE void next();
    Q_INVOKABLE void previous();
    Q_INVOKABLE void cancel();
    Q_INVOKABLE void save(const QUrl &file);
    Q_INVOKABLE void copy() const;
    Q_INVOKABLE QString describe(const QString &view) const;
    Q_INVOKABLE QStringList groups(const QString &view) const;
    Q_INVOKABLE QStringList analyses(const QString &view) const;

  signals:
    void changed();
    void captureChanged();

  private:
    enum class Navigation { first, previous, next };
    struct Report {
        std::shared_ptr<const etl2md::CaptureSnapshot> capture;
        etl2md::QuerySpec query;
        etl2md::MarkdownPage page;
        QString fileName;
        Navigation navigation;
    };
    using JobResult = etl2md::Result<Report>;

    void start(std::function<JobResult(std::stop_token)> job);
    void request(etl2md::QuerySpec query, Navigation navigation);
    void fail(QString error);

    QFutureWatcher<JobResult> worker_;
    std::stop_source stop_;
    std::shared_ptr<const etl2md::CaptureSnapshot> capture_;
    etl2md::QuerySpec query_;
    etl2md::MarkdownPage page_;
    std::vector<std::string> previous_;
    QString fileName_, error_;
    bool busy_{};
};
