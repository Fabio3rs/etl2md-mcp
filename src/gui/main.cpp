#include "report_controller.hpp"

#include <QCommandLineParser>
#include <QFileInfo>
#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQuickStyle>

int main(int argc, char *argv[]) {
    QGuiApplication app(argc, argv);
    QGuiApplication::setApplicationName(QStringLiteral("etl2md-gui"));
    QQuickStyle::setStyle(QStringLiteral("Basic"));

    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addPositionalArgument(
        QStringLiteral("capture"),
        QStringLiteral("ETL, ETLI or perf.data to open."));
    parser.process(app);

    ReportController controller;
    QQmlApplicationEngine engine;
    engine.setInitialProperties(
        {{QStringLiteral("report"), QVariant::fromValue(&controller)}});
    engine.loadFromModule("Etl2md", "Main");
    if (engine.rootObjects().isEmpty()) {
        return 1;
    }
    if (!parser.positionalArguments().isEmpty()) {
        const QFileInfo file(parser.positionalArguments().front());
        controller.open(QUrl::fromLocalFile(file.absoluteFilePath()));
    }
    return app.exec();
}
