pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

ApplicationWindow {
    id: window
    required property ReportController report
    readonly property string selectedView: view.currentValue || "overview"
    readonly property bool ioView: ["usb.io", "disk.io", "file.io"].includes(window.selectedView)
    readonly property bool durationAvailable: window.ioView
        && !(window.report.perf && window.selectedView === "disk.io")
    readonly property bool cpuView: window.selectedView.startsWith("cpu.")
    readonly property bool fileTimeline: window.selectedView === "timeline"
        && analysis.currentText.startsWith("file.")
    readonly property bool canChoosePerfEvent: window.report.perf
        && (window.cpuView || window.selectedView === "events" || window.selectedView === "diagnose"
            || window.fileTimeline || (window.selectedView === "timeline"
                && ["events", "cpu.samples", "perf.stat.delta"].includes(analysis.currentText)))
    readonly property bool canSearch: (window.selectedView === "events" && !window.report.perf)
        || ((window.selectedView === "file.io" || window.fileTimeline) && !window.report.perf)
    readonly property bool canChoosePid: window.cpuView
        || ["events", "processes", "threads", "modules", "scheduler.running",
            "scheduler.ready", "file.io"].includes(window.selectedView)
        || (window.selectedView === "disk.io" && !window.report.perf)
        || window.fileTimeline
        || (window.selectedView === "timeline" && analysis.currentText.startsWith("memory.rss."))
    readonly property string groupName: group.currentIndex > 0 ? group.currentText : ""
    readonly property color canvasColor: "#ecf0f4"
    readonly property color inkColor: "#17283e"
    readonly property color quietColor: "#506277"
    readonly property color lineColor: "#d6e0e9"
    readonly property color accentColor: "#087d81"

    title: qsTr("etl2md · Capture Explorer")
    visible: true
    width: 1180
    height: 790
    minimumWidth: 800
    minimumHeight: 590
    color: canvasColor
    palette.window: "white"
    palette.base: "white"
    palette.text: inkColor
    palette.windowText: inkColor
    palette.highlight: accentColor
    palette.highlightedText: "white"
    font.pixelSize: 14

    function submit() {
        tabs.currentIndex = 0
        window.report.run(window.selectedView, window.canSearch ? search.text : "",
                   window.canChoosePid ? pid.text : "", fromTime.visible ? fromTime.text : "",
                   toTime.visible ? toTime.text : "", window.groupName,
                   target.text.trim() && window.groupName ? "" : (order.currentValue || ""),
                   weight.currentValue || "records", window.groupName ? target.text : "",
                   analysis.visible ? analysis.currentText : "",
                   window.canChoosePerfEvent ? perfEvent.currentIndex : 0, rows.value)
    }

    Connections {
        target: window.report
        function onCaptureChanged() {
            view.currentIndex = 0
            search.clear()
            pid.clear()
            fromTime.clear()
            toTime.clear()
            target.clear()
            tabs.currentIndex = 0
        }
    }

    FileDialog {
        id: openDialog
        title: qsTr("Open a trace capture")
        nameFilters: [qsTr("Trace captures (*.etl *.etli *.data)"), qsTr("All files (*)")]
        onAccepted: {
            tabs.currentIndex = 0
            window.report.open(selectedFile)
        }
    }

    FileDialog {
        id: saveDialog
        title: qsTr("Save current report page")
        fileMode: FileDialog.SaveFile
        nameFilters: [qsTr("Markdown (*.md)")]
        defaultSuffix: "md"
        onAccepted: window.report.save(selectedFile)
    }

    Shortcut {
        sequence: StandardKey.Open
        enabled: !window.report.busy
        onActivated: openDialog.open()
    }
    Shortcut {
        sequence: StandardKey.Save
        enabled: window.report.opened && !window.report.busy
        onActivated: saveDialog.open()
    }
    Shortcut {
        sequence: "Ctrl+Return"
        enabled: runButton.enabled
        onActivated: window.submit()
    }
    Shortcut {
        sequence: "Escape"
        enabled: window.report.busy
        onActivated: window.report.cancel()
    }

    component ControlLabel: Label {
        font.pixelSize: 12
        font.weight: Font.DemiBold
        color: window.quietColor
    }

    component ActionButton: Button {
        id: action
        font.weight: Font.DemiBold
        leftPadding: 16
        rightPadding: 16
        contentItem: Text {
            text: action.text
            font: action.font
            color: "white"
            opacity: action.enabled ? 1 : 0.55
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
        }
        background: Rectangle {
            implicitHeight: 36
            radius: 5
            color: action.down || action.hovered ? "#09676d" : window.accentColor
            border.width: action.activeFocus ? 2 : 0
            border.color: "#74d0d2"
        }
    }

    header: Rectangle {
        height: 70
        color: "#14263c"

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 25
            anchors.rightMargin: 25
            spacing: 17

            Label {
                text: qsTr("etl2md")
                font.pixelSize: 25
                font.weight: Font.Bold
                color: "white"
            }
            Rectangle {
                implicitWidth: 1
                implicitHeight: 28
                color: "#52637a"
            }
            Label {
                Layout.fillWidth: true
                color: "#dde9f5"
                elide: Text.ElideLeft
                text: window.report.opened ? window.report.fileName : qsTr("Capture Explorer")
                ToolTip.visible: fileHover.hovered && window.report.opened && truncated
                ToolTip.text: window.report.fileName
                HoverHandler { id: fileHover }
            }
            Label {
                visible: window.report.opened
                text: window.report.perf ? "Linux perf" : "Windows ETW"
                color: "#8bd6d1"
                font.weight: Font.DemiBold
            }
            ActionButton {
                text: qsTr("Open capture…")
                enabled: !window.report.busy
                onClicked: openDialog.open()
            }
        }
    }

    RowLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 16

        Rectangle {
            Layout.preferredWidth: 300
            Layout.fillHeight: true
            color: "white"
            border.color: window.lineColor
            radius: 8

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                spacing: 12

                Label {
                    text: qsTr("Investigation")
                    font.pixelSize: 19
                    font.weight: Font.Bold
                }
                ScrollView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    contentWidth: availableWidth
                    ScrollBar.horizontal.policy: ScrollBar.AlwaysOff

                    ColumnLayout {
                        width: parent.width
                        enabled: window.report.opened && !window.report.busy
                        spacing: 7

                        ControlLabel { text: qsTr("View") }
                        ComboBox {
                            id: view
                            objectName: "investigationView"
                            Layout.fillWidth: true
                            Accessible.name: qsTr("View")
                            textRole: "label"
                            valueRole: "key"
                            model: [
                                { label: qsTr("Capture overview"), key: "overview" },
                                { label: qsTr("Events"), key: "events" },
                                { label: qsTr("Processes"), key: "processes" },
                                { label: qsTr("Threads"), key: "threads" },
                                { label: qsTr("Modules"), key: "modules" },
                                { label: qsTr("CPU hotspots"), key: "cpu.hotspots" },
                                { label: qsTr("CPU functions"), key: "cpu.functions" },
                                { label: qsTr("CPU call tree"), key: "cpu.calltree" },
                                { label: qsTr("CPU running time"), key: "scheduler.running" },
                                { label: qsTr("Scheduler ready latency"), key: "scheduler.ready" },
                                { label: qsTr("File I/O"), key: "file.io" },
                                { label: qsTr("Disk I/O"), key: "disk.io" },
                                ...(!window.report.perf ? [{ label: qsTr("USB transfers"), key: "usb.io" }] : []),
                                { label: qsTr("Timeline"), key: "timeline" },
                                { label: qsTr("Findings"), key: "findings" },
                                { label: qsTr("Diagnosis"), key: "diagnose" }
                            ]
                            onActivated: {
                                group.currentIndex = 0
                                order.currentIndex = 0
                                analysis.currentIndex = 0
                                weight.currentIndex = 0
                            }
                        }

                        ControlLabel {
                            visible: analysis.visible
                            text: window.selectedView === "timeline" ? qsTr("Timeline metric") : qsTr("Finding rule")
                        }
                        ComboBox {
                            id: analysis
                            Layout.fillWidth: true
                            visible: window.selectedView === "timeline" || window.selectedView === "findings"
                            Accessible.name: window.selectedView === "timeline" ? qsTr("Timeline metric") : qsTr("Finding rule")
                            model: window.report.opened ? window.report.analyses(window.selectedView) : []
                        }
                        ControlLabel {
                            visible: perfEvent.visible
                            text: qsTr("Perf event")
                        }
                        ComboBox {
                            id: perfEvent
                            Layout.fillWidth: true
                            visible: window.canChoosePerfEvent
                            Accessible.name: qsTr("Perf event")
                            model: window.report.perfEvents
                        }
                        ControlLabel {
                            visible: search.visible
                            text: window.selectedView === "file.io" ? qsTr("Path contains") : qsTr("Event text contains")
                        }
                        TextField {
                            id: search
                            Layout.fillWidth: true
                            visible: window.canSearch
                            Accessible.name: window.selectedView === "file.io" ? qsTr("Path contains") : qsTr("Event text contains")
                            selectByMouse: true
                            placeholderText: qsTr("Any")
                        }
                        ControlLabel { visible: pid.visible; text: qsTr("Process ID") }
                        TextField {
                            id: pid
                            Layout.fillWidth: true
                            visible: window.canChoosePid
                            Accessible.name: qsTr("Process ID")
                            placeholderText: qsTr("Any PID")
                            selectByMouse: true
                        }
                        ControlLabel { visible: fromTime.visible; text: qsTr("Time window in ns") }
                        RowLayout {
                            Layout.fillWidth: true
                            visible: window.selectedView !== "overview" && window.selectedView !== "findings"
                            TextField {
                                id: fromTime
                                Layout.fillWidth: true
                                Layout.preferredWidth: 108
                                Accessible.name: qsTr("Start time in nanoseconds")
                                placeholderText: qsTr("Start")
                                selectByMouse: true
                            }
                            TextField {
                                id: toTime
                                Layout.fillWidth: true
                                Layout.preferredWidth: 108
                                Accessible.name: qsTr("Exclusive end time in nanoseconds")
                                placeholderText: qsTr("End (exclusive)")
                                selectByMouse: true
                            }
                        }
                        ControlLabel { visible: group.visible; text: qsTr("Group by") }
                        ComboBox {
                            id: group
                            objectName: "groupDimension"
                            Layout.fillWidth: true
                            visible: count > 1
                            Accessible.name: qsTr("Group by")
                            model: window.report.opened ? window.report.groups(window.selectedView) : []
                            onActivated: order.currentIndex = 0
                        }
                        ControlLabel { visible: target.visible; text: qsTr("Target coverage") }
                        RowLayout {
                            visible: window.groupName !== ""
                            Layout.fillWidth: true
                            ComboBox {
                                id: weight
                                objectName: "coverageMeasure"
                                Layout.fillWidth: true
                                Accessible.name: qsTr("Coverage measure")
                                textRole: "label"
                                valueRole: "key"
                                model: [
                                    { label: qsTr("Records"), key: "records" },
                                    ...(window.ioView ? [{ label: qsTr("Bytes"), key: "bytes" }] : []),
                                    ...(window.report.perf && window.selectedView === "cpu.hotspots"
                                        ? [{ label: qsTr("Period"), key: "period" }] : [])
                                ]
                            }
                            TextField {
                                id: target
                                objectName: "targetCoverage"
                                Layout.preferredWidth: 94
                                Accessible.name: qsTr("Target percentage")
                                placeholderText: qsTr("e.g. 80%")
                                selectByMouse: true
                            }
                        }
                        ControlLabel { visible: order.visible; text: qsTr("Sort by") }
                        ComboBox {
                            id: order
                            Layout.fillWidth: true
                            visible: count > 1 && !(window.groupName && target.text.trim())
                            Accessible.name: qsTr("Sort by")
                            textRole: "label"
                            valueRole: "key"
                            model: [
                                { label: qsTr("Default order"), key: "" },
                                ...(window.ioView && !window.groupName ? [{ label: qsTr("Earliest first"), key: "time_asc" }] : []),
                                ...(window.ioView ? [{ label: qsTr("Most bytes"), key: "bytes_desc" }] : []),
                                ...(window.durationAvailable ? [{ label: qsTr("Longest duration"), key: "duration_desc" }] : []),
                                ...(window.durationAvailable && window.groupName ? [{ label: qsTr("Highest P99"), key: "p99_desc" }] : []),
                                ...(window.groupName ? [{ label: qsTr("Most records"), key: "count_desc" }] : []),
                                ...(window.report.perf && window.selectedView === "cpu.hotspots"
                                    ? [{ label: qsTr("Highest period"), key: "period_desc" }] : [])
                            ]
                        }
                        RowLayout {
                            visible: window.selectedView !== "overview"
                            Layout.fillWidth: true
                            ControlLabel {
                                text: qsTr("Rows per page")
                                Layout.fillWidth: true
                            }
                            SpinBox {
                                id: rows
                                objectName: "pageSize"
                                Accessible.name: qsTr("Rows per page")
                                from: 1
                                to: 100
                                value: 25
                                editable: true
                            }
                        }
                    }
                }

                ActionButton {
                    id: runButton
                    Layout.fillWidth: true
                    enabled: window.report.opened && !window.report.busy
                    text: qsTr("Run query")
                    onClicked: window.submit()
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: "white"
            border.color: window.lineColor
            radius: 8

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 14
                spacing: 9

                RowLayout {
                    Layout.fillWidth: true
                    TabBar {
                        id: tabs
                        enabled: window.report.opened
                        Layout.fillWidth: true
                        Layout.minimumWidth: 180
                        Layout.maximumWidth: 285
                        TabButton { text: qsTr("Report") }
                        TabButton { text: qsTr("Markdown") }
                        TabButton { text: qsTr("View guide") }
                    }
                    Item { Layout.fillWidth: true }
                    Button {
                        text: qsTr("Copy")
                        enabled: window.report.opened
                        onClicked: window.report.copy()
                    }
                    Button {
                        text: qsTr("Save Markdown…")
                        enabled: window.report.opened && !window.report.busy
                        onClicked: saveDialog.open()
                    }
                }
                Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: window.lineColor }
                Label {
                    visible: window.report.error !== ""
                    Layout.fillWidth: true
                    color: "#9d2823"
                    wrapMode: Text.Wrap
                    text: window.report.error
                }
                Item {
                    Layout.fillWidth: true
                    Layout.fillHeight: true

                    ColumnLayout {
                        anchors.centerIn: parent
                        visible: !window.report.opened && !window.report.busy
                        Label {
                            Layout.alignment: Qt.AlignHCenter
                            text: qsTr("Open a capture to begin")
                            font.pixelSize: 23
                            font.weight: Font.DemiBold
                        }
                        Label {
                            Layout.alignment: Qt.AlignHCenter
                            text: qsTr("ETL, ETLI and Linux perf.data")
                            color: window.quietColor
                        }
                    }
                    ScrollView {
                        id: reportScroll
                        anchors.fill: parent
                        visible: window.report.opened
                        clip: true
                        contentWidth: tabs.currentIndex === 0
                            ? Math.max(availableWidth, window.report.previewWidth)
                            : tabs.currentIndex === 1 ? Math.max(availableWidth, document.implicitWidth)
                            : availableWidth

                        TextArea {
                            id: document
                            objectName: "reportDocument"
                            width: reportScroll.contentWidth
                            selectByMouse: true
                            readOnly: true
                            color: window.inkColor
                            font.family: tabs.currentIndex === 1 ? "monospace" : window.font.family
                            font.pixelSize: 14
                            wrapMode: tabs.currentIndex === 1 ? TextEdit.NoWrap : TextEdit.Wrap
                            textFormat: tabs.currentIndex === 0 ? TextEdit.MarkdownText : TextEdit.PlainText
                            text: tabs.currentIndex === 2
                                ? (window.report.opened ? window.report.describe(window.selectedView) : "") : window.report.markdown
                            padding: 12
                            background: null
                            onTextChanged: {
                                cursorPosition = 0
                                if (reportScroll.contentItem) {
                                    reportScroll.contentItem.contentX = 0
                                    reportScroll.contentItem.contentY = 0
                                }
                            }
                        }
                    }
                }
                Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: window.lineColor }
                RowLayout {
                    Layout.fillWidth: true
                    BusyIndicator {
                        running: window.report.busy
                        visible: running
                        Layout.preferredWidth: 28
                        Layout.preferredHeight: 28
                    }
                    Label {
                        Layout.fillWidth: true
                        color: window.quietColor
                        text: window.report.busy ? qsTr("Working…")
                            : window.report.opened ? qsTr("Page %1").arg(window.report.page) : ""
                    }
                    Button {
                        text: qsTr("Cancel")
                        visible: window.report.busy
                        onClicked: window.report.cancel()
                    }
                    Button {
                        text: qsTr("Previous")
                        enabled: tabs.currentIndex !== 2 && window.report.page > 1 && !window.report.busy
                        onClicked: window.report.previous()
                    }
                    Button {
                        text: qsTr("Next")
                        enabled: tabs.currentIndex !== 2 && window.report.hasNext && !window.report.busy
                        onClicked: window.report.next()
                    }
                }
            }
        }
    }
}
