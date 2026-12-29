import QtQuick
import QtQuick.Layouts
import QtQuick.Controls
import Quickshell
import Quickshell.Io
import "theme"

Item {
    id: root
    focus: true

    // Fail closed: "UNKNOWN" until a report parses, never a green shield
    property string threatLevel: "UNKNOWN"
    property string engineError: "Waiting for the first report"
    property string actionError: ""
    property var modules: []
    property var anomalousProcesses: []
    property var selectedModule: null
    property bool networkBlackoutActive: false
    // False when the engine could only infer the blackout from its own marker
    property bool networkBlackoutConfirmed: true
    property bool usbArmorEnabled: false
    property string selfIntegrityHash: ""

    readonly property string enginePath: {
        var raw = Qt.resolvedUrl(".").toString().replace(/^file:\/\//, "");
        try { raw = decodeURIComponent(raw); } catch (e) {}
        var parent = raw.replace(/\/qml\/?$/, "");
        return parent + "/sentinel-engine";
    }

    // Actions share one Process; queue them so a second click while the first
    // (e.g. a pkexec prompt) is still running is not silently dropped.
    property var actionQueue: []

    function runAction(cmd) {
        root.actionQueue = root.actionQueue.concat([cmd]);
        root.startNextAction();
    }

    function startNextAction() {
        if (actionProc.running || root.actionQueue.length === 0) return;
        actionProc.command = root.actionQueue[0];
        root.actionQueue = root.actionQueue.slice(1);
        actionProc.running = true;
    }

    property bool rescanPending: false

    // One colour per verdict; everything that is fine stays muted
    function statusColor(status) {
        if (status === "ALERT" || status === "CRITICAL" || status === "UNKNOWN") return Theme.accentDanger;
        if (status === "WARNING" || status === "ELEVATED") return Theme.accentWarning;
        return Theme.textMuted;
    }

    function itemColor(text) {
        var t = String(text || "");
        if (t.indexOf("[ALERT") === 0 || t.indexOf("[Critical]") === 0 || t.indexOf("[ERROR") === 0) return Theme.accentDanger;
        if (t.indexOf("[WARNING") === 0 || t.indexOf("[High]") === 0) return Theme.accentWarning;
        return Theme.textMain;
    }

    function refresh() {
        if (sentinelProc.running) {
            root.rescanPending = true;
            return;
        }
        sentinelProc.running = true;
    }

    function selectAdjacentModule(delta) {
        if (!root.modules || root.modules.length === 0) return;
        var idx = 0;
        if (root.selectedModule) {
            for (var i = 0; i < root.modules.length; i++) {
                if (root.modules[i].id === root.selectedModule.id) {
                    idx = i;
                    break;
                }
            }
        }
        var next = Math.max(0, Math.min(root.modules.length - 1, idx + delta));
        root.selectedModule = root.modules[next];
        modListView.positionViewAtIndex(next, ListView.Contain);
    }

    // Live updates (USB hot-plug, 20 s cycle) come from the engine daemon's cache
    readonly property string runtimeDir: {
        var rd = Quickshell.env("XDG_RUNTIME_DIR") || "";
        return rd.indexOf("/") === 0 ? rd : "";
    }
    readonly property string reportCachePath: runtimeDir !== "" ? runtimeDir + "/omarchy-security-sentinel/report.json" : ""

    // Refused whole when oversized instead of cut mid-JSON (which never parsed)
    function parseReport(raw) {
        var text = String(raw || "");
        if (text.length > 1048576) {
            root.markEngineError("Report too large (" + text.length + " bytes)");
            return null;
        }
        try {
            var d = JSON.parse(text);
            if (d && d.modules && d.threat_level) return d;
            root.markEngineError("Report is missing fields");
        } catch (e) {
            root.markEngineError("Report is not valid JSON");
        }
        return null;
    }

    function markEngineError(msg) {
        root.engineError = msg;
        root.threatLevel = "UNKNOWN";
    }

    function applyReport(data) {
        root.threatLevel = data.threat_level || "UNKNOWN";
        root.engineError = "";
        root.modules = data.modules || [];
        root.anomalousProcesses = data.ai_anomalies || [];
        root.networkBlackoutActive = !!data.network_blackout_active;
        root.networkBlackoutConfirmed = data.network_blackout_confirmed !== false;
        root.usbArmorEnabled = !!data.usb_armor_enabled;
        root.selfIntegrityHash = data.self_integrity_hash || "";

        if (!root.selectedModule && root.modules.length > 0) {
            root.selectedModule = root.modules[0];
        } else if (root.selectedModule) {
            var found = false;
            for (var i = 0; i < root.modules.length; i++) {
                if (root.modules[i].id === root.selectedModule.id) {
                    root.selectedModule = root.modules[i];
                    found = true;
                    break;
                }
            }
            if (!found) {
                root.selectedModule = root.modules.length > 0 ? root.modules[0] : null;
            }
        }
    }

    // Destructive actions (blackout, freeze, kill) need a second click within a few seconds
    property string armedAction: ""

    function confirmOrArm(key, action) {
        if (root.armedAction === key) {
            root.armedAction = "";
            disarmTimer.stop();
            action();
        } else {
            root.armedAction = key;
            disarmTimer.restart();
        }
    }

    Timer {
        id: disarmTimer
        interval: 4000
        onTriggered: root.armedAction = ""
    }

    function toggleBlackout() {
        root.runAction([root.enginePath, root.networkBlackoutActive ? "--resume-network" : "--panic-blackout"]);
    }

    function toggleUsbArmor() {
        root.runAction([root.enginePath, "--toggle-usb-armor"]);
    }

    // pid:start_time: the engine refuses a PID reused since the report was taken
    function processTarget(pid, startTime) {
        return String(pid) + (Number(startTime) > 0 ? ":" + String(startTime) : "");
    }

    function freezePid(pid, startTime) {
        root.runAction([root.enginePath, "--kernel-freeze", root.processTarget(pid, startTime)]);
    }

    function terminatePid(pid, startTime) {
        root.runAction([root.enginePath, "--kernel-terminate", root.processTarget(pid, startTime)]);
    }

    function toggleDot() {
        root.runAction([root.enginePath, "--toggle-dns"]);
    }

    function toggleGhostMac() {
        root.runAction([root.enginePath, "--toggle-ghost-mac"]);
    }

    function trustAllUsb() {
        root.runAction([root.enginePath, "--trust-all-usb"]);
    }

    function resetCanaries() {
        root.runAction([root.enginePath, "--reset-canaries"]);
    }

    function scrubDownloads() {
        root.runAction([root.enginePath, "--scrub-downloads"]);
    }

    Keys.onPressed: function(event) {
        if (event.key === Qt.Key_R) {
            root.refresh();
            event.accepted = true;
        } else if (event.key === Qt.Key_Down || event.key === Qt.Key_J) {
            root.selectAdjacentModule(1);
            event.accepted = true;
        } else if (event.key === Qt.Key_Up || event.key === Qt.Key_K) {
            root.selectAdjacentModule(-1);
            event.accepted = true;
        }
    }

    Process {
        id: sentinelProc
        command: [root.enginePath, "--json"]
        onExited: function(code) {
            if (code !== 0) root.markEngineError("Engine exited with code " + code);
            if (root.rescanPending) {
                root.rescanPending = false;
                root.refresh();
            }
        }
        stdout: StdioCollector {
            waitForEnd: true
            onStreamFinished: {
                var d = root.parseReport(text);
                if (d) root.applyReport(d);
            }
        }
    }

    Process {
        id: actionProc
        // Failed actions exit 1 with an InterventionResult on stdout or a message on stderr
        property string output: ""
        property string errorOutput: ""
        stdout: StdioCollector {
            waitForEnd: true
            onStreamFinished: actionProc.output = String(text || "")
        }
        stderr: StdioCollector {
            waitForEnd: true
            onStreamFinished: actionProc.errorOutput = String(text || "")
        }
        onStarted: {
            actionProc.output = "";
            actionProc.errorOutput = "";
            root.actionError = "";
        }
        onExited: function(code) {
            if (code !== 0) {
                var msg = "Action failed";
                try {
                    var r = JSON.parse(actionProc.output.slice(0, 16384));
                    if (r && r.message) msg = String(r.message);
                } catch (e) {
                    var errText = actionProc.errorOutput.trim().slice(0, 512);
                    if (errText !== "") msg = errText;
                }
                root.actionError = msg;
            }
            root.refresh();
            root.startNextAction();
        }
    }

    // Shares the panel's daemon when one already runs (flock single instance)
    Process {
        id: daemonProc
        command: [root.enginePath, "--daemon"]
        running: root.reportCachePath !== ""
    }

    FileView {
        id: reportView
        path: root.reportCachePath
        watchChanges: true
        printErrors: false
        // A stale, missing or unreadable cache means the daemon is not keeping up:
        // fall back to a direct scan so the dashboard never shows old data as live
        // An invalid cache does not rescan: our own --json run rewrites it, which
        // would fire this again and loop on back-to-back full scans
        onLoaded: {
            var raw = String(text() || "");
            if (raw === "") {
                root.refresh();
                return;
            }
            var d = root.parseReport(raw);
            if (!d) return;
            var age = Date.now() / 1000 - Number(d.generated_at || 0);
            if (age >= 0 && age <= 60) {
                root.applyReport(d);
            } else {
                // Nobody keeps the cache fresh: start our daemon and scan once
                if (!daemonProc.running && root.reportCachePath !== "") daemonProc.running = true;
                root.refresh();
            }
        }
        onLoadFailed: root.refresh()
        onFileChanged: reload()
    }

    Timer {
        interval: 20000
        running: root.reportCachePath !== ""
        repeat: true
        onTriggered: reportView.reload()
    }

    Component.onCompleted: refresh()

    Component.onDestruction: {
        disarmTimer.stop();
        if (sentinelProc.running) sentinelProc.running = false;
        if (actionProc.running) actionProc.running = false;
        if (daemonProc.running) daemonProc.running = false;
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 14

        // Header Bar
        Rectangle {
            Layout.fillWidth: true
            Layout.minimumHeight: 68
            implicitHeight: Math.max(68, headerRow.implicitHeight + 20)
            radius: Theme.radiusMd
            color: Theme.bgSurface
            border.color: Theme.border
            border.width: 1
            clip: true

            RowLayout {
                id: headerRow
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 16
                anchors.topMargin: 10
                anchors.bottomMargin: 10
                spacing: 12

                Text {
                    textFormat: Text.PlainText
                    text: (root.threatLevel === "CRITICAL" || root.threatLevel === "UNKNOWN") ? Theme.iconShieldAlert : (root.threatLevel === "ELEVATED" ? Theme.iconShield : Theme.iconShieldCheck)
                    font.family: Theme.iconFont
                    font.pixelSize: 24
                    color: root.threatLevel === "ZERO" ? Theme.textMain : root.statusColor(root.threatLevel)
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    spacing: 2

                    Text {
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        text: "Security Sentinel"
                        font.family: Theme.fontFamily
                        font.pixelSize: 15
                        font.bold: true
                        color: Theme.textMain
                        elide: Text.ElideRight
                    }
                    Text {
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        visible: root.engineError !== "" || root.actionError !== ""
                        text: root.actionError !== "" ? root.actionError : root.engineError
                        font.family: Theme.fontFamily
                        font.pixelSize: 11
                        color: Theme.accentDanger
                        elide: Text.ElideRight
                    }
                    Text {
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        text: "integrity " + (root.selfIntegrityHash && root.selfIntegrityHash !== "UNVERIFIED" ? root.selfIntegrityHash.substring(0, 12) : "unverified")
                        font.family: Theme.monoFont
                        font.pixelSize: 11
                        color: Theme.textMuted
                        elide: Text.ElideRight
                    }
                }

                // Panic Blackout Button
                Rectangle {
                    height: 32
                    implicitWidth: blackoutRow.implicitWidth + 20
                    radius: Theme.radiusSm
                    color: blackoutArea.containsMouse ? Theme.bgCardHover : "transparent"
                    border.color: (root.networkBlackoutActive || root.armedAction === "blackout") ? Theme.accentDanger : Theme.border
                    border.width: 1

                    RowLayout {
                        id: blackoutRow
                        anchors.centerIn: parent
                        spacing: 6

                        Text {
                            textFormat: Text.PlainText
                            text: root.networkBlackoutActive ? Theme.iconShieldAlert : Theme.iconShield
                            font.family: Theme.iconFont
                            font.pixelSize: 12
                            color: root.networkBlackoutActive ? Theme.accentDanger : Theme.textMuted
                        }

                        Text {
                            textFormat: Text.PlainText
                            text: root.networkBlackoutActive
                                  ? (root.networkBlackoutConfirmed ? "Resume network" : "Resume network (unconfirmed)")
                                  : (root.armedAction === "blackout" ? "Click again to cut all network" : "Panic blackout")
                            font.family: Theme.fontFamily
                            font.pixelSize: 11
                            color: (root.networkBlackoutActive || root.armedAction === "blackout") ? Theme.accentDanger : Theme.textMain
                        }
                    }

                    MouseArea {
                        id: blackoutArea
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: {
                            // Resuming is always safe; cutting the network asks first
                            if (root.networkBlackoutActive) root.toggleBlackout();
                            else root.confirmOrArm("blackout", root.toggleBlackout);
                        }
                    }
                }

                Text {
                    textFormat: Text.PlainText
                    text: "threat " + root.threatLevel.toLowerCase()
                    font.family: Theme.monoFont
                    font.pixelSize: 12
                    font.bold: root.threatLevel !== "ZERO"
                    color: root.statusColor(root.threatLevel)
                }

                // Refresh Button
                Rectangle {
                    width: 36
                    height: 36
                    radius: Theme.radiusSm
                    color: refreshArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                    border.color: Theme.border
                    border.width: 1

                    Text {
                        textFormat: Text.PlainText
                        anchors.centerIn: parent
                        text: Theme.iconRefresh
                        font.family: Theme.iconFont
                        font.pixelSize: 14
                        color: Theme.textMain
                    }

                    MouseArea {
                        id: refreshArea
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.refresh()
                    }
                }
            }
        }

        // Main Layout: Subsystems List (Left) + Detail & Process Monitor (Right)
        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 14

            // Left Column: 9 Subsystem Modules
            Rectangle {
                Layout.preferredWidth: 380
                Layout.minimumWidth: 260
                Layout.fillHeight: true
                radius: Theme.radiusMd
                color: Theme.bgSurface
                border.color: Theme.border
                border.width: 1
                clip: true

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 14
                    spacing: 10

                    Text {
                        textFormat: Text.PlainText
                        text: "MODULES"
                        font.family: Theme.fontFamily
                        font.pixelSize: 11
                        font.bold: true
                        font.letterSpacing: 1.0
                        color: Theme.textMuted
                    }

                    Text {
                        visible: root.modules.length === 0
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        text: root.engineError !== "" ? root.engineError : "Waiting for sentinel-engine..."
                        font.family: Theme.fontFamily
                        font.pixelSize: 11
                        color: Theme.textMuted
                        wrapMode: Text.WordWrap
                    }

                    ListView {
                        id: modListView
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 6
                        model: root.modules
                        boundsBehavior: Flickable.StopAtBounds

                        delegate: Rectangle {
                            width: modListView.width
                            height: 48
                            clip: true
                            readonly property bool selected: root.selectedModule && root.selectedModule.id === modelData.id
                            color: selected ? Theme.bgCard : (modRowArea.containsMouse ? Theme.bgCardHover : "transparent")
                            border.color: selected ? Theme.accent : "transparent"
                            border.width: 1

                            MouseArea {
                                id: modRowArea
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.selectedModule = modelData
                            }

                            RowLayout {
                                anchors.fill: parent
                                anchors.margins: 10
                                spacing: 10

                                Text {
                                    textFormat: Text.PlainText
                                    // ALERT used to render as a green check
                                    text: (modelData.status === "ALERT" || modelData.status === "WARNING") ? Theme.iconShieldAlert : Theme.iconShieldCheck
                                    font.family: Theme.iconFont
                                    font.pixelSize: 14
                                    color: root.statusColor(modelData.status)
                                }

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    spacing: 2

                                    Text {
                                        textFormat: Text.PlainText
                                        Layout.fillWidth: true
                                        text: modelData.name || ""
                                        font.family: Theme.fontFamily
                                        font.pixelSize: 11
                                        font.bold: true
                                        color: Theme.textMain
                                        elide: Text.ElideRight
                                    }

                                    Text {
                                        textFormat: Text.PlainText
                                        Layout.fillWidth: true
                                        text: modelData.summary || ""
                                        font.family: Theme.monoFont
                                        font.pixelSize: 10
                                        color: Theme.textMuted
                                        elide: Text.ElideRight
                                    }
                                }

                                Text {
                                    textFormat: Text.PlainText
                                    text: String(modelData.status || "").toLowerCase()
                                    font.family: Theme.monoFont
                                    font.pixelSize: 10
                                    color: root.statusColor(modelData.status)
                                }
                            }
                        }
                    }
                }
            }

            // Right Column: Module Details & Process Telemetry
            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                radius: Theme.radiusMd
                color: Theme.bgSurface
                border.color: Theme.border
                border.width: 1
                clip: true

                Text {
                    anchors.centerIn: parent
                    visible: root.selectedModule === null
                    textFormat: Text.PlainText
                    text: root.modules.length === 0 ? "Waiting for subsystem report..." : "Select a module to inspect details"
                    font.family: Theme.fontFamily
                    font.pixelSize: 12
                    color: Theme.textMuted
                }

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 16
                    spacing: 12
                    visible: root.selectedModule !== null

                    // Header for Selected Module
                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8

                        ColumnLayout {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            spacing: 2
                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: root.selectedModule ? root.selectedModule.name : ""
                                font.family: Theme.fontFamily
                                font.pixelSize: 15
                                font.bold: true
                                color: Theme.textMain
                                elide: Text.ElideRight
                            }
                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: root.selectedModule ? root.selectedModule.detail : ""
                                font.family: Theme.fontFamily
                                font.pixelSize: 11
                                color: Theme.textMuted
                                wrapMode: Text.WordWrap
                            }
                        }

                        // Specific Subsystem Controls (DoT, Ghost MAC)
                        Rectangle {
                            height: 30
                            implicitWidth: dotBtnRow.implicitWidth + 16
                            radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "dns"
                            color: dotBtnArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border
                            border.width: 1

                            RowLayout {
                                id: dotBtnRow
                                anchors.centerIn: parent
                                spacing: 6
                                Text { textFormat: Text.PlainText; text: Theme.iconLock; font.family: Theme.iconFont; font.pixelSize: 11; color: Theme.textMuted }
                                Text { textFormat: Text.PlainText; text: "Toggle DNS-over-TLS"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            }

                            MouseArea {
                                id: dotBtnArea
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.toggleDot()
                            }
                        }

                        Rectangle {
                            height: 30
                            implicitWidth: macBtnRow.implicitWidth + 16
                            radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "ghost_mac"
                            color: macBtnArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border
                            border.width: 1

                            RowLayout {
                                id: macBtnRow
                                anchors.centerIn: parent
                                spacing: 6
                                Text { textFormat: Text.PlainText; text: Theme.iconNetwork; font.family: Theme.iconFont; font.pixelSize: 11; color: Theme.textMuted }
                                Text { textFormat: Text.PlainText; text: "Toggle MAC randomization"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            }

                            MouseArea {
                                id: macBtnArea
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.toggleGhostMac()
                            }
                        }

                        Rectangle {
                            height: 30
                            implicitWidth: usbArmorBtnRow.implicitWidth + 16
                            radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "badusb"
                            color: usbArmorBtnArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: root.usbArmorEnabled ? Theme.accent : Theme.border
                            border.width: 1

                            RowLayout {
                                id: usbArmorBtnRow
                                anchors.centerIn: parent
                                spacing: 6
                                Text {
                                    textFormat: Text.PlainText
                                    text: Theme.iconShield
                                    font.family: Theme.iconFont
                                    font.pixelSize: 11
                                    color: root.usbArmorEnabled ? Theme.accent : Theme.textMuted
                                }
                                Text {
                                    textFormat: Text.PlainText
                                    text: root.usbArmorEnabled ? "USB Armor on" : "USB Armor off"
                                    font.family: Theme.fontFamily
                                    font.pixelSize: 11
                                    color: Theme.textMain
                                }
                            }

                            MouseArea {
                                id: usbArmorBtnArea
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.toggleUsbArmor()
                            }
                        }

                        Rectangle {
                            height: 30
                            implicitWidth: usbBtnRow.implicitWidth + 16
                            radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "badusb"
                            color: usbBtnArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border
                            border.width: 1

                            RowLayout {
                                id: usbBtnRow
                                anchors.centerIn: parent
                                spacing: 6
                                Text { textFormat: Text.PlainText; text: Theme.iconUsb; font.family: Theme.iconFont; font.pixelSize: 11; color: Theme.textMuted }
                                Text { textFormat: Text.PlainText; text: "Trust connected"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            }

                            MouseArea {
                                id: usbBtnArea
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.trustAllUsb()
                            }
                        }

                        Rectangle {
                            height: 30
                            implicitWidth: tripBtnRow.implicitWidth + 16
                            radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "tripwire"
                            color: tripBtnArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border
                            border.width: 1

                            RowLayout {
                                id: tripBtnRow
                                anchors.centerIn: parent
                                spacing: 6
                                Text { textFormat: Text.PlainText; text: Theme.iconShield; font.family: Theme.iconFont; font.pixelSize: 11; color: Theme.textMuted }
                                Text { textFormat: Text.PlainText; text: "Reset canaries"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            }

                            MouseArea {
                                id: tripBtnArea
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.resetCanaries()
                            }
                        }

                        Rectangle {
                            height: 30
                            implicitWidth: opsecBtnRow.implicitWidth + 16
                            radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "opsec"
                            color: opsecBtnArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border
                            border.width: 1

                            RowLayout {
                                id: opsecBtnRow
                                anchors.centerIn: parent
                                spacing: 6
                                Text { textFormat: Text.PlainText; text: Theme.iconTrash; font.family: Theme.iconFont; font.pixelSize: 11; color: Theme.textMuted }
                                Text { textFormat: Text.PlainText; text: "Scrub Downloads"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            }

                            MouseArea {
                                id: opsecBtnArea
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.scrubDownloads()
                            }
                        }
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        height: 1
                        color: Theme.border
                    }

                    // Process Threat Alerts (Shown if AI Behavior module selected)
                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 6
                        visible: root.selectedModule && root.selectedModule.id === "ai_behavior" && root.anomalousProcesses.length > 0

                        Text {
                            textFormat: Text.PlainText
                            text: "SUSPICIOUS PROCESSES"
                            font.family: Theme.fontFamily
                            font.pixelSize: 11
                            font.bold: true
                            font.letterSpacing: 1.0
                            color: Theme.accentWarning
                        }

                        Repeater {
                            model: root.anomalousProcesses
                            delegate: Rectangle {
                                Layout.fillWidth: true
                                height: 50
                                radius: Theme.radiusSm
                                color: Theme.bgCard
                                border.color: Theme.border
                                border.width: 1
                                clip: true

                                RowLayout {
                                    anchors.fill: parent
                                    anchors.margins: 10
                                    spacing: 10

                                    Text {
                                        Layout.maximumWidth: 240
                                        textFormat: Text.PlainText
                                        text: "PID " + modelData.pid + " • " + (modelData.name || "")
                                        font.family: Theme.monoFont
                                        font.pixelSize: 11
                                        font.bold: true
                                        color: Theme.textMain
                                        elide: Text.ElideRight
                                    }

                                    Text {
                                        Layout.fillWidth: true
                                        Layout.minimumWidth: 0
                                        textFormat: Text.PlainText
                                        text: modelData.reasons ? modelData.reasons.join(", ") : ""
                                        font.family: Theme.fontFamily
                                        font.pixelSize: 11
                                        color: Theme.textMuted
                                        elide: Text.ElideRight
                                    }

                                    // Freeze Action
                                    Rectangle {
                                        height: 26
                                        implicitWidth: freezeText.implicitWidth + 24
                                        radius: Theme.radiusSm
                                        color: freezeArea.containsMouse ? Theme.bgCardHover : Theme.bgDark
                                        border.color: root.armedAction === "freeze:" + modelData.pid ? Theme.accentWarning : Theme.border
                                        border.width: 1

                                        RowLayout {
                                            anchors.centerIn: parent
                                            spacing: 4
                                            Text { textFormat: Text.PlainText; text: Theme.iconSnowflake; font.family: Theme.iconFont; font.pixelSize: 10; color: Theme.accent }
                                            Text { textFormat: Text.PlainText; id: freezeText; text: root.armedAction === "freeze:" + modelData.pid ? "Confirm freeze?" : "Freeze"; font.family: Theme.fontFamily; font.pixelSize: 10; color: Theme.textMain }
                                        }

                                        MouseArea {
                                            id: freezeArea
                                            anchors.fill: parent
                                            hoverEnabled: true
                                            cursorShape: Qt.PointingHandCursor
                                            onClicked: {
                                                var pid = modelData.pid;
                                                var start = modelData.start_time;
                                                root.confirmOrArm("freeze:" + pid, function() { root.freezePid(pid, start); });
                                            }
                                        }
                                    }

                                    // Terminate Action
                                    Rectangle {
                                        height: 26
                                        implicitWidth: termText.implicitWidth + 24
                                        radius: Theme.radiusSm
                                        color: termArea.containsMouse ? Theme.bgCardHover : Theme.bgDark
                                        border.color: root.armedAction === "kill:" + modelData.pid ? Theme.accentDanger : Theme.border
                                        border.width: 1

                                        RowLayout {
                                            anchors.centerIn: parent
                                            spacing: 4
                                            Text { textFormat: Text.PlainText; text: Theme.iconTrash; font.family: Theme.iconFont; font.pixelSize: 10; color: Theme.accentDanger }
                                            Text { textFormat: Text.PlainText; id: termText; text: root.armedAction === "kill:" + modelData.pid ? "Confirm kill?" : "Kill"; font.family: Theme.fontFamily; font.pixelSize: 10; color: Theme.accentDanger }
                                        }

                                        MouseArea {
                                            id: termArea
                                            anchors.fill: parent
                                            hoverEnabled: true
                                            cursorShape: Qt.PointingHandCursor
                                            onClicked: {
                                                var pid = modelData.pid;
                                                var start = modelData.start_time;
                                                root.confirmOrArm("kill:" + pid, function() { root.terminatePid(pid, start); });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Text {
                        visible: itemsListView.count === 0
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        text: "No items reported for this module."
                        font.family: Theme.monoFont
                        font.pixelSize: 11
                        color: Theme.textMuted
                    }

                    // Module Telemetry Items List
                    ListView {
                        id: itemsListView
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 6
                        boundsBehavior: Flickable.StopAtBounds
                        model: (root.selectedModule && root.selectedModule.items) ? root.selectedModule.items : []

                        // Plain rows: alerts/warnings are coloured, the rest reads as normal text
                        delegate: Text {
                            width: itemsListView.width
                            textFormat: Text.PlainText
                            text: String(modelData || "")
                            font.family: Theme.monoFont
                            font.pixelSize: 11
                            color: root.itemColor(modelData)
                            wrapMode: Text.WrapAnywhere
                        }
                    }
                }
            }
        }
    }
}
