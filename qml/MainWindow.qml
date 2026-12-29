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
    property string actionSuccess: ""
    property var modules: []
    property var anomalousProcesses: []
    property var selectedModule: null
    property bool networkBlackoutActive: false
    property bool networkBlackoutConfirmed: true
    property bool usbArmorEnabled: false
    property string selfIntegrityHash: ""
    property int hardeningScore: 0
    property var hardeningChecks: []
    property var quarantinableIps: []
    property bool omablockBridgeActive: false
    property bool omablockLiveDns: false

    // 4-tab layout: 0 = Overview, 1 = Timeline, 2 = Hardening & FIM, 3 = OpSec Studio
    property int currentTab: 0
    property bool timelineVerified: true
    property bool timelineLoaded: false
    property var timelineRecords: []
    property string timelineFilter: "ALL"

    readonly property var filteredTimeline: {
        var out = [];
        if (!root.timelineRecords) return out;
        for (var i = root.timelineRecords.length - 1; i >= 0; i--) {
            var r = root.timelineRecords[i];
            if (!r) continue;
            if (root.timelineFilter === "ALL") {
                out.push(r);
            } else if (root.timelineFilter === "OMABLOCK") {
                if (String(r.module || "") === "omablock-bridge") out.push(r);
            } else if (String(r.severity || "").toUpperCase() === root.timelineFilter) {
                out.push(r);
            }
        }
        return out;
    }

    readonly property var persistenceModule: {
        if (!root.modules) return null;
        for (var i = 0; i < root.modules.length; i++) {
            if (root.modules[i] && root.modules[i].id === "persistence") return root.modules[i];
        }
        return null;
    }

    readonly property string enginePath: {
        var raw = Qt.resolvedUrl(".").toString().replace(/^file:\/\//, "");
        try { raw = decodeURIComponent(raw); } catch (e) {}
        var parent = raw.replace(/\/qml\/?$/, "");
        return parent + "/sentinel-engine";
    }

    readonly property string exportDir: {
        var docs = Quickshell.env("XDG_DOCUMENTS_DIR") || "";
        if (docs.indexOf("/") === 0) return docs;
        var st = Quickshell.env("XDG_STATE_HOME") || "";
        if (st.indexOf("/") === 0) return st + "/omarchy/security-sentinel";
        var home = Quickshell.env("HOME") || "";
        return home.indexOf("/") === 0 ? home + "/.local/state/omarchy/security-sentinel" : "";
    }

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

    function switchTab(idx) {
        root.currentTab = idx;
        if (idx === 1) root.loadTimeline();
    }

    function refresh() {
        if (sentinelProc.running) {
            root.rescanPending = true;
            return;
        }
        sentinelProc.running = true;
    }

    function loadTimeline() {
        if (!timelineProc.running) timelineProc.running = true;
    }

    function exportReport(ext) {
        if (root.exportDir === "") {
            root.actionError = "Export directory unavailable (XDG_DOCUMENTS_DIR / HOME unset)";
            return;
        }
        var stamp = Math.floor(Date.now() / 1000);
        root.runAction([root.enginePath, "--export-report", root.exportDir + "/sentinel-report-" + stamp + "." + ext]);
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

    readonly property string runtimeDir: {
        var rd = Quickshell.env("XDG_RUNTIME_DIR") || "";
        return rd.indexOf("/") === 0 ? rd : "";
    }
    readonly property string reportCachePath: runtimeDir !== "" ? runtimeDir + "/omarchy-security-sentinel/report.json" : ""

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
        root.hardeningScore = Number(data.hardening_score) || 0;
        root.hardeningChecks = data.hardening_checks || [];
        root.quarantinableIps = data.quarantinable_ips || [];
        root.omablockBridgeActive = !!data.omablock_bridge_active;
        root.omablockLiveDns = !!data.omablock_live_dns;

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

    function approvePersistence() {
        root.runAction([root.enginePath, "--approve-persistence"]);
    }

    function applyHardening() {
        root.runAction([root.enginePath, "--apply-hardening"]);
    }

    function rollbackHardening() {
        root.runAction([root.enginePath, "--rollback-hardening"]);
    }

    function quarantineIp(ip) {
        root.runAction([root.enginePath, "--quarantine-ip", String(ip)]);
    }

    function scrubDownloads() {
        root.runAction([root.enginePath, "--scrub-downloads"]);
    }

    function scrubClipboard() {
        root.runAction([root.enginePath, "--scrub-clipboard"]);
    }

    function openFilePicker() {
        if (!pickFileProc.running) pickFileProc.running = true;
    }

    function cleanFiles(fileList) {
        if (!fileList || fileList.length === 0) return;
        var cmd = [root.enginePath, "--clean-files"];
        for (var i = 0; i < fileList.length; i++) {
            var f = String(fileList[i] || "");
            if (f.length > 0) cmd.push(f);
        }
        if (cmd.length > 2) root.runAction(cmd);
    }

    Keys.onPressed: function(event) {
        if (event.key === Qt.Key_R) {
            root.refresh();
            event.accepted = true;
        } else if (event.key === Qt.Key_1) {
            root.switchTab(0);
            event.accepted = true;
        } else if (event.key === Qt.Key_2) {
            root.switchTab(1);
            event.accepted = true;
        } else if (event.key === Qt.Key_3) {
            root.switchTab(2);
            event.accepted = true;
        } else if (event.key === Qt.Key_4) {
            root.switchTab(3);
            event.accepted = true;
        } else if (root.currentTab === 0 && (event.key === Qt.Key_Down || event.key === Qt.Key_J)) {
            root.selectAdjacentModule(1);
            event.accepted = true;
        } else if (root.currentTab === 0 && (event.key === Qt.Key_Up || event.key === Qt.Key_K)) {
            root.selectAdjacentModule(-1);
            event.accepted = true;
        }
    }

    Process {
        id: pickFileProc
        command: ["zenity", "--file-selection", "--multiple", "--separator=\n", "--file-filter=Supported | *.jpg *.jpeg *.png *.webp *.svg *.pdf *.JPG *.JPEG *.PNG *.WEBP *.SVG *.PDF", "--title=OpSec Studio: Select Files to Scrub Metadata"]
        onExited: function(code) {
            if (code !== 0 && code !== 1) root.actionError = "File picker failed (is zenity installed?)";
        }
        stdout: StdioCollector {
            waitForEnd: true
            onStreamFinished: {
                var raw = String(text || "").trim();
                if (raw.length > 0) root.cleanFiles(raw.split("\n"));
            }
        }
    }

    Process {
        id: timelineProc
        command: [root.enginePath, "--timeline"]
        stdout: StdioCollector {
            waitForEnd: true
            onStreamFinished: {
                try {
                    var d = JSON.parse(String(text || "{}"));
                    root.timelineVerified = d.verified === true;
                    root.timelineRecords = d.records || [];
                    root.timelineLoaded = true;
                } catch (e) {
                    root.timelineVerified = false;
                    root.timelineLoaded = true;
                }
            }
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
            root.actionSuccess = "";
        }
        onExited: function(code) {
            var parsedMsg = "";
            try {
                var r = JSON.parse(actionProc.output.slice(0, 16384));
                if (r && r.message) parsedMsg = String(r.message);
            } catch (e) {}
            if (code !== 0) {
                var msg = parsedMsg !== "" ? parsedMsg : actionProc.errorOutput.trim().slice(0, 512);
                root.actionError = msg !== "" ? msg : "Action failed";
            } else {
                var okMsg = parsedMsg !== "" ? parsedMsg : actionProc.output.trim().slice(0, 200);
                if (okMsg !== "") root.actionSuccess = okMsg;
            }
            root.refresh();
            if (root.currentTab === 1) root.loadTimeline();
            root.startNextAction();
        }
    }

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
        if (timelineProc.running) timelineProc.running = false;
        if (pickFileProc.running) pickFileProc.running = false;
    }

    DropArea {
        anchors.fill: parent
        onEntered: function(drag) {
            if (drag.hasUrls) drag.acceptProposedAction();
        }
        onDropped: function(drop) {
            if (!drop.hasUrls) return;
            var files = [];
            for (var i = 0; i < drop.urls.length; i++) {
                var urlStr = drop.urls[i].toString();
                if (urlStr.indexOf("file://") !== 0) continue;
                var rawPath = urlStr.replace(/^file:\/\//, "").split("?")[0].split("#")[0];
                try {
                    var decoded = decodeURIComponent(rawPath);
                    if (decoded.indexOf("/") === 0 && decoded.indexOf("\0") === -1) files.push(decoded);
                } catch (e) {}
            }
            if (files.length > 0) root.cleanFiles(files);
        }
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 12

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
                spacing: 10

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
                        text: "Security Sentinel v2.0"
                        font.family: Theme.fontFamily
                        font.pixelSize: 15
                        font.bold: true
                        color: Theme.textMain
                        elide: Text.ElideRight
                    }
                    Text {
                        Layout.fillWidth: true
                        textFormat: Text.PlainText
                        visible: root.engineError !== "" || root.actionError !== "" || root.actionSuccess !== ""
                        text: root.actionError !== "" ? root.actionError : (root.engineError !== "" ? root.engineError : root.actionSuccess)
                        font.family: Theme.fontFamily
                        font.pixelSize: 11
                        color: (root.engineError !== "" || root.actionError !== "") ? Theme.accentDanger : Theme.accentSuccess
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

                // Hardening Score Pill
                Rectangle {
                    height: 30
                    implicitWidth: hardPillText.implicitWidth + 16
                    radius: Theme.radiusSm
                    color: Theme.bgCard
                    border.color: root.hardeningScore >= 80 ? Theme.accentSuccess : Theme.accentWarning
                    border.width: 1
                    Text {
                        id: hardPillText
                        anchors.centerIn: parent
                        textFormat: Text.PlainText
                        text: "Hardening " + root.hardeningScore + "/100"
                        font.family: Theme.monoFont
                        font.pixelSize: 11
                        color: root.hardeningScore >= 80 ? Theme.accentSuccess : Theme.accentWarning
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.switchTab(2)
                    }
                }

                // OmaBlock Bridge Pill
                Rectangle {
                    height: 30
                    implicitWidth: obPillText.implicitWidth + 16
                    radius: Theme.radiusSm
                    color: Theme.bgCard
                    border.color: root.omablockBridgeActive ? Theme.accent : Theme.border
                    border.width: 1
                    Text {
                        id: obPillText
                        anchors.centerIn: parent
                        textFormat: Text.PlainText
                        text: root.omablockBridgeActive ? (root.omablockLiveDns ? "OmaBlock: Live DNS" : "OmaBlock: Active") : "OmaBlock: Offline"
                        font.family: Theme.monoFont
                        font.pixelSize: 11
                        color: root.omablockBridgeActive ? Theme.accent : Theme.textMuted
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: {
                            root.timelineFilter = "OMABLOCK";
                            root.switchTab(1);
                        }
                    }
                }

                // Panic Blackout Button
                Rectangle {
                    height: 32
                    implicitWidth: blackoutRow.implicitWidth + 18
                    radius: Theme.radiusSm
                    color: blackoutArea.containsMouse ? Theme.bgCardHover : "transparent"
                    border.color: (root.networkBlackoutActive || root.armedAction === "blackout") ? Theme.accentDanger : Theme.border
                    border.width: 1

                    RowLayout {
                        id: blackoutRow
                        anchors.centerIn: parent
                        spacing: 6
                        Text { textFormat: Text.PlainText; text: root.networkBlackoutActive ? Theme.iconShieldAlert : Theme.iconShield; font.family: Theme.iconFont; font.pixelSize: 12; color: root.networkBlackoutActive ? Theme.accentDanger : Theme.textMuted }
                        Text {
                            textFormat: Text.PlainText
                            text: root.networkBlackoutActive
                                  ? (root.networkBlackoutConfirmed ? "Resume network" : "Resume (unconfirmed)")
                                  : (root.armedAction === "blackout" ? "Click again to cut" : "Panic blackout")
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

                Rectangle {
                    width: 34
                    height: 34
                    radius: Theme.radiusSm
                    color: refreshArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                    border.color: Theme.border
                    border.width: 1
                    Text { textFormat: Text.PlainText; anchors.centerIn: parent; text: Theme.iconRefresh; font.family: Theme.iconFont; font.pixelSize: 14; color: Theme.textMain }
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

        // 4-Tab Bar
        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            Repeater {
                model: ["Overview (11)", "Timeline", "Hardening & FIM", "OpSec Studio"]
                delegate: Rectangle {
                    Layout.fillWidth: true
                    height: 34
                    radius: Theme.radiusSm
                    color: root.currentTab === index ? Theme.bgCard : (tabMouse.containsMouse ? Theme.bgCardHover : Theme.bgSurface)
                    border.color: root.currentTab === index ? Theme.accent : Theme.border
                    border.width: 1

                    Text {
                        anchors.centerIn: parent
                        textFormat: Text.PlainText
                        text: String(modelData)
                        font.family: Theme.fontFamily
                        font.pixelSize: 12
                        font.bold: root.currentTab === index
                        color: root.currentTab === index ? Theme.textMain : Theme.textMuted
                    }

                    MouseArea {
                        id: tabMouse
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.switchTab(index)
                    }
                }
            }
        }

        // ===== TAB 0: OVERVIEW =====
        RowLayout {
            visible: root.currentTab === 0
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 14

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

                        Rectangle {
                            height: 30; implicitWidth: dotBtnLbl.implicitWidth + 20; radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "dns"
                            color: dotBtnArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border; border.width: 1
                            Text { id: dotBtnLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Toggle DoT"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            MouseArea { id: dotBtnArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: root.toggleDot() }
                        }

                        Rectangle {
                            height: 30; implicitWidth: macBtnLbl.implicitWidth + 20; radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "ghost_mac"
                            color: macBtnArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border; border.width: 1
                            Text { id: macBtnLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Toggle MAC"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            MouseArea { id: macBtnArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: root.toggleGhostMac() }
                        }

                        Rectangle {
                            height: 30; implicitWidth: usbArmorLbl.implicitWidth + 20; radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "badusb"
                            color: usbArmorArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: root.usbArmorEnabled ? Theme.accent : Theme.border; border.width: 1
                            Text { id: usbArmorLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: root.usbArmorEnabled ? "USB Armor on" : "USB Armor off"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            MouseArea { id: usbArmorArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: root.toggleUsbArmor() }
                        }

                        Rectangle {
                            height: 30; implicitWidth: usbTrustLbl.implicitWidth + 20; radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "badusb"
                            color: usbTrustArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border; border.width: 1
                            Text { id: usbTrustLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Trust connected"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            MouseArea { id: usbTrustArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: root.trustAllUsb() }
                        }

                        Rectangle {
                            height: 30; implicitWidth: tripLbl.implicitWidth + 20; radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "tripwire"
                            color: tripArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border; border.width: 1
                            Text { id: tripLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Reset canaries"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            MouseArea { id: tripArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: root.resetCanaries() }
                        }

                        Rectangle {
                            height: 30; implicitWidth: fimLbl.implicitWidth + 20; radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "persistence"
                            color: fimArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border; border.width: 1
                            Text { id: fimLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Approve Baseline"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            MouseArea { id: fimArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: root.approvePersistence() }
                        }

                        Rectangle {
                            height: 30; implicitWidth: opLbl.implicitWidth + 20; radius: Theme.radiusSm
                            visible: root.selectedModule && root.selectedModule.id === "opsec"
                            color: opArea.containsMouse ? Theme.bgCardHover : Theme.bgCard
                            border.color: Theme.border; border.width: 1
                            Text { id: opLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Open Studio"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                            MouseArea { id: opArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: root.switchTab(3) }
                        }
                    }

                    Rectangle { Layout.fillWidth: true; height: 1; color: Theme.border }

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
                                implicitHeight: procRow.implicitHeight + 16
                                radius: Theme.radiusSm
                                color: Theme.bgCard
                                border.color: Theme.border
                                border.width: 1
                                clip: true

                                RowLayout {
                                    id: procRow
                                    anchors.fill: parent
                                    anchors.margins: 8
                                    spacing: 10

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        Layout.minimumWidth: 0
                                        spacing: 2
                                        Text {
                                            Layout.fillWidth: true
                                            textFormat: Text.PlainText
                                            text: "PID " + modelData.pid + " • " + (modelData.name || "") + " (score " + modelData.score + ")"
                                            font.family: Theme.monoFont
                                            font.pixelSize: 11
                                            font.bold: true
                                            color: Theme.textMain
                                            elide: Text.ElideRight
                                        }
                                        Text {
                                            Layout.fillWidth: true
                                            textFormat: Text.PlainText
                                            text: modelData.reasons ? modelData.reasons.join(", ") : ""
                                            font.family: Theme.fontFamily
                                            font.pixelSize: 11
                                            color: Theme.textMuted
                                            wrapMode: Text.WordWrap
                                        }
                                        Text {
                                            visible: modelData.lineage && modelData.lineage.length > 0
                                            Layout.fillWidth: true
                                            textFormat: Text.PlainText
                                            text: "lineage: " + (modelData.lineage ? modelData.lineage.join(" <- ") : "")
                                            font.family: Theme.monoFont
                                            font.pixelSize: 10
                                            color: Theme.textDim
                                            elide: Text.ElideRight
                                        }
                                    }

                                    Rectangle {
                                        height: 26; implicitWidth: frzLbl.implicitWidth + 18; radius: Theme.radiusSm
                                        color: frzArea.containsMouse ? Theme.bgCardHover : Theme.bgDark
                                        border.color: root.armedAction === "freeze:" + modelData.pid ? Theme.accentWarning : Theme.border; border.width: 1
                                        Text { id: frzLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: root.armedAction === "freeze:" + modelData.pid ? "Confirm?" : "Freeze"; font.family: Theme.fontFamily; font.pixelSize: 10; color: Theme.textMain }
                                        MouseArea { id: frzArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: { var pid = modelData.pid; var s = modelData.start_time; root.confirmOrArm("freeze:" + pid, function() { root.freezePid(pid, s); }); } }
                                    }

                                    Rectangle {
                                        height: 26; implicitWidth: kLbl.implicitWidth + 18; radius: Theme.radiusSm
                                        color: kArea.containsMouse ? Theme.bgCardHover : Theme.bgDark
                                        border.color: root.armedAction === "kill:" + modelData.pid ? Theme.accentDanger : Theme.border; border.width: 1
                                        Text { id: kLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: root.armedAction === "kill:" + modelData.pid ? "Confirm?" : "Kill"; font.family: Theme.fontFamily; font.pixelSize: 10; color: Theme.accentDanger }
                                        MouseArea { id: kArea; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: { var pid = modelData.pid; var s = modelData.start_time; root.confirmOrArm("kill:" + pid, function() { root.terminatePid(pid, s); }); } }
                                    }
                                }
                            }
                        }
                    }

                    ListView {
                        id: itemsListView
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 6
                        boundsBehavior: Flickable.StopAtBounds
                        model: (root.selectedModule && root.selectedModule.items) ? root.selectedModule.items : []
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

        // ===== TAB 1: TIMELINE =====
        Rectangle {
            visible: root.currentTab === 1
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radiusMd
            color: Theme.bgSurface
            border.color: Theme.border
            border.width: 1
            clip: true

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                spacing: 12

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10

                    Rectangle {
                        height: 28
                        implicitWidth: vBadge.implicitWidth + 18
                        radius: Theme.radiusSm
                        color: Theme.bgCard
                        border.color: root.timelineVerified ? Theme.accentSuccess : Theme.accentDanger
                        border.width: 1
                        Text {
                            id: vBadge
                            anchors.centerIn: parent
                            textFormat: Text.PlainText
                            text: root.timelineVerified ? "CHAIN VERIFIED" : "CHAIN TAMPERED"
                            font.family: Theme.monoFont
                            font.pixelSize: 11
                            font.bold: true
                            color: root.timelineVerified ? Theme.accentSuccess : Theme.accentDanger
                        }
                    }

                    Repeater {
                        model: ["ALL", "ALERT", "WARNING", "OMABLOCK"]
                        delegate: Rectangle {
                            height: 28
                            implicitWidth: fLbl.implicitWidth + 18
                            radius: Theme.radiusSm
                            color: root.timelineFilter === modelData ? Theme.bgCardHover : Theme.bgCard
                            border.color: root.timelineFilter === modelData ? Theme.accent : Theme.border
                            border.width: 1
                            Text {
                                id: fLbl
                                anchors.centerIn: parent
                                textFormat: Text.PlainText
                                text: String(modelData)
                                font.family: Theme.monoFont
                                font.pixelSize: 11
                                color: root.timelineFilter === modelData ? Theme.textMain : Theme.textMuted
                            }
                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: root.timelineFilter = String(modelData)
                            }
                        }
                    }

                    Item { Layout.fillWidth: true }

                    Rectangle {
                        height: 28; implicitWidth: mdLbl.implicitWidth + 18; radius: Theme.radiusSm
                        color: Theme.bgCard; border.color: Theme.border; border.width: 1
                        Text { id: mdLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Export .md"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.exportReport("md") }
                    }

                    Rectangle {
                        height: 28; implicitWidth: jsLbl.implicitWidth + 18; radius: Theme.radiusSm
                        color: Theme.bgCard; border.color: Theme.border; border.width: 1
                        Text { id: jsLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Export .json"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.exportReport("json") }
                    }
                }

                Text {
                    visible: root.filteredTimeline.length === 0
                    textFormat: Text.PlainText
                    text: root.timelineLoaded ? "No incident records match this filter." : "Loading SHA-256 hash-chained ledger..."
                    font.family: Theme.monoFont
                    font.pixelSize: 11
                    color: Theme.textMuted
                }

                ListView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    spacing: 8
                    boundsBehavior: Flickable.StopAtBounds
                    model: root.filteredTimeline
                    delegate: Rectangle {
                        width: ListView.view.width
                        implicitHeight: tlRowCol.implicitHeight + 16
                        color: Theme.bgCard
                        border.color: (String(modelData.severity || "") === "ALERT" || String(modelData.severity || "") === "CRITICAL") ? Theme.accentDanger : Theme.border
                        border.width: 1
                        ColumnLayout {
                            id: tlRowCol
                            anchors.fill: parent
                            anchors.margins: 8
                            spacing: 2
                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: "#" + modelData.seq + " · " + String(modelData.timestamp || "") + " · " + String(modelData.severity || "") + " · " + String(modelData.module || "")
                                font.family: Theme.monoFont
                                font.pixelSize: 11
                                font.bold: true
                                color: (String(modelData.severity || "") === "ALERT" || String(modelData.severity || "") === "CRITICAL") ? Theme.accentDanger : Theme.accentWarning
                            }
                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: String(modelData.title || "")
                                font.family: Theme.fontFamily
                                font.pixelSize: 12
                                color: Theme.textMain
                                wrapMode: Text.WordWrap
                            }
                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: String(modelData.detail || "")
                                font.family: Theme.monoFont
                                font.pixelSize: 10
                                color: Theme.textMuted
                                wrapMode: Text.WrapAnywhere
                            }
                        }
                    }
                }
            }
        }

        // ===== TAB 2: HARDENING & FIM =====
        Rectangle {
            visible: root.currentTab === 2
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radiusMd
            color: Theme.bgSurface
            border.color: Theme.border
            border.width: 1
            clip: true

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                spacing: 12

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    Text {
                        textFormat: Text.PlainText
                        text: "HOST HARDENING SCORE: " + root.hardeningScore + "/100"
                        font.family: Theme.fontFamily
                        font.pixelSize: 14
                        font.bold: true
                        color: root.hardeningScore >= 80 ? Theme.accentSuccess : Theme.accentWarning
                    }
                    Item { Layout.fillWidth: true }
                    Rectangle {
                        height: 30; implicitWidth: apLbl.implicitWidth + 20; radius: Theme.radiusSm
                        color: Theme.bgCard; border.color: Theme.accent; border.width: 1
                        Text { id: apLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: root.armedAction === "apply_hardening" ? "Confirm Apply (Polkit)" : "Apply Hardening"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.confirmOrArm("apply_hardening", root.applyHardening) }
                    }
                    Rectangle {
                        height: 30; implicitWidth: rbLbl.implicitWidth + 20; radius: Theme.radiusSm
                        color: Theme.bgCard; border.color: root.armedAction === "rollback_hardening" ? Theme.accentDanger : Theme.border; border.width: 1
                        Text { id: rbLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: root.armedAction === "rollback_hardening" ? "Confirm Rollback" : "Rollback"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.confirmOrArm("rollback_hardening", root.rollbackHardening) }
                    }
                    Rectangle {
                        height: 30; implicitWidth: abLbl.implicitWidth + 20; radius: Theme.radiusSm
                        color: Theme.bgCard; border.color: Theme.border; border.width: 1
                        Text { id: abLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Approve FIM Baseline"; font.family: Theme.fontFamily; font.pixelSize: 11; color: Theme.textMain }
                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.approvePersistence() }
                    }
                }

                ListView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    spacing: 6
                    boundsBehavior: Flickable.StopAtBounds
                    model: root.hardeningChecks
                    delegate: Rectangle {
                        width: ListView.view.width
                        height: 36
                        color: Theme.bgCard
                        border.color: modelData.passed ? Theme.border : Theme.accentWarning
                        border.width: 1
                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 10
                            anchors.rightMargin: 10
                            spacing: 10
                            Text {
                                Layout.preferredWidth: 260
                                textFormat: Text.PlainText
                                text: String(modelData.key || "")
                                font.family: Theme.monoFont
                                font.pixelSize: 11
                                color: Theme.textMain
                                elide: Text.ElideRight
                            }
                            Text {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                text: String(modelData.detail || "")
                                font.family: Theme.fontFamily
                                font.pixelSize: 11
                                color: Theme.textMuted
                                elide: Text.ElideRight
                            }
                            Text {
                                textFormat: Text.PlainText
                                text: String(modelData.current || "") + " (target " + String(modelData.target || "") + ")"
                                font.family: Theme.monoFont
                                font.pixelSize: 11
                                font.bold: !modelData.passed
                                color: modelData.passed ? Theme.accentSuccess : Theme.accentWarning
                            }
                        }
                    }
                }

                Rectangle { visible: root.quarantinableIps.length > 0; Layout.fillWidth: true; height: 1; color: Theme.border }

                RowLayout {
                    visible: root.quarantinableIps.length > 0
                    Layout.fillWidth: true
                    spacing: 8
                    Text {
                        textFormat: Text.PlainText
                        text: "BRUTE-FORCE IPs:"
                        font.family: Theme.monoFont
                        font.pixelSize: 11
                        font.bold: true
                        color: Theme.accentDanger
                    }
                    Repeater {
                        model: root.quarantinableIps
                        delegate: Rectangle {
                            height: 28; implicitWidth: qLbl.implicitWidth + 18; radius: Theme.radiusSm
                            color: Theme.bgCard; border.color: Theme.accentDanger; border.width: 1
                            Text { id: qLbl; anchors.centerIn: parent; textFormat: Text.PlainText; text: "Quarantine " + String(modelData); font.family: Theme.monoFont; font.pixelSize: 11; color: Theme.accentDanger }
                            MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.quarantineIp(modelData) }
                        }
                    }
                }
            }
        }

        // ===== TAB 3: OPSEC STUDIO v2 =====
        Rectangle {
            visible: root.currentTab === 3
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radiusMd
            color: Theme.bgSurface
            border.color: Theme.border
            border.width: 1
            clip: true

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 24
                spacing: 16

                Text {
                    textFormat: Text.PlainText
                    text: "OpSec Metadata Studio v2"
                    font.family: Theme.fontFamily
                    font.pixelSize: 18
                    font.bold: true
                    color: Theme.textMain
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 150
                    color: Theme.bgCard
                    border.color: Theme.accent
                    border.width: 1

                    ColumnLayout {
                        anchors.centerIn: parent
                        spacing: 8
                        Text {
                            Layout.alignment: Qt.AlignHCenter
                            textFormat: Text.PlainText
                            text: "Drop JPEG / PNG / WebP / SVG / PDF anywhere on this window"
                            font.family: Theme.fontFamily
                            font.pixelSize: 14
                            font.bold: true
                            color: Theme.textMain
                        }
                        Text {
                            Layout.alignment: Qt.AlignHCenter
                            textFormat: Text.PlainText
                            text: "Lossless in-memory stripping · SVG active-script blocking · PDF xref-offset preservation"
                            font.family: Theme.monoFont
                            font.pixelSize: 11
                            color: Theme.textMuted
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 12

                    Rectangle {
                        Layout.fillWidth: true; height: 42; radius: Theme.radiusSm
                        color: Theme.bgCard; border.color: Theme.border; border.width: 1
                        Text { anchors.centerIn: parent; textFormat: Text.PlainText; text: "Scrub File..."; font.family: Theme.fontFamily; font.pixelSize: 12; color: Theme.textMain }
                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.openFilePicker() }
                    }

                    Rectangle {
                        Layout.fillWidth: true; height: 42; radius: Theme.radiusSm
                        color: Theme.bgCard; border.color: Theme.border; border.width: 1
                        Text { anchors.centerIn: parent; textFormat: Text.PlainText; text: "Scrub Downloads"; font.family: Theme.fontFamily; font.pixelSize: 12; color: Theme.textMain }
                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.scrubDownloads() }
                    }

                    Rectangle {
                        Layout.fillWidth: true; height: 42; radius: Theme.radiusSm
                        color: Theme.bgCard; border.color: Theme.accent; border.width: 1
                        Text { anchors.centerIn: parent; textFormat: Text.PlainText; text: "Scrub Clipboard Image"; font.family: Theme.fontFamily; font.pixelSize: 12; color: Theme.accent }
                        MouseArea { anchors.fill: parent; cursorShape: Qt.PointingHandCursor; onClicked: root.scrubClipboard() }
                    }
                }

                Item { Layout.fillHeight: true }
            }
        }
    }
}
