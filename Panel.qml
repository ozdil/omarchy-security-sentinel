import QtQuick
import QtQuick.Controls as QQC
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Panel {
  id: root
  moduleName: "ozdil.security-sentinel"
  ipcTarget: "ozdil.security-sentinel"
  manageIpc: false

  // ---- Omarchy 4.6 theme & layout tokens
  readonly property bool vertical: bar ? bar.vertical === true : false
  readonly property real barSize: (bar && bar.thickness > 0) ? bar.thickness : ((bar && bar.size > 0) ? bar.size : (Style.bar.iconSlot || Style.space(28)))
  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color accent: Commons.Color.accent
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  readonly property color warning: (Commons.Color.warning !== undefined && Commons.Color.warning !== null) ? Commons.Color.warning : Commons.Color.accent
  readonly property color textSecondary: Util.alpha(foreground, 0.85)
  readonly property color textTertiary: Util.alpha(foreground, 0.65)
  readonly property color subtleFill: Util.alpha(foreground, 0.06)
  readonly property color hoverFill: bar ? Style.hoverFillFor(bar.foreground, Commons.Color.accent) : Util.alpha(foreground, 0.08)
  readonly property color selectedFill: bar ? Style.selectedFillFor(bar.foreground, Commons.Color.accent) : Util.alpha(accent, 0.16)
  readonly property string fontFamily: (bar && bar.fontFamily) || Style.font.family

  implicitWidth: root.vertical ? root.barSize : button.implicitWidth
  implicitHeight: button.implicitHeight

  // Fail closed: until a valid report arrives the widget says so, never "secure"
  property string overallStatus: "ENGINE OFFLINE"
  property string threatLevel: "UNKNOWN"
  property int activeCount: 0
  property double lastReportAt: 0
  property string engineError: "Waiting for the first report"
  property string actionError: ""
  property string actionSuccess: ""
  readonly property int reportStaleSec: 90
  readonly property bool engineDown: root.threatLevel === "UNKNOWN"
  property int aiThreatScore: 0
  property var aiAnomalies: []
  property var kernelCapabilities: []
  property var modules: []
  property int hardeningScore: 0
  property var hardeningChecks: []
  property var quarantinableIps: []
  property bool omablockBridgeActive: false
  property bool omablockLiveDns: false
  property string omablockBlockingLevel: ""
  property int omablockActiveRules: 0

  // 4-tab state: 0 = Overview, 1 = Timeline, 2 = Hardening & FIM, 3 = OpSec Studio
  property int currentTab: 0
  property bool timelineVerified: true
  property bool timelineLoaded: false
  property var timelineRecords: []
  property string timelineFilter: "ALL"

  property string expandedId: ""
  property bool showAboutModal: false
  property int selectedIndex: 0
  property bool cursorActive: false

  readonly property var filteredTimeline: {
    var out = []
    if (!root.timelineRecords) return out
    for (var i = root.timelineRecords.length - 1; i >= 0; i--) {
      var r = root.timelineRecords[i]
      if (!r) continue
      if (root.timelineFilter === "ALL") {
        out.push(r)
      } else if (root.timelineFilter === "OMABLOCK") {
        if (String(r.module || "") === "omablock-bridge") out.push(r)
      } else if (String(r.severity || "").toUpperCase() === root.timelineFilter) {
        out.push(r)
      }
    }
    return out
  }

  readonly property var persistenceModule: {
    if (!root.modules) return null
    for (var i = 0; i < root.modules.length; i++) {
      if (root.modules[i] && root.modules[i].id === "persistence") return root.modules[i]
    }
    return null
  }

  readonly property int issueCount: {
    var count = 0
    if (!root.modules) return 0
    for (var i = 0; i < root.modules.length; i++) {
      var st = root.modules[i] ? String(root.modules[i].status || "") : ""
      if (st === "ALERT" || st === "WARNING") count++
    }
    return count
  }

  readonly property string badgeText: root.vertical ? "" : (root.issueCount > 0 ? String(root.issueCount) : "")
  readonly property bool badgeShown: badgeText !== ""
  readonly property bool needsAttention: root.threatLevel === "CRITICAL" || root.engineDown || root.threatLevel === "ELEVATED"
  readonly property color barIconColor: (root.threatLevel === "CRITICAL" || root.engineDown)
    ? root.urgent
    : (root.threatLevel === "ELEVATED" ? root.warning : root.barForeground)

  readonly property string configDir: {
    var xdg = Quickshell.env("XDG_CONFIG_HOME") || ""
    if (xdg.indexOf("/") === 0) return xdg
    var home = Quickshell.env("HOME") || ""
    return home.indexOf("/") === 0 ? home + "/.config" : ""
  }

  readonly property string exportDir: {
    var docs = Quickshell.env("XDG_DOCUMENTS_DIR") || ""
    if (docs.indexOf("/") === 0) return docs
    var st = Quickshell.env("XDG_STATE_HOME") || ""
    if (st.indexOf("/") === 0) return st + "/omarchy/security-sentinel"
    var home = Quickshell.env("HOME") || ""
    return home.indexOf("/") === 0 ? home + "/.local/state/omarchy/security-sentinel" : ""
  }

  readonly property string manifestPath: {
    var p = Qt.resolvedUrl("manifest.json").toString().replace(/^file:\/\//, "")
    try { return decodeURIComponent(p) } catch (e) { return p }
  }
  readonly property string manifestFallbackPath: root.configDir !== ""
    ? root.configDir + "/omarchy/plugins/ozdil.security-sentinel/manifest.json"
    : ""

  property string pluginName: "Security Sentinel"
  property string pluginVersion: "2.0.0"
  property string pluginDescription: "Unified cyber security sentinel for Omarchy Linux: BadUSB hardware guard, kernel hardening studio, persistence FIM, hash-chained incident timeline, and OmaBlock v2.0 threat bridge."
  property string pluginAuthor: "Ozan Özdil (ozdil)"
  property string pluginLicense: "MIT"
  property bool pluginVerified: false

  readonly property string repoUrl: "https://github.com/ozdil/omarchy-security-sentinel"
  readonly property string coffeeUrl: "https://buymeacoffee.com/ozdil"

  function safeOpenUrl(rawUrl) {
    if (typeof rawUrl !== "string") return false
    var url = rawUrl.trim()
    if (/[\s\x00-\x1f\x7f-\x9f\xa0\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\\]/.test(url)) return false
    if (!/^https:\/\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::\d{1,5})?(?:[/?#].*)?$/i.test(url)) return false
    Qt.openUrlExternally(url)
    root.close()
    return true
  }

  function loadManifest(rawJson) {
    try {
      if (!rawJson || String(rawJson).trim() === "") return
      var parsed = JSON.parse(rawJson)
      if (!parsed || typeof parsed !== "object") return
      if (typeof parsed.name === "string" && parsed.name.trim() !== "") root.pluginName = parsed.name
      if (typeof parsed.version === "string" && parsed.version.trim() !== "") root.pluginVersion = parsed.version
      if (typeof parsed.description === "string" && parsed.description.trim() !== "") root.pluginDescription = parsed.description
      if (typeof parsed.author === "string" && parsed.author.trim() !== "") root.pluginAuthor = parsed.author
      if (typeof parsed.license === "string" && parsed.license.trim() !== "") root.pluginLicense = parsed.license
      root.pluginVerified = parsed.verified === true
    } catch (e) {}
  }

  FileView {
    id: manifestWatcher
    path: root.manifestPath
    watchChanges: true
    atomicWrites: true
    printErrors: false
    onLoaded: root.loadManifest(text())
    onLoadFailed: {
      if (root.manifestFallbackPath !== "") manifestFallbackWatcher.reload()
    }
    onFileChanged: reload()
  }

  FileView {
    id: manifestFallbackWatcher
    path: root.manifestFallbackPath
    watchChanges: true
    atomicWrites: true
    printErrors: false
    onLoaded: root.loadManifest(text())
    onFileChanged: reload()
  }

  onOpenedChanged: {
    if (opened) {
      showAboutModal = false
      selectedIndex = 0
      cursorActive = false
      if (panelFlick) panelFlick.contentY = 0
      root.refresh()
      if (root.currentTab === 1) root.loadTimeline()
      Qt.callLater(function() { keyCatcher.forceActiveFocus() })
    }
  }

  function switchTab(idx) {
    root.currentTab = idx
    if (panelFlick) panelFlick.contentY = 0
    if (idx === 1) root.loadTimeline()
  }

  function ensureCursorVisible() {
    if (!panelFlick || !cursorActive || root.currentTab !== 0) return
    var item = moduleRepeater.itemAt(selectedIndex)
    if (!item) return
    var pt = item.mapToItem(bodyColumn, 0, 0)
    var top = pt.y
    var bottom = top + item.height
    if (top < panelFlick.contentY) {
      panelFlick.contentY = Math.max(0, top)
    } else if (bottom > panelFlick.contentY + panelFlick.height) {
      var maxY = Math.max(0, panelFlick.contentHeight - panelFlick.height)
      panelFlick.contentY = Math.min(maxY, bottom - panelFlick.height)
    }
  }

  function moveCursor(dy) {
    if (root.currentTab !== 0) return
    if (!cursorActive) {
      cursorActive = true
      selectedIndex = 0
      Qt.callLater(root.ensureCursorVisible)
      return
    }
    var len = root.modules ? root.modules.length : 0
    if (len === 0) return
    var next = selectedIndex + dy
    if (next < 0) next = 0
    if (next >= len) next = len - 1
    selectedIndex = next
    Qt.callLater(root.ensureCursorVisible)
  }

  function activateSelected() {
    if (root.currentTab !== 0) return
    if (!root.modules || root.modules.length === 0) return
    var mod = root.modules[selectedIndex]
    if (!mod) return
    if (mod.is_toggleable) {
      if (mod.id === "ghost_mac") root.toggleGhostMac()
      else if (mod.id === "dns") root.toggleDns()
      else if (mod.id === "badusb") root.toggleUsbArmor()
    } else {
      root.toggleExpand(mod.id)
    }
  }

  function resolveEnginePath() {
    var p = Qt.resolvedUrl("sentinel-engine").toString().replace(/^file:\/\//, "")
    try { return decodeURIComponent(p) } catch (e) { return p }
  }

  property var actionQueue: []

  function runAction(cmd) {
    root.actionQueue = root.actionQueue.concat([cmd])
    root.startNextAction()
  }

  function startNextAction() {
    if (actionProc.running || root.actionQueue.length === 0) return
    actionProc.command = root.actionQueue[0]
    root.actionQueue = root.actionQueue.slice(1)
    actionProc.running = true
  }

  function loadTimeline() {
    if (!timelineProc.running) timelineProc.running = true
  }

  function exportTimelineReport(ext) {
    if (root.exportDir === "") {
      root.actionError = "Export directory unavailable (XDG_DOCUMENTS_DIR / HOME unset)"
      return
    }
    var stamp = Math.floor(Date.now() / 1000)
    var outPath = root.exportDir + "/sentinel-report-" + stamp + "." + ext
    root.runAction([root.resolveEnginePath(), "--export-report", outPath])
  }

  readonly property string runtimeDir: {
    var rd = Quickshell.env("XDG_RUNTIME_DIR") || ""
    return rd.indexOf("/") === 0 ? rd : ""
  }
  readonly property string reportCachePath: runtimeDir !== "" ? runtimeDir + "/omarchy-security-sentinel/report.json" : ""
  readonly property int reportMaxAgeSec: 60
  readonly property int reportMaxBytes: 1048576

  function parseReport(raw) {
    var text = String(raw || "")
    if (text.length > root.reportMaxBytes) {
      root.markEngineError("Report too large (" + text.length + " bytes)")
      return null
    }
    try {
      var d = JSON.parse(text)
      if (!d || !d.modules || !d.threat_level) {
        root.markEngineError("Report is missing fields")
        return null
      }
      return d
    } catch (e) {
      root.markEngineError("Report is not valid JSON")
      return null
    }
  }

  function markEngineError(msg) {
    root.engineError = msg
    root.overallStatus = "ENGINE ERROR"
    root.threatLevel = "UNKNOWN"
  }

  function applyReport(d) {
    root.overallStatus = String(d.overall_status || "UNKNOWN")
    root.threatLevel = String(d.threat_level || "UNKNOWN")
    root.activeCount = Number(d.active_modules) || 0
    root.modules = root.withPendingToggles(d.modules || [])
    root.aiThreatScore = Number(d.ai_threat_score) || 0
    root.aiAnomalies = d.ai_anomalies || []
    root.kernelCapabilities = d.kernel_capabilities || []
    root.hardeningScore = Number(d.hardening_score) || 0
    root.hardeningChecks = d.hardening_checks || []
    root.quarantinableIps = d.quarantinable_ips || []
    root.omablockBridgeActive = Boolean(d.omablock_bridge_active)
    root.omablockLiveDns = Boolean(d.omablock_live_dns)
    root.omablockBlockingLevel = String(d.omablock_blocking_level || "")
    root.omablockActiveRules = Number(d.omablock_active_rules) || 0
    root.lastReportAt = Date.now()
    root.engineError = ""
  }

  function withPendingToggles(mods) {
    var out = mods.slice()
    for (var i = 0; i < out.length; i++) {
      if (root.toggleSnapshots[out[i].id] !== undefined) {
        for (var j = 0; j < root.modules.length; j++) {
          if (root.modules[j].id === out[i].id) out[i] = root.modules[j]
        }
      }
    }
    return out
  }

  function loadCachedReport(raw) {
    if (String(raw || "") === "") return "stale"
    var d = root.parseReport(raw)
    if (!d) return "invalid"
    var age = Date.now() / 1000 - Number(d.generated_at || 0)
    if (age < 0 || age > root.reportMaxAgeSec) return "stale"
    root.applyReport(d)
    return "fresh"
  }

  property bool rescanPending: false

  function scanNow() {
    if (stateProc.running) {
      root.rescanPending = true
      return
    }
    stateProc.running = true
  }

  function refresh() {
    if (root.lastReportAt > 0 && Date.now() - root.lastReportAt > root.reportStaleSec * 1000) {
      root.markEngineError("No report for over " + root.reportStaleSec + " s")
    }
    if (root.reportCachePath === "") {
      root.scanNow()
      return
    }
    reportView.reload()
  }

  function cacheIsStale() {
    if (!daemonProc.running) daemonProc.running = true
    root.scanNow()
  }

  function kernelFreezeProcess(pid, startTime) {
    if (!pid) return
    var target = String(pid) + (Number(startTime) > 0 ? ":" + String(startTime) : "")
    root.runAction([root.resolveEnginePath(), "--kernel-freeze", target])
  }

  function quarantineIp(ip) {
    if (!ip) return
    root.runAction([root.resolveEnginePath(), "--quarantine-ip", String(ip)])
  }

  function applyHardening() {
    root.runAction([root.resolveEnginePath(), "--apply-hardening"])
  }

  function rollbackHardening() {
    root.runAction([root.resolveEnginePath(), "--rollback-hardening"])
  }

  function approvePersistence() {
    root.runAction([root.resolveEnginePath(), "--approve-persistence"])
  }

  function scrubClipboard() {
    root.runAction([root.resolveEnginePath(), "--scrub-clipboard"])
  }

  function toggleExpand(id) {
    expandedId = (expandedId === id ? "" : id)
  }

  property var toggleSnapshots: ({})

  function optimisticToggle(modId, onSummary, offSummary, proc) {
    if (proc.running) return
    root.actionError = ""
    root.actionSuccess = ""
    var mods = root.modules.slice()
    for (var i = 0; i < mods.length; i++) {
      if (mods[i].id === modId) {
        var snaps = root.toggleSnapshots
        snaps[modId] = mods[i]
        root.toggleSnapshots = snaps
        var m = Object.assign({}, mods[i])
        m.toggle_state = !m.toggle_state
        m.status = m.toggle_state ? "SECURE" : "WARNING"
        m.summary = m.toggle_state ? onSummary : offSummary
        mods[i] = m
        break
      }
    }
    root.modules = mods
    proc.running = true
  }

  function finishToggle(modId, code) {
    var snaps = root.toggleSnapshots
    var prev = snaps[modId]
    delete snaps[modId]
    root.toggleSnapshots = snaps
    if (code !== 0) root.actionError = "Toggle failed; the previous state was restored"
    if (code !== 0 && prev) {
      var mods = root.modules.slice()
      for (var i = 0; i < mods.length; i++) {
        if (mods[i].id === modId) {
          mods[i] = prev
          break
        }
      }
      root.modules = mods
    }
    root.scanNow()
  }

  function toggleGhostMac() {
    root.optimisticToggle("ghost_mac", "Randomized (Assigning...)", "Hardware MAC", toggleGhostProc)
  }

  function toggleDns() {
    root.optimisticToggle("dns", "DoT Active (Cloudflare)", "Unencrypted ISP DNS (DHCP)", toggleDnsProc)
  }

  function toggleUsbArmor() {
    root.optimisticToggle("badusb", "Armor Active", "Armor Disabled", toggleUsbArmorProc)
  }

  property string armedAction: ""

  function confirmOrArm(key, action) {
    if (root.armedAction === key) {
      root.armedAction = ""
      disarmTimer.stop()
      action()
    } else {
      root.armedAction = key
      disarmTimer.restart()
    }
  }

  Timer {
    id: disarmTimer
    interval: 4000
    onTriggered: root.armedAction = ""
  }

  function trustAllUsb() {
    if (!trustUsbProc.running) trustUsbProc.running = true
  }

  function resetCanaries() {
    if (!resetCanariesProc.running) resetCanariesProc.running = true
  }

  function scrubDownloads() {
    root.runAction([root.resolveEnginePath(), "--scrub-downloads"])
  }

  function openFilePicker() {
    if (!pickFileProc.running) pickFileProc.running = true
  }

  function cleanFiles(fileList) {
    if (fileList && fileList.length > 0) {
      var cmd = [root.resolveEnginePath(), "--clean-files"]
      for (var i = 0; i < fileList.length; i++) {
        var f = String(fileList[i] || "")
        if (f.length > 0) cmd.push(f)
      }
      if (cmd.length > 2) root.runAction(cmd)
    }
  }

  function moduleIcon(id) {
    switch (id) {
      case "ai_behavior": return "󰚩"
      case "network": return "󰒃"
      case "badusb": return "󰕓"
      case "cve": return "󰮯"
      case "auth": return "󰌆"
      case "tripwire": return "󰘿"
      case "persistence": return "󰈙"
      case "hardening": return "󰒘"
      case "dns": return "󰖂"
      case "ghost_mac": return "󰤨"
      case "opsec": return "󰄄"
      default: return ""
    }
  }

  IpcHandler {
    target: root.ipcTarget
    function open(): void { root.open() }
    function close(): void { root.close() }
    function show(): void { root.open() }
    function hide(): void { root.close() }
    function toggle(): void { root.toggle() }
    function refresh(): void { root.scanNow() }
    function toggleGhostMac(): void { root.toggleGhostMac() }
    function toggleDns(): void { root.toggleDns() }
    function toggleUsbArmor(): void { root.toggleUsbArmor() }
    function expand(id: string): void { root.toggleExpand(id) }
  }

  Process {
    id: pickFileProc
    command: ["zenity", "--file-selection", "--multiple", "--separator=\n", "--file-filter=Supported | *.jpg *.jpeg *.png *.webp *.svg *.pdf *.JPG *.JPEG *.PNG *.WEBP *.SVG *.PDF", "--title=OpSec Studio: Select Files to Scrub Metadata"]
    onExited: function(code) {
      if (code !== 0 && code !== 1) {
        root.actionError = "File picker failed (is zenity installed?)"
      }
    }
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var raw = String(text || "").trim()
        if (raw.length > 0) root.cleanFiles(raw.split("\n"))
      }
    }
  }

  Process {
    id: timelineProc
    command: [root.resolveEnginePath(), "--timeline"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        try {
          var d = JSON.parse(String(text || "{}"))
          root.timelineVerified = d.verified === true
          root.timelineRecords = d.records || []
          root.timelineLoaded = true
        } catch (e) {
          root.timelineVerified = false
          root.timelineLoaded = true
        }
      }
    }
  }

  Process {
    id: stateProc
    command: [root.resolveEnginePath(), "--json"]
    onExited: function(code) {
      if (code !== 0) root.markEngineError("Engine exited with code " + code + " (is sentinel-engine built and installed?)")
      if (root.rescanPending) {
        root.rescanPending = false
        root.scanNow()
      }
    }
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var d = root.parseReport(text)
        if (d) root.applyReport(d)
      }
    }
  }

  Process {
    id: daemonProc
    command: [root.resolveEnginePath(), "--daemon"]
  }

  FileView {
    id: reportView
    path: root.reportCachePath
    watchChanges: true
    printErrors: false
    onLoaded: {
      if (root.loadCachedReport(text()) === "stale") root.cacheIsStale()
    }
    onLoadFailed: root.cacheIsStale()
    onFileChanged: reload()
  }

  Process {
    id: toggleGhostProc
    command: [root.resolveEnginePath(), "--toggle-ghost-mac"]
    onExited: function(code) { root.finishToggle("ghost_mac", code) }
  }

  Process {
    id: toggleDnsProc
    command: [root.resolveEnginePath(), "--toggle-dns"]
    onExited: function(code) { root.finishToggle("dns", code) }
  }

  Process {
    id: toggleUsbArmorProc
    command: [root.resolveEnginePath(), "--toggle-usb-armor"]
    onExited: function(code) { root.finishToggle("badusb", code) }
  }

  Process {
    id: trustUsbProc
    command: [root.resolveEnginePath(), "--trust-all-usb"]
    onExited: function(code) {
      root.actionError = code !== 0 ? "Trust Devices failed: the USB baseline could not be saved" : ""
      root.actionSuccess = code === 0 ? "Connected USB devices trusted" : ""
      root.scanNow()
    }
  }

  Process {
    id: resetCanariesProc
    command: [root.resolveEnginePath(), "--reset-canaries"]
    onExited: function(code) {
      root.actionError = code !== 0 ? "Reset canaries failed" : ""
      root.actionSuccess = code === 0 ? "Canary tokens reset" : ""
      root.scanNow()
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
      actionProc.output = ""
      actionProc.errorOutput = ""
      root.actionError = ""
      root.actionSuccess = ""
    }
    onExited: function(code) {
      var parsedMsg = ""
      try {
        var r = JSON.parse(actionProc.output.slice(0, 16384))
        if (r && r.message) parsedMsg = String(r.message)
      } catch (e) {}
      if (code !== 0) {
        var msg = parsedMsg !== "" ? parsedMsg : actionProc.errorOutput.trim().slice(0, 512)
        root.actionError = msg !== "" ? msg : "Action failed"
      } else {
        var okText = parsedMsg !== "" ? parsedMsg : actionProc.output.trim().slice(0, 200)
        if (okText !== "") root.actionSuccess = okText
      }
      root.scanNow()
      if (root.currentTab === 1) root.loadTimeline()
      root.startNextAction()
    }
  }

  Timer {
    interval: 20000
    running: true
    repeat: true
    triggeredOnStart: true
    onTriggered: root.refresh()
  }

  Component.onDestruction: {
    disarmTimer.stop()
    if (stateProc.running) stateProc.running = false
    if (daemonProc.running) daemonProc.running = false
    if (timelineProc.running) timelineProc.running = false
    if (toggleGhostProc.running) toggleGhostProc.running = false
    if (toggleDnsProc.running) toggleDnsProc.running = false
    if (toggleUsbArmorProc.running) toggleUsbArmorProc.running = false
    if (trustUsbProc.running) trustUsbProc.running = false
    if (resetCanariesProc.running) resetCanariesProc.running = false
    if (actionProc.running) actionProc.running = false
    if (pickFileProc.running) pickFileProc.running = false
  }

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.badgeShown ? ("\u2003 " + root.badgeText) : "\u2003"
    labelVisible: root.badgeShown
    fixedWidth: !root.badgeShown && !root.vertical ? (Style.bar.iconSlot || Style.space(28)) : -1
    active: root.threatLevel === "CRITICAL" || root.engineDown
    activeColor: root.urgent
    tooltipText: "Security Sentinel Hub\nStatus: " + root.overallStatus
      + "\nThreat Level: " + root.threatLevel
      + "\nHardening Score: " + root.hardeningScore + "/100"
      + (root.omablockBridgeActive ? "\nOmaBlock Bridge: Active" : "")
      + (root.engineError !== "" ? "\n" + root.engineError : "")

    Text {
      readonly property real iconPx: Math.round((Style.bar.iconSize || Style.bar.iconFont || 13) * 1.0)
      x: root.badgeShown ? button.scaledHorizontalMargin : (button.width - width) / 2
      anchors.verticalCenter: parent.verticalCenter
      textFormat: Text.PlainText
      text: ""
      color: root.barIconColor
      font.family: root.fontFamily
      font.pixelSize: iconPx
    }

    Rectangle {
      visible: root.vertical && root.needsAttention
      width: Style.space(5)
      height: Style.space(5)
      radius: width / 2
      anchors.top: parent.top
      anchors.right: parent.right
      anchors.topMargin: Style.space(4)
      anchors.rightMargin: Style.space(4)
      color: (root.threatLevel === "CRITICAL" || root.engineDown) ? root.urgent : root.warning
    }

    onPressed: function(btn) {
      if (btn === Qt.RightButton || btn === Qt.MiddleButton) {
        root.scanNow()
      } else {
        root.toggle()
      }
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(540))
    contentHeight: panel.fittedContentHeight(
      root.showAboutModal
        ? Math.max(Style.space(260), aboutColumn.implicitHeight + Style.space(56))
        : headerArea.implicitHeight + bodyColumn.implicitHeight + footerArea.implicitHeight + panelLayout.spacing * 2 + Style.space(8),
      Style.space(640)
    )

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      onCloseRequested: {
        if (root.showAboutModal) root.showAboutModal = false
        else root.close()
      }
      onTabRequested: function(direction) { root.switchPanel(direction) }
      onMoveRequested: function(dx, dy) {
        if (root.showAboutModal) return
        root.moveCursor(dy)
      }
      onActivateRequested: {
        if (root.showAboutModal) return
        root.activateSelected()
      }
      onTextKey: function(t) {
        if (t === "a" || t === "A") {
          root.showAboutModal = !root.showAboutModal
          return
        }
        if (root.showAboutModal) return
        if (t === "r" || t === "R") root.scanNow()
        else if (t === "1") root.switchTab(0)
        else if (t === "2") root.switchTab(1)
        else if (t === "3") root.switchTab(2)
        else if (t === "4") root.switchTab(3)
      }

      DropArea {
        id: dropArea
        anchors.fill: parent
        enabled: !root.showAboutModal
        onEntered: function(drag) {
          if (drag.hasUrls) drag.acceptProposedAction()
        }
        onDropped: function(drop) {
          if (drop.hasUrls) {
            var files = []
            for (var i = 0; i < drop.urls.length; i++) {
              var urlStr = drop.urls[i].toString()
              if (urlStr.indexOf("file://") !== 0) continue
              var rawPath = urlStr.replace(/^file:\/\//, "").split("?")[0].split("#")[0]
              try {
                var decoded = decodeURIComponent(rawPath)
                if (decoded.indexOf("/") === 0 && decoded.indexOf("\0") === -1) files.push(decoded)
              } catch (e) {
                console.warn("Security Sentinel: skipping undecodable drop URL", urlStr)
              }
            }
            if (files.length > 0) root.cleanFiles(files)
          }
        }
      }

      ColumnLayout {
        id: panelLayout
        anchors.fill: parent
        visible: !root.showAboutModal
        spacing: Style.space(8)

        // ---------- Pinned Header: Hero + Pills + Tabs + Toast ----------
        Column {
          id: headerArea
          Layout.fillWidth: true
          spacing: Style.space(8)

          Item {
            width: parent.width
            implicitHeight: Math.max(heroIcon.implicitHeight, heroLabels.implicitHeight)

            Text {
              id: heroIcon
              textFormat: Text.PlainText
              text: ""
              color: (root.threatLevel === "CRITICAL" || root.engineDown)
                ? root.urgent
                : (root.threatLevel === "ELEVATED" ? root.warning : root.foreground)
              font.family: root.fontFamily
              font.pixelSize: Style.font.display
              anchors.left: parent.left
              anchors.verticalCenter: parent.verticalCenter
            }

            Column {
              id: heroLabels
              anchors.left: heroIcon.right
              anchors.leftMargin: Style.space(12)
              anchors.right: parent.right
              anchors.rightMargin: Style.space(4)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(2)

              RowLayout {
                width: parent.width
                spacing: Style.space(6)

                Text {
                  textFormat: Text.PlainText
                  text: root.pluginName
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.title
                  font.bold: true
                  Layout.fillWidth: true
                  Layout.minimumWidth: 0
                  elide: Text.ElideRight
                }

                Button {
                  iconText: "󰋽"
                  tooltipText: "About & Imprint"
                  foreground: root.foreground
                  accent: root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  bordered: true
                  onClicked: root.showAboutModal = true
                }
              }

              Text {
                width: parent.width
                textFormat: Text.PlainText
                text: root.overallStatus.toUpperCase() + " · " + root.activeCount + " modules"
                color: (root.threatLevel === "CRITICAL" || root.engineDown)
                  ? root.urgent
                  : (root.threatLevel === "ELEVATED" ? root.warning : root.textTertiary)
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                font.bold: true
                font.letterSpacing: 1.0
                elide: Text.ElideRight
              }
            }
          }

          // Status Pills: Hardening Score + OmaBlock Threat Bridge
          RowLayout {
            width: parent.width
            spacing: Style.space(6)

            Rectangle {
              Layout.fillWidth: true
              implicitHeight: Style.space(26)
              radius: Style.cornerRadius
              color: root.subtleFill
              border.color: root.hardeningScore >= 80 ? root.accent : root.warning
              border.width: 1

              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: root.switchTab(2)
              }

              Text {
                anchors.centerIn: parent
                textFormat: Text.PlainText
                text: "Hardening " + root.hardeningScore + "/100"
                color: root.hardeningScore >= 80 ? root.foreground : root.warning
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                font.bold: true
                elide: Text.ElideRight
              }
            }

            Rectangle {
              Layout.fillWidth: true
              implicitHeight: Style.space(26)
              radius: Style.cornerRadius
              color: root.subtleFill
              border.color: root.omablockBridgeActive ? root.accent : root.textTertiary
              border.width: 1

              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: {
                  root.timelineFilter = "OMABLOCK"
                  root.switchTab(1)
                }
              }

              Text {
                anchors.centerIn: parent
                textFormat: Text.PlainText
                text: root.omablockBridgeActive
                  ? ("OmaBlock: " + (root.omablockLiveDns ? "Live DNS" : "Active"))
                  : "OmaBlock: Offline"
                color: root.omablockBridgeActive ? root.accent : root.textTertiary
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption - 1
                font.bold: true
                elide: Text.ElideRight
              }
            }
          }

          // 4-Tab Bar
          RowLayout {
            width: parent.width
            spacing: Style.space(4)

            Repeater {
              model: ["Overview", "Timeline", "Hardening", "OpSec"]
              delegate: Button {
                Layout.fillWidth: true
                text: String(modelData)
                bordered: true
                foreground: root.currentTab === index ? root.accent : root.foreground
                accent: root.accent
                fontFamily: root.fontFamily
                fontSize: Style.font.caption - 1
                onClicked: root.switchTab(index)
              }
            }
          }

          // Error / Success Toast
          BorderSurface {
            visible: root.engineError !== "" || root.actionError !== "" || root.actionSuccess !== ""
            width: parent.width
            radius: Style.cornerRadius
            color: root.subtleFill
            borderSpec: Border.flat((root.engineError !== "" || root.actionError !== "") ? root.urgent : root.accent, 1)
            implicitHeight: feedbackText.implicitHeight + Style.space(10)

            Text {
              id: feedbackText
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(8)
              textFormat: Text.PlainText
              wrapMode: Text.WordWrap
              text: root.actionError !== "" ? root.actionError : (root.engineError !== "" ? root.engineError : root.actionSuccess)
              color: (root.engineError !== "" || root.actionError !== "") ? root.urgent : root.accent
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption - 1
            }
          }

          // Drop Banner
          Rectangle {
            visible: dropArea.containsDrag
            width: parent.width
            height: Style.space(38)
            radius: Style.cornerRadius
            color: root.selectedFill
            border.color: root.accent
            border.width: 1

            Text {
              anchors.centerIn: parent
              textFormat: Text.PlainText
              text: "  Drop JPEG / PNG / WebP / SVG / PDF to scrub metadata"
              color: root.accent
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              font.bold: true
            }
          }

          PanelSeparator {
            width: parent.width
            foreground: root.foreground
          }
        }

        // ---------- Scrollable Tab Content ----------
        Flickable {
          id: panelFlick
          Layout.fillWidth: true
          Layout.fillHeight: true
          contentWidth: width
          contentHeight: bodyColumn.implicitHeight
          clip: true
          boundsBehavior: Flickable.StopAtBounds
          flickableDirection: Flickable.VerticalFlick
          interactive: contentHeight > height
          QQC.ScrollBar.vertical: QQC.ScrollBar { policy: QQC.ScrollBar.AsNeeded }

          Column {
            id: bodyColumn
            width: panelFlick.width
            spacing: Style.space(6)

            // ===== TAB 0: OVERVIEW (All 11 modules) =====
            Column {
              visible: root.currentTab === 0
              width: parent.width
              spacing: Style.space(6)

              PanelSectionHeader {
                text: "SUBSYSTEMS (11)"
                foreground: root.foreground
                fontFamily: root.fontFamily
              }

              BorderSurface {
                visible: !root.modules || root.modules.length === 0
                width: parent.width
                radius: Style.cornerRadius
                color: root.subtleFill
                borderSpec: Border.flat(root.engineDown ? root.urgent : root.accent, 1)
                implicitHeight: emptyCol.implicitHeight + Style.space(16)

                Column {
                  id: emptyCol
                  anchors.left: parent.left
                  anchors.right: parent.right
                  anchors.verticalCenter: parent.verticalCenter
                  anchors.leftMargin: Style.space(10)
                  anchors.rightMargin: Style.space(10)
                  spacing: Style.space(6)

                  Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: root.engineError !== "" ? root.engineError : "Loading security subsystems..."
                    color: root.textSecondary
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    wrapMode: Text.WordWrap
                  }

                  Button {
                    text: "Retry Scan"
                    iconText: ""
                    bordered: true
                    foreground: root.foreground
                    accent: root.accent
                    fontFamily: root.fontFamily
                    fontSize: Style.font.caption
                    onClicked: root.scanNow()
                  }
                }
              }

              Repeater {
                id: moduleRepeater
                model: root.modules
                delegate: Rectangle {
                  id: rowDelegate
                  width: bodyColumn.width
                  implicitHeight: contentCol.implicitHeight + Style.space(14)
                  radius: Style.cornerRadius
                  clip: true

                  readonly property var modData: modelData
                  readonly property string modId: modData ? String(modData.id || "") : ""
                  readonly property string modStatus: modData ? String(modData.status || "") : ""
                  readonly property var modItems: modData && modData.items ? modData.items : []
                  readonly property bool isToggleable: modData ? Boolean(modData.is_toggleable) : false
                  readonly property bool isAlert: modStatus === "ALERT"
                  readonly property bool isWarning: modStatus === "WARNING"
                  readonly property bool isExpanded: root.expandedId === modId
                  readonly property bool isKeyboardFocused: root.cursorActive && (index === root.selectedIndex)

                  color: (isExpanded || isKeyboardFocused)
                    ? root.selectedFill
                    : (rowMouse.containsMouse ? root.hoverFill : "transparent")
                  border.color: (isExpanded || isKeyboardFocused) ? root.accent : "transparent"
                  border.width: 1

                  Column {
                    id: contentCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: Style.space(10)
                    anchors.rightMargin: Style.space(10)
                    spacing: Style.space(6)

                    Item {
                      width: parent.width
                      height: headerRow.implicitHeight

                      MouseArea {
                        id: rowMouse
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: root.toggleExpand(rowDelegate.modId)
                      }

                      RowLayout {
                        id: headerRow
                        anchors.fill: parent
                        spacing: Style.space(8)

                        Text {
                          textFormat: Text.PlainText
                          text: root.moduleIcon(rowDelegate.modId)
                          color: rowDelegate.isAlert
                            ? root.urgent
                            : (rowDelegate.isWarning ? root.warning : root.foreground)
                          font.family: root.fontFamily
                          font.pixelSize: Style.font.title
                          Layout.alignment: Qt.AlignVCenter
                        }

                        ColumnLayout {
                          Layout.fillWidth: true
                          Layout.minimumWidth: 0
                          spacing: Style.space(1)

                          Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: rowDelegate.modData ? String(rowDelegate.modData.name || "--") : "--"
                            color: root.foreground
                            font.family: root.fontFamily
                            font.pixelSize: Style.font.bodySmall
                            font.bold: true
                            elide: Text.ElideRight
                          }

                          Text {
                            Layout.fillWidth: true
                            textFormat: Text.PlainText
                            text: rowDelegate.modData ? String(rowDelegate.modData.summary || "--") : "--"
                            color: rowDelegate.isAlert
                              ? root.urgent
                              : (rowDelegate.isWarning ? root.warning : root.textTertiary)
                            font.family: root.fontFamily
                            font.pixelSize: Style.font.caption
                            elide: Text.ElideRight
                          }
                        }

                        Loader {
                          z: 1
                          Layout.alignment: Qt.AlignVCenter
                          sourceComponent: rowDelegate.isToggleable ? toggleComp : badgeComp
                        }

                        Text {
                          Layout.alignment: Qt.AlignVCenter
                          textFormat: Text.PlainText
                          text: rowDelegate.isExpanded ? "" : ""
                          color: rowDelegate.isExpanded ? root.accent : root.textTertiary
                          font.family: root.fontFamily
                          font.pixelSize: Style.font.bodySmall
                        }
                      }
                    }

                    Column {
                      visible: rowDelegate.isExpanded
                      width: parent.width
                      spacing: Style.space(5)

                      Rectangle {
                        width: parent.width
                        height: 1
                        color: root.subtleFill
                      }

                      Repeater {
                        model: rowDelegate.modItems
                        delegate: RowLayout {
                          width: parent.width
                          spacing: Style.space(6)

                          Text {
                            textFormat: Text.PlainText
                            text: "·"
                            color: root.textTertiary
                            font.family: root.fontFamily
                            font.pixelSize: Style.font.caption
                            Layout.alignment: Qt.AlignTop
                          }

                          Text {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            textFormat: Text.PlainText
                            text: String(modelData)
                            color: root.textSecondary
                            font.family: root.fontFamily
                            font.pixelSize: Style.font.caption
                            wrapMode: Text.WrapAnywhere
                          }
                        }
                      }

                      RowLayout {
                        visible: rowDelegate.modId === "badusb"
                          || rowDelegate.modId === "tripwire"
                          || rowDelegate.modId === "persistence"
                          || (rowDelegate.modId === "ai_behavior" && root.aiAnomalies.length > 0)
                        width: parent.width
                        spacing: Style.space(6)

                        Button {
                          visible: rowDelegate.modId === "ai_behavior" && root.aiAnomalies.length > 0
                          Layout.fillWidth: true
                          readonly property var freezeTarget: root.aiAnomalies.length > 0 ? root.aiAnomalies[0] : null
                          readonly property bool freezeArmed: freezeTarget !== null && root.armedAction === "freeze:" + freezeTarget.pid
                          text: !freezeTarget ? "" : (freezeArmed
                            ? "Confirm freeze PID " + freezeTarget.pid
                            : "Freeze PID " + freezeTarget.pid)
                          iconText: "󰟀"
                          foreground: freezeArmed ? root.urgent : root.foreground
                          accent: freezeArmed ? root.urgent : root.accent
                          fontFamily: root.fontFamily
                          fontSize: Style.font.caption
                          bordered: true
                          onClicked: {
                            if (!freezeTarget) return
                            var pid = freezeTarget.pid
                            var start = freezeTarget.start_time
                            root.confirmOrArm("freeze:" + pid, function() { root.kernelFreezeProcess(pid, start) })
                          }
                        }

                        Button {
                          visible: rowDelegate.modId === "badusb"
                          text: "Trust connected"
                          iconText: ""
                          foreground: root.foreground
                          accent: root.accent
                          fontFamily: root.fontFamily
                          fontSize: Style.font.caption
                          bordered: true
                          onClicked: root.trustAllUsb()
                        }

                        Button {
                          visible: rowDelegate.modId === "tripwire"
                          text: "Reset canaries"
                          iconText: ""
                          foreground: root.foreground
                          accent: root.accent
                          fontFamily: root.fontFamily
                          fontSize: Style.font.caption
                          bordered: true
                          onClicked: root.resetCanaries()
                        }

                        Button {
                          visible: rowDelegate.modId === "persistence"
                          text: "Approve Baseline"
                          iconText: "󰄬"
                          foreground: root.foreground
                          accent: root.accent
                          fontFamily: root.fontFamily
                          fontSize: Style.font.caption
                          bordered: true
                          onClicked: root.approvePersistence()
                        }
                      }
                    }
                  }

                  Component {
                    id: toggleComp
                    ToggleSwitch {
                      checked: rowDelegate.modData ? Boolean(rowDelegate.modData.toggle_state) : false
                      busy: (rowDelegate.modId === "ghost_mac" && toggleGhostProc.running)
                        || (rowDelegate.modId === "dns" && toggleDnsProc.running)
                        || (rowDelegate.modId === "badusb" && toggleUsbArmorProc.running)
                      foreground: root.foreground
                      accent: root.accent
                      onToggled: {
                        if (rowDelegate.modId === "ghost_mac") root.toggleGhostMac()
                        else if (rowDelegate.modId === "badusb") root.toggleUsbArmor()
                        else if (rowDelegate.modId === "dns") root.toggleDns()
                      }
                    }
                  }

                  Component {
                    id: badgeComp
                    Text {
                      textFormat: Text.PlainText
                      text: rowDelegate.modStatus.toLowerCase()
                      color: rowDelegate.isAlert
                        ? root.urgent
                        : (rowDelegate.isWarning ? root.warning : root.textTertiary)
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.caption
                      font.bold: rowDelegate.isAlert
                    }
                  }
                }
              }
            }

            // ===== TAB 1: TIMELINE & OMABLOCK BRIDGE =====
            Column {
              visible: root.currentTab === 1
              width: parent.width
              spacing: Style.space(8)

              RowLayout {
                width: parent.width
                spacing: Style.space(6)

                Rectangle {
                  implicitHeight: Style.space(24)
                  Layout.preferredWidth: chainText.implicitWidth + Style.space(16)
                  radius: Style.cornerRadius
                  color: root.subtleFill
                  border.color: root.timelineVerified ? root.accent : root.urgent
                  border.width: 1

                  Text {
                    id: chainText
                    anchors.centerIn: parent
                    textFormat: Text.PlainText
                    text: root.timelineVerified ? "CHAIN VERIFIED" : "CHAIN TAMPERED"
                    color: root.timelineVerified ? root.accent : root.urgent
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption - 1
                    font.bold: true
                  }
                }

                Item { Layout.fillWidth: true }

                Button {
                  text: "Export .md"
                  bordered: true
                  foreground: root.foreground
                  accent: root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption - 1
                  onClicked: root.exportTimelineReport("md")
                }

                Button {
                  text: "Export .json"
                  bordered: true
                  foreground: root.foreground
                  accent: root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption - 1
                  onClicked: root.exportTimelineReport("json")
                }
              }

              RowLayout {
                width: parent.width
                spacing: Style.space(4)

                Repeater {
                  model: ["ALL", "ALERT", "WARNING", "OMABLOCK"]
                  delegate: Button {
                    Layout.fillWidth: true
                    text: String(modelData)
                    bordered: true
                    foreground: root.timelineFilter === modelData ? root.accent : root.foreground
                    accent: root.accent
                    fontFamily: root.fontFamily
                    fontSize: Style.font.caption - 1
                    onClicked: root.timelineFilter = String(modelData)
                  }
                }
              }

              Text {
                visible: root.filteredTimeline.length === 0
                width: parent.width
                textFormat: Text.PlainText
                text: root.timelineLoaded ? "No incident records match this filter." : "Loading incident ledger..."
                color: root.textTertiary
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
              }

              Repeater {
                model: root.filteredTimeline.slice(0, 60)
                delegate: BorderSurface {
                  width: bodyColumn.width
                  radius: Style.cornerRadius
                  color: root.subtleFill
                  borderSpec: Border.flat(
                    (String(modelData.severity || "") === "ALERT" || String(modelData.severity || "") === "CRITICAL")
                      ? root.urgent
                      : root.textTertiary,
                    1
                  )
                  implicitHeight: tlCol.implicitHeight + Style.space(12)

                  Column {
                    id: tlCol
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: Style.space(8)
                    anchors.rightMargin: Style.space(8)
                    spacing: Style.space(2)

                    Text {
                      width: parent.width
                      textFormat: Text.PlainText
                      text: "#" + modelData.seq + " · " + String(modelData.severity || "") + " · " + String(modelData.module || "")
                      color: (String(modelData.severity || "") === "ALERT" || String(modelData.severity || "") === "CRITICAL")
                        ? root.urgent
                        : root.warning
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.caption - 1
                      font.bold: true
                      elide: Text.ElideRight
                    }

                    Text {
                      width: parent.width
                      textFormat: Text.PlainText
                      text: String(modelData.title || "")
                      color: root.foreground
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.caption
                      wrapMode: Text.WordWrap
                    }

                    Text {
                      width: parent.width
                      textFormat: Text.PlainText
                      text: String(modelData.timestamp || "") + " — " + String(modelData.detail || "")
                      color: root.textTertiary
                      font.family: root.fontFamily
                      font.pixelSize: Style.font.caption - 1
                      wrapMode: Text.WrapAnywhere
                    }
                  }
                }
              }
            }

            // ===== TAB 2: HARDENING & FIM =====
            Column {
              visible: root.currentTab === 2
              width: parent.width
              spacing: Style.space(8)

              PanelSectionHeader {
                text: "KERNEL & BOOT HARDENING (" + root.hardeningScore + "/100)"
                foreground: root.foreground
                fontFamily: root.fontFamily
              }

              RowLayout {
                width: parent.width
                spacing: Style.space(6)

                Button {
                  Layout.fillWidth: true
                  readonly property bool armed: root.armedAction === "apply_hardening"
                  text: armed ? "Confirm Apply (Polkit)" : "Apply Hardening"
                  bordered: true
                  foreground: armed ? root.accent : root.foreground
                  accent: root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  onClicked: root.confirmOrArm("apply_hardening", function() { root.applyHardening() })
                }

                Button {
                  Layout.fillWidth: true
                  readonly property bool armed: root.armedAction === "rollback_hardening"
                  text: armed ? "Confirm Rollback" : "Rollback"
                  bordered: true
                  foreground: armed ? root.urgent : root.foreground
                  accent: armed ? root.urgent : root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  onClicked: root.confirmOrArm("rollback_hardening", function() { root.rollbackHardening() })
                }
              }

              Repeater {
                model: root.hardeningChecks
                delegate: RowLayout {
                  width: bodyColumn.width
                  spacing: Style.space(6)

                  Text {
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    textFormat: Text.PlainText
                    text: String(modelData.key || "")
                    color: root.textSecondary
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption - 1
                    elide: Text.ElideRight
                  }

                  Text {
                    textFormat: Text.PlainText
                    text: String(modelData.current || "") + " / " + String(modelData.target || "")
                    color: modelData.passed ? root.accent : root.warning
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption - 1
                    font.bold: !modelData.passed
                  }
                }
              }

              PanelSeparator {
                width: parent.width
                foreground: root.foreground
              }

              PanelSectionHeader {
                text: "PERSISTENCE & PLUGIN FIM"
                foreground: root.foreground
                fontFamily: root.fontFamily
              }

              RowLayout {
                width: parent.width
                spacing: Style.space(6)

                Text {
                  Layout.fillWidth: true
                  Layout.minimumWidth: 0
                  textFormat: Text.PlainText
                  text: root.persistenceModule ? String(root.persistenceModule.summary || "") : "Waiting for scan..."
                  color: root.persistenceModule && root.persistenceModule.status === "ALERT"
                    ? root.urgent
                    : (root.persistenceModule && root.persistenceModule.status === "WARNING" ? root.warning : root.textSecondary)
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  wrapMode: Text.WordWrap
                }

                Button {
                  text: "Approve Baseline"
                  bordered: true
                  foreground: root.foreground
                  accent: root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption - 1
                  onClicked: root.approvePersistence()
                }
              }

              PanelSeparator {
                visible: root.quarantinableIps.length > 0
                width: parent.width
                foreground: root.foreground
              }

              PanelSectionHeader {
                visible: root.quarantinableIps.length > 0
                text: "AUTH BRUTE-FORCE QUARANTINE"
                foreground: root.foreground
                fontFamily: root.fontFamily
              }

              Repeater {
                model: root.quarantinableIps
                delegate: RowLayout {
                  width: bodyColumn.width
                  spacing: Style.space(6)

                  Text {
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                    text: String(modelData)
                    color: root.urgent
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                    font.bold: true
                  }

                  Button {
                    text: "Quarantine IP"
                    bordered: true
                    foreground: root.urgent
                    accent: root.urgent
                    fontFamily: root.fontFamily
                    fontSize: Style.font.caption - 1
                    onClicked: root.quarantineIp(modelData)
                  }
                }
              }
            }

            // ===== TAB 3: OPSEC STUDIO v2 =====
            Column {
              visible: root.currentTab === 3
              width: parent.width
              spacing: Style.space(8)

              PanelSectionHeader {
                text: "OPSEC STUDIO v2"
                foreground: root.foreground
                fontFamily: root.fontFamily
              }

              BorderSurface {
                width: parent.width
                radius: Style.cornerRadius
                color: root.subtleFill
                borderSpec: Border.flat(root.accent, 1)
                implicitHeight: opsecInfoCol.implicitHeight + Style.space(20)

                Column {
                  id: opsecInfoCol
                  anchors.left: parent.left
                  anchors.right: parent.right
                  anchors.verticalCenter: parent.verticalCenter
                  anchors.leftMargin: Style.space(12)
                  anchors.rightMargin: Style.space(12)
                  spacing: Style.space(6)

                  Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: "Drag & Drop Target"
                    color: root.foreground
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                  }

                  Text {
                    width: parent.width
                    textFormat: Text.PlainText
                    text: "Drop JPEG, PNG, WebP, SVG, or PDF files anywhere on this panel for lossless in-memory metadata removal.\n• WebP: strips EXIF/XMP chunks and clears VP8X flags\n• SVG: removes <metadata>, comments, editor attrs; blocks <script>/javascript:\n• PDF: scrubs /Info and XMP interior preserving exact xref offsets"
                    color: root.textSecondary
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption - 1
                    wrapMode: Text.WordWrap
                    lineHeight: 1.3
                  }
                }
              }

              Button {
                width: parent.width
                text: "Scrub Clipboard Image (PNG / WebP / JPEG)"
                iconText: "󰅌"
                bordered: true
                foreground: root.foreground
                accent: root.accent
                fontFamily: root.fontFamily
                fontSize: Style.font.caption
                onClicked: root.scrubClipboard()
              }

              RowLayout {
                width: parent.width
                spacing: Style.space(8)

                Button {
                  Layout.fillWidth: true
                  text: "Scrub File..."
                  iconText: ""
                  bordered: true
                  foreground: root.foreground
                  accent: root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  onClicked: root.openFilePicker()
                }

                Button {
                  Layout.fillWidth: true
                  text: "Scrub Downloads"
                  iconText: ""
                  bordered: true
                  foreground: root.foreground
                  accent: root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  onClicked: root.scrubDownloads()
                }
              }
            }
          }
        }

        // ---------- Pinned Quick Actions Footer ----------
        Column {
          id: footerArea
          Layout.fillWidth: true
          spacing: Style.space(6)

          PanelSeparator {
            width: parent.width
            foreground: root.foreground
          }

          RowLayout {
            width: parent.width
            spacing: Style.space(6)

            Button {
              Layout.fillWidth: true
              text: "Scrub File..."
              iconText: ""
              foreground: root.foreground
              accent: root.accent
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              bordered: true
              onClicked: root.openFilePicker()
            }

            Button {
              Layout.fillWidth: true
              text: "Scrub Clipboard"
              iconText: "󰅌"
              foreground: root.foreground
              accent: root.accent
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              bordered: true
              onClicked: root.scrubClipboard()
            }

            Button {
              Layout.fillWidth: true
              text: "Audit Now"
              iconText: ""
              foreground: root.foreground
              accent: root.accent
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              bordered: true
              onClicked: root.scanNow()
            }
          }
        }
      }

      // ---------- About & Imprint Modal Overlay ----------
      Rectangle {
        id: aboutOverlay
        anchors.fill: parent
        visible: root.showAboutModal
        color: Util.alpha(Commons.Color.popups.background, 0.85)
        z: 99
        clip: true

        MouseArea {
          anchors.fill: parent
          onClicked: root.showAboutModal = false
        }

        Rectangle {
          id: aboutCard
          anchors.centerIn: parent
          width: Math.max(0, parent.width - Style.space(24))
          height: Math.min(Math.max(0, parent.height - Style.space(24)), aboutColumn.implicitHeight + Style.space(32))
          color: Commons.Color.popups.background
          border.color: root.textTertiary
          border.width: 1
          clip: true

          MouseArea { anchors.fill: parent }

          Flickable {
            anchors.fill: parent
            anchors.margins: Style.space(16)
            contentWidth: width
            contentHeight: aboutColumn.implicitHeight
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            flickableDirection: Flickable.VerticalFlick
            interactive: contentHeight > height
            QQC.ScrollBar.vertical: QQC.ScrollBar { policy: QQC.ScrollBar.AsNeeded }

            Column {
              id: aboutColumn
              width: parent.width
              spacing: Style.space(12)

              RowLayout {
                width: parent.width
                spacing: Style.space(8)

                Text {
                  Layout.fillWidth: true
                  Layout.minimumWidth: 0
                  text: root.pluginName
                  textFormat: Text.PlainText
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.title
                  font.bold: true
                  elide: Text.ElideRight
                }

                Button {
                  Layout.alignment: Qt.AlignVCenter
                  text: "✕"
                  tooltipText: "Close"
                  bordered: true
                  foreground: root.foreground
                  accent: root.accent
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  onClicked: root.showAboutModal = false
                }
              }

              Text {
                width: parent.width
                textFormat: Text.PlainText
                text: "Version: " + root.pluginVersion + "\nDeveloper: " + root.pluginAuthor + "\nLicense: " + root.pluginLicense + "\n\n" + root.pluginDescription
                color: root.textSecondary
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                lineHeight: 1.3
                wrapMode: Text.WordWrap
              }

              PanelSeparator {
                width: parent.width
                foreground: root.foreground
              }

              Button {
                width: parent.width
                text: "Source Code (GitHub)"
                iconText: "󰊤"
                bordered: true
                foreground: root.foreground
                accent: root.accent
                fontFamily: root.fontFamily
                fontSize: Style.font.caption
                onClicked: root.safeOpenUrl(root.repoUrl)
              }

              Button {
                width: parent.width
                text: "Buy Me a Coffee"
                iconText: "󰅶"
                bordered: true
                foreground: root.foreground
                accent: root.accent
                fontFamily: root.fontFamily
                fontSize: Style.font.caption
                onClicked: root.safeOpenUrl(root.coffeeUrl)
              }
            }
          }
        }
      }
    }
  }
}
