pragma Singleton
import QtQuick
import Quickshell
import Quickshell.Io

QtObject {
    id: root

    readonly property string homeDir: {
        var h = Quickshell.env("HOME") || ""
        return h.indexOf("/") === 0 ? h : ""
    }
    readonly property string omarchyStateDir: {
        var xdg = Quickshell.env("XDG_STATE_HOME") || ""
        var base = xdg.indexOf("/") === 0 ? xdg : (homeDir !== "" ? homeDir + "/.local/state" : "")
        return base !== "" ? base + "/omarchy/current" : ""
    }

    property string themeName: "monotone"
    property bool isDarkTheme: true

    // Dynamic Color Palette
    property color bgDark: "#0a0a0a"
    property color bgBase: "#111111"
    property color bgSurface: "#1a1a1a"
    property color bgCard: "#222222"
    property color bgCardHover: "#2c2c2c"
    property color border: "#333333"
    property color borderLight: "#444444"

    property color textMain: "#e5e5e5"
    property color textMuted: "#888888"
    property color textDim: "#555555"

    property color accent: "#b8b8b8"
    property color accentHover: "#cccccc"
    property color accentSuccess: "#a6da95"
    property color accentWarning: "#eed49f"
    property color accentDanger: "#ed8796"

    // Square corners, like the rest of Omarchy
    readonly property int radiusSm: 0
    readonly property int radiusMd: 0
    readonly property int radiusLg: 0

    readonly property string fontFamily: "JetBrainsMono Nerd Font"
    readonly property string monoFont: "JetBrainsMono Nerd Font"
    readonly property string iconFont: "JetBrainsMono Nerd Font"

    // Themeable Monochrome Icons (Unicode Font Glyph Standard - Zero Emoji Policy)
    readonly property string iconShield: "\uf132"
    readonly property string iconShieldCheck: "\uf3ed"
    readonly property string iconShieldAlert: "\uf3eb"
    readonly property string iconBrain: "\uf5dc"
    readonly property string iconNetwork: "\uf1eb"
    readonly property string iconUsb: "\uf287"
    readonly property string iconLock: "\uf023"
    readonly property string iconUnlock: "\uf09c"
    readonly property string iconCheck: "\uf00c"
    readonly property string iconTimes: "\uf00d"
    readonly property string iconRefresh: "\uf021"
    readonly property string iconSnowflake: "\uf2dc"
    readonly property string iconTrash: "\uf1f8"
    readonly property string iconEye: "\uf06e"

    property string lastLoadedRaw: ""

    function safeColor(val, fallback) {
        var fb = fallback || "#111111"
        if (val === undefined || val === null || String(val).trim() === "") {
            try { return Qt.color(fb) } catch (e) { return "#111111" }
        }
        try {
            return Qt.color(String(val).trim())
        } catch (e) {
            try { return Qt.color(fb) } catch (e2) { return "#111111" }
        }
    }

    function alpha(col, a) {
        var c = safeColor(col, "#e5e5e5")
        return Qt.rgba(c.r, c.g, c.b, a)
    }

    function loadColors(raw) {
        if (!raw || String(raw).trim().length === 0 || raw === lastLoadedRaw) return
        lastLoadedRaw = raw

        var dict = {}
        var lines = String(raw).split("\n")
        for (var i = 0; i < lines.length; i++) {
            var line = lines[i].trim()
            if (!line || line.charAt(0) === '#') continue
            var match = line.match(/^([A-Za-z0-9_-]+)\s*=\s*["']?([^"'\r\n]+?)["']?\s*(?:#.*)?$/)
            if (match) {
                dict[match[1].toLowerCase()] = match[2].trim()
            }
        }

        var mode = String(dict["mode"] || "").toLowerCase()
        var baseRaw = dict["background"] || dict["bg"] || ""
        if (mode === "light" || mode === "dark") {
            root.isDarkTheme = (mode !== "light")
        } else if (baseRaw !== "") {
            var probe = root.safeColor(baseRaw, "#111111")
            var lum = 0.2126 * probe.r + 0.7152 * probe.g + 0.0722 * probe.b
            root.isDarkTheme = (lum < 0.5)
        } else {
            root.isDarkTheme = true
        }

        var defaultBase = root.isDarkTheme ? "#111111" : "#f5f5f5"
        var defaultFg = root.isDarkTheme ? "#e5e5e5" : "#1a1a1a"
        var base = root.safeColor(baseRaw, defaultBase)
        var fg = root.safeColor(dict["foreground"] || dict["fg"], defaultFg)
        var acc = root.safeColor(dict["accent"] || dict["color4"] || dict["color6"], "#b8b8b8")
        var selRaw = dict["selection"] || dict["selection_background"] || ""
        var sel = selRaw !== "" ? root.safeColor(selRaw, defaultBase) : null
        var mutRaw = dict["muted"] || dict["color8"] || ""
        var mut = mutRaw !== "" ? root.safeColor(mutRaw, defaultFg) : null

        root.bgBase = base

        if (root.isDarkTheme) {
            root.bgDark = dict["dark_background"] ? root.safeColor(dict["dark_background"], defaultBase) : Qt.darker(base, 1.25)
            root.bgSurface = dict["lighter_background"]
                ? root.safeColor(dict["lighter_background"], defaultBase)
                : (sel !== null ? sel : Qt.lighter(base, 1.3))
            root.bgCard = (sel !== null && selRaw !== baseRaw) ? sel : Qt.lighter(base, 1.5)
            root.bgCardHover = Qt.lighter(root.bgCard, 1.15)
            root.border = mut !== null ? mut : Qt.rgba(fg.r, fg.g, fg.b, 0.2)
            root.borderLight = Qt.rgba(acc.r, acc.g, acc.b, 0.35)
            root.textMain = root.safeColor(dict["bright_foreground"], fg)
            root.textMuted = dict["light_foreground"]
                ? root.safeColor(dict["light_foreground"], defaultFg)
                : (mut !== null ? mut : Qt.rgba(fg.r, fg.g, fg.b, 0.68))
            root.textDim = dict["dark_foreground"]
                ? root.safeColor(dict["dark_foreground"], defaultFg)
                : (dict["color8"] ? root.safeColor(dict["color8"], defaultFg) : Qt.rgba(fg.r, fg.g, fg.b, 0.45))
            root.accentHover = Qt.lighter(acc, 1.15)
        } else {
            root.bgDark = Qt.darker(base, 1.08)
            root.bgSurface = Qt.lighter(base, 1.02)
            root.bgCard = Qt.darker(base, 1.04)
            root.bgCardHover = Qt.darker(root.bgCard, 1.06)
            root.border = mut !== null ? mut : Qt.rgba(fg.r, fg.g, fg.b, 0.2)
            root.borderLight = Qt.rgba(acc.r, acc.g, acc.b, 0.35)
            root.textMain = root.safeColor(dict["bright_foreground"], fg)
            root.textMuted = dict["light_foreground"]
                ? root.safeColor(dict["light_foreground"], defaultFg)
                : (mut !== null ? mut : Qt.rgba(fg.r, fg.g, fg.b, 0.68))
            root.textDim = Qt.rgba(fg.r, fg.g, fg.b, 0.48)
            root.accentHover = Qt.darker(acc, 1.12)
        }

        root.accent = acc
        root.accentSuccess = root.safeColor(dict["bright_green"] || dict["green"], "#a6da95")
        root.accentWarning = root.safeColor(dict["yellow"] || dict["bright_yellow"], "#eed49f")
        root.accentDanger = root.safeColor(dict["red"] || dict["bright_red"], "#ed8796")
    }

    property FileView colorsFile: FileView {
        id: colorsFile
        path: root.omarchyStateDir !== "" ? root.omarchyStateDir + "/theme/colors.toml" : ""
        watchChanges: true
        printErrors: false
        onLoaded: root.loadColors(text())
        onFileChanged: reload()
    }

    property FileView themeNameFile: FileView {
        id: themeNameFile
        path: root.omarchyStateDir !== "" ? root.omarchyStateDir + "/theme.name" : ""
        watchChanges: true
        printErrors: false
        onLoaded: {
            var n = String(text() || "").trim()
            if (n.length > 0 && n !== root.themeName) {
                root.themeName = n
                root.lastLoadedRaw = ""
                colorsFile.reload()
            }
        }
        onFileChanged: {
            reload()
            root.lastLoadedRaw = ""
            colorsFile.reload()
        }
    }
}
