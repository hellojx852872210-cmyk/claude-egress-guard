import AppKit
import ApplicationServices
import Foundation

struct InstanceSpec {
    let name: String
    let label: String
    let expectedIP: String
    let support: URL
    let hasCliQuota: Bool
}

// Written by install.py from the shared config (egress_config.py is the single source of
// truth for defaults); the panel never derives paths or exits on its own.
let codeSupport = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(".local/share/claude-official-app")
let resolvedConfig: [String: Any] = {
    guard let data = try? Data(contentsOf: codeSupport.appendingPathComponent("instances.json")),
          let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [:] }
    return object
}()
let pythonPath = resolvedConfig["python"] as? String ?? "/opt/homebrew/bin/python3"
let specs: [InstanceSpec] = ((resolvedConfig["instances"] as? [[String: Any]]) ?? []).prefix(2).compactMap { item in
    guard let name = item["name"] as? String, let ip = item["expected_ip"] as? String,
          let support = item["support"] as? String else { return nil }
    return InstanceSpec(name: name, label: item["title"] as? String ?? name, expectedIP: ip,
                        support: URL(fileURLWithPath: support), hasCliQuota: item["has_cli_quota"] as? Bool ?? false)
}

let arguments = CommandLine.arguments
let previewIndex = arguments.firstIndex(of: "--preview")
let previewPath = previewIndex.flatMap { $0 + 1 < arguments.count ? arguments[$0 + 1] : nil }
    ?? Bundle.main.url(forResource: "guard-preview-state", withExtension: "json")?.path
let renderIndex = arguments.firstIndex(of: "--render")
let renderPath = renderIndex.flatMap { $0 + 1 < arguments.count ? arguments[$0 + 1] : nil }

func attribute(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
    var value: CFTypeRef?
    return AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success ? value : nil
}

func stringAttribute(_ element: AXUIElement, _ name: String) -> String {
    return (attribute(element, name) as? String) ?? ""
}

func safeDismiss(_ text: String, _ labels: [String]) -> String? {
    let lower = text.lowercased()
    let sensitive = ["keychain", "password", "permission", "sign in", "log in", "login", "certificate", "security", "privacy", "terms", "consent", "purchase", "payment", "authorize", "钥匙串", "密码", "权限", "登录", "授权", "证书", "安全", "隐私", "条款", "付款", "支付", "额度"]
    if sensitive.contains(where: { lower.contains($0) }) { return nil }
    let ordinary = ["what's new", "whats new", "new features", "quick tour", "take a tour", "update available", "new version available", "try cowork", "新功能介绍", "看看新功能", "快速导览", "版本更新", "发现新版本", "体验新功能"]
    guard ordinary.contains(where: { lower.contains($0) }) else { return nil }
    for wanted in ["Not now", "Maybe later", "Later", "Dismiss", "No thanks", "Skip", "Close", "稍后", "以后再说", "暂不", "不用了", "跳过", "关闭"] {
        if let match = labels.first(where: { $0.lowercased() == wanted.lowercased() }) { return match }
    }
    return nil
}

final class InstanceCard {
    let spec: InstanceSpec
    let box = NSView()
    let header = NSTextField(labelWithString: "")
    let ip = NSTextField(labelWithString: "")
    let status = NSTextField(labelWithString: "正在准备守卫…")
    let quota = NSTextField(labelWithString: "")
    let startStop = NSButton(title: "启动", target: nil, action: nil)
    let external = NSButton(title: "外链锁", target: nil, action: nil)
    var backend: Process?
    var state: [String: Any] = [:]

    init(spec: InstanceSpec, frame: NSRect, index: Int, target: AnyObject, toggleAction: Selector, externalAction: Selector) {
        self.spec = spec
        box.frame = frame
        box.wantsLayer = true
        box.layer?.cornerRadius = 10
        box.layer?.backgroundColor = NSColor.white.withAlphaComponent(0.06).cgColor

        header.stringValue = spec.label
        header.font = .systemFont(ofSize: 12, weight: .semibold)
        header.textColor = .labelColor
        header.frame = NSRect(x: 12, y: 74, width: 120, height: 18)
        box.addSubview(header)

        ip.stringValue = "目标 \(spec.expectedIP)"
        ip.font = .monospacedDigitSystemFont(ofSize: 12, weight: .medium)
        ip.textColor = .labelColor
        ip.frame = NSRect(x: 132, y: 74, width: 202, height: 18)
        ip.alignment = .right
        box.addSubview(ip)

        status.font = .systemFont(ofSize: 11)
        status.textColor = .secondaryLabelColor
        status.lineBreakMode = .byTruncatingTail
        status.frame = NSRect(x: 12, y: 50, width: 322, height: 18)
        box.addSubview(status)

        quota.font = .systemFont(ofSize: 10)
        quota.textColor = .secondaryLabelColor
        quota.lineBreakMode = .byTruncatingTail
        quota.frame = NSRect(x: 12, y: 12, width: 188, height: 32)
        quota.maximumNumberOfLines = 2
        box.addSubview(quota)

        external.frame = NSRect(x: 204, y: 12, width: 64, height: 24)
        external.bezelStyle = .rounded
        external.font = .systemFont(ofSize: 10)
        external.tag = index
        external.target = target
        external.action = externalAction
        external.toolTip = "切换本账号外链锁定模式（切换会重启本账号 App；登录链接只在各自专属出口浏览器打开）"
        box.addSubview(external)

        startStop.frame = NSRect(x: 272, y: 12, width: 62, height: 24)
        startStop.bezelStyle = .rounded
        startStop.font = .systemFont(ofSize: 10)
        startStop.tag = index
        startStop.target = target
        startStop.action = toggleAction
        box.addSubview(startStop)
    }
}

final class GuardUI: NSObject, NSApplicationDelegate {
    var panel: NSPanel!
    var effect: NSVisualEffectView!
    let expandedSize = NSSize(width: 382, height: 304)
    let compactSize = NSSize(width: 288, height: 60)
    let expandedContent = NSView(frame: NSRect(x: 0, y: 0, width: 382, height: 304))
    let compactContent = NSView(frame: NSRect(x: 0, y: 0, width: 288, height: 60))
    let compactRow1 = NSTextField(labelWithString: "实例1 · 待核对")
    let compactRow2 = NSTextField(labelWithString: "")
    var isCollapsed = false
    var cards: [InstanceCard] = []
    var timer: Timer?
    var popupEnabled = true
    var lastPopupCheck = Date.distantPast
    var lastManual = Date.distantPast
    var localPopupCount = 0
    let title = NSTextField(labelWithString: "Claude 出口守卫")
    let detail = NSTextField(labelWithString: "普通提示：待授权")
    let refresh = NSButton(title: "刷新状态/额度", target: nil, action: nil)
    let popup = NSButton(title: "提示权限", target: nil, action: nil)

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        createPanel()
        if previewPath == nil {
            for card in cards { startBackend(card) }
        }
        tick()
        timer = Timer.scheduledTimer(timeInterval: 1, target: self, selector: #selector(tick), userInfo: nil, repeats: true)
        if let output = renderPath {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) {
                self.render(output)
                NSApp.terminate(nil)
            }
        }
    }

    func createPanel() {
        let screen = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        panel = NSPanel(contentRect: NSRect(x: screen.maxX - 410, y: screen.maxY - 330, width: expandedSize.width, height: expandedSize.height),
                        styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        panel.title = previewPath == nil ? "Claude 出口守卫 · 固定出口" : "Claude 官方守卫 · 界面预览"
        panel.level = .floating
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.isMovableByWindowBackground = true
        panel.hidesOnDeactivate = false
        panel.isFloatingPanel = true
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isReleasedWhenClosed = false
        effect = NSVisualEffectView(frame: NSRect(origin: .zero, size: expandedSize))
        effect.material = .hudWindow
        effect.blendingMode = .behindWindow
        effect.state = .active
        effect.wantsLayer = true
        effect.layer?.cornerRadius = 16
        effect.layer?.masksToBounds = true
        panel.contentView = effect
        effect.addSubview(expandedContent)
        effect.addSubview(compactContent)

        title.font = .systemFont(ofSize: 14, weight: .semibold)
        title.textColor = .labelColor
        title.frame = NSRect(x: 18, y: 270, width: 220, height: 20)
        expandedContent.addSubview(title)

        let collapse = NSButton(title: "收起", target: self, action: #selector(toggleCollapsed))
        collapse.isBordered = false
        collapse.font = .systemFont(ofSize: 10)
        collapse.frame = NSRect(x: 300, y: 268, width: 38, height: 24)
        collapse.toolTip = "收起为双行状态条，两个实例后台监测继续运行"
        expandedContent.addSubview(collapse)

        let close = NSButton(title: "×", target: self, action: #selector(quit))
        close.isBordered = false
        close.font = .systemFont(ofSize: 19)
        close.frame = NSRect(x: 342, y: 268, width: 25, height: 25)
        close.toolTip = "退出守卫会关闭受守卫的官方 App，不影响其他 Claude 客户端或终端"
        expandedContent.addSubview(close)

        let yPositions: [CGFloat] = [160, 54]
        if specs.isEmpty {
            title.stringValue = "未找到 instances.json，请先运行 install.py"
            title.textColor = .systemRed
        }
        for (index, spec) in specs.enumerated() {
            let card = InstanceCard(spec: spec,
                                    frame: NSRect(x: 18, y: yPositions[index], width: 346, height: 100),
                                    index: index,
                                    target: self,
                                    toggleAction: #selector(toggleInstanceApp(_:)),
                                    externalAction: #selector(toggleInstanceExternal(_:)))
            cards.append(card)
            expandedContent.addSubview(card.box)
        }

        detail.font = .systemFont(ofSize: 10)
        detail.textColor = .secondaryLabelColor
        detail.frame = NSRect(x: 18, y: 32, width: 346, height: 16)
        detail.toolTip = "各账号独立目录、独立钥匙串、固定专属中继端口与来源进程鉴权，严禁跨出口混用。"
        expandedContent.addSubview(detail)

        refresh.frame = NSRect(x: 18, y: 6, width: 166, height: 24)
        refresh.bezelStyle = .rounded
        refresh.font = .systemFont(ofSize: 11)
        refresh.target = self
        refresh.action = #selector(refreshQuota)
        expandedContent.addSubview(refresh)

        popup.frame = NSRect(x: 198, y: 6, width: 166, height: 24)
        popup.bezelStyle = .rounded
        popup.font = .systemFont(ofSize: 11)
        popup.target = self
        popup.action = #selector(togglePopup)
        expandedContent.addSubview(popup)

        compactRow1.font = .monospacedDigitSystemFont(ofSize: 11, weight: .medium)
        compactRow1.frame = NSRect(x: 12, y: 32, width: 218, height: 18)
        compactRow1.lineBreakMode = .byTruncatingTail
        compactRow2.font = .monospacedDigitSystemFont(ofSize: 11, weight: .medium)
        compactRow2.frame = NSRect(x: 12, y: 10, width: 218, height: 18)
        compactRow2.lineBreakMode = .byTruncatingTail
        compactContent.addSubview(compactRow1)
        compactContent.addSubview(compactRow2)

        let expand = NSButton(title: "展开", target: self, action: #selector(toggleCollapsed))
        expand.bezelStyle = .rounded
        expand.font = .systemFont(ofSize: 10)
        expand.frame = NSRect(x: 234, y: 17, width: 44, height: 26)
        expand.toolTip = "展开双账号守卫详情"
        compactContent.addSubview(expand)

        setCollapsed(previewPath == nil && UserDefaults.standard.bool(forKey: "GuardCollapsed"))
        panel.orderFrontRegardless()
    }

    @objc func toggleCollapsed() {
        setCollapsed(!isCollapsed)
        if previewPath == nil { UserDefaults.standard.set(isCollapsed, forKey: "GuardCollapsed") }
    }

    func setCollapsed(_ collapsed: Bool) {
        let previous = panel.frame
        let size = collapsed ? compactSize : expandedSize
        let visible = panel.screen?.visibleFrame ?? NSScreen.main?.visibleFrame ?? previous
        var frame = NSRect(x: previous.maxX - size.width, y: previous.maxY - size.height,
                           width: size.width, height: size.height)
        frame.origin.x = max(visible.minX, min(frame.origin.x, visible.maxX - frame.width))
        frame.origin.y = max(visible.minY, min(frame.origin.y, visible.maxY - frame.height))
        isCollapsed = collapsed
        expandedContent.isHidden = collapsed
        compactContent.isHidden = !collapsed
        panel.setFrame(frame, display: true)
        effect.frame = NSRect(origin: .zero, size: size)
    }

    func startBackend(_ card: InstanceCard) {
        try? FileManager.default.createDirectory(at: card.spec.support.appendingPathComponent("commands"),
                                                 withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let process = Process()
        process.executableURL = URL(fileURLWithPath: pythonPath)
        process.arguments = ["-B", codeSupport.appendingPathComponent("controller.py").path,
                             "--instance", card.spec.name, "--parent-pid", String(getpid())]
        process.currentDirectoryURL = codeSupport
        let log = card.spec.support.appendingPathComponent("guard-console.log")
        FileManager.default.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
        if let handle = try? FileHandle(forWritingTo: log) {
            _ = try? handle.seekToEnd()
            process.standardOutput = handle
            process.standardError = handle
        }
        do { try process.run(); card.backend = process }
        catch { card.status.stringValue = "守卫进程启动失败"; card.status.textColor = .systemRed }
    }

    func sendCommand(_ card: InstanceCard, _ action: String) {
        guard previewPath == nil, let session = card.state["session"] as? String else { return }
        let value = ["session": session, "action": action]
        if let data = try? JSONSerialization.data(withJSONObject: value) {
            try? data.write(to: card.spec.support.appendingPathComponent("commands/\(UUID().uuidString).json"), options: .atomic)
        }
    }

    @objc func toggleInstanceApp(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < cards.count else { return }
        let card = cards[sender.tag]
        let phase = card.state["phase"] as? String ?? ""
        sendCommand(card, (phase == "active" || phase == "paused") ? "stop" : "start")
    }

    @objc func toggleInstanceExternal(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < cards.count else { return }
        let card = cards[sender.tag]
        let locked = card.state["external_locked"] as? Bool ?? true
        let alert = NSAlert()
        alert.messageText = locked ? "临时放行 \(card.spec.label) 外链？" : "恢复 \(card.spec.label) 外链锁定？"
        alert.informativeText = "切换会重启该账号的官方App。锁定模式下登录/外链只会在绑定 \(card.spec.expectedIP) 的专属浏览器中打开。"
        alert.addButton(withTitle: "重启该账号App并切换")
        alert.addButton(withTitle: "取消")
        if alert.runModal() == .alertFirstButtonReturn {
            sendCommand(card, locked ? "external_block_off" : "external_block_on")
        }
    }

    @objc func refreshQuota() {
        lastManual = Date()
        for card in cards { sendCommand(card, "refresh") }
    }

    @objc func quit() { NSApp.terminate(nil) }

    @objc func togglePopup() {
        if !AXIsProcessTrusted() {
            let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
            _ = AXIsProcessTrustedWithOptions(options)
        } else { popupEnabled.toggle() }
        tick()
    }

    func resetTime(_ value: Any?) -> String {
        guard let text = value as? String else { return "" }
        let iso = ISO8601DateFormatter()
        var date = iso.date(from: text)
        if date == nil { iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]; date = iso.date(from: text) }
        guard let date else { return "" }
        let formatter = DateFormatter()
        formatter.timeZone = TimeZone(identifier: "America/New_York")
        formatter.dateFormat = "M/d HH:mm"
        return "(\(formatter.string(from: date)))"
    }

    func formatQuota(_ card: InstanceCard) -> String {
        if !card.spec.hasCliQuota {
            let email = card.state["account_email"] as? String
            let uuid = card.state["account_uuid"] as? String
            let acctText = email ?? (uuid.map { "账号 \(String($0.prefix(8)))" } ?? "待你在App内登录")
            return "\(acctText)\n无终端凭证 · 出口独立锁定 \(card.spec.expectedIP)"
        }
        let quota = card.state["quota"] as? [String: Any]
        let usage = quota?["usage"] as? [String: Any]
        let five = (usage?["five_hour"] as? [String: Any])?["remaining"] as? Double
        let week = (usage?["seven_day"] as? [String: Any])?["remaining"] as? Double
        let fiveText = five.map { String(format: "5h剩 %.0f%%", $0) } ?? "5h —"
        let weekText = week.map { String(format: "周剩 %.0f%%", $0) + resetTime((usage?["seven_day"] as? [String: Any])?["resets_at"]) } ?? "周 —"
        let failed = card.state["quota_error"] as? String
        let suffix = failed == nil ? "" : " · 凭证待刷新"
        return "\(fiveText) · \(weekText)\(suffix)\n出口锁定 \(card.spec.expectedIP)"
    }

    func updateCard(_ card: InstanceCard) -> (String, NSColor) {
        let path: URL
        if let preview = previewPath, card.spec.name == specs.first?.name {
            path = URL(fileURLWithPath: preview)
        } else {
            path = card.spec.support.appendingPathComponent("state.json")
        }
        if let data = try? Data(contentsOf: path),
           let loaded = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            card.state = loaded
        }
        let phase = card.state["phase"] as? String ?? "checking"
        let updated = card.state["updated_at"] as? Double ?? 0
        let stale = previewPath == nil && phase == "active" && Date().timeIntervalSince1970 - updated > 10
        let locked = card.state["external_locked"] as? Bool ?? true
        card.external.title = locked ? "外链锁" : "外链放"
        card.external.isEnabled = card.state["session"] != nil && phase != "checking"
        card.status.stringValue = stale ? "状态过期，请停止本账号 App" : (card.state["message"] as? String ?? "正在准备守卫…")
        let hadFailure = card.state["last_failure"] is [String: Any]
        let color: NSColor
        if phase == "blocked" || stale || hadFailure {
            color = .systemRed
        } else if phase == "paused" {
            color = .systemOrange
        } else if phase == "active" {
            color = locked ? .systemGreen : .systemOrange
        } else {
            color = .secondaryLabelColor
        }
        card.status.textColor = color
        if let address = card.state["exit_ip"] as? String {
            let checked = card.state["last_ip_check_at"] as? Double ?? 0
            let verified = (phase == "active" && !stale && Date().timeIntervalSince1970 - checked < 90 && address == card.spec.expectedIP)
            card.ip.stringValue = verified ? "\(address) · 已核对" : "上次 \(address)"
            card.ip.textColor = verified ? .systemGreen : .secondaryLabelColor
        } else {
            card.ip.stringValue = "目标 \(card.spec.expectedIP)"
            card.ip.textColor = .secondaryLabelColor
        }
        card.quota.stringValue = formatQuota(card)
        card.startStop.title = (phase == "active" || phase == "paused") ? "停止" : "启动"
        let shortState = phase == "active" ? "运行中" : (phase == "paused" ? "出口暂停" : (phase == "blocked" ? "已阻断" : "已停止"))
        return ("\(card.spec.label)：\(card.state["exit_ip"] as? String ?? card.spec.expectedIP) · \(shortState)", color)
    }

    @objc func tick() {
        var totalBlocked = 0
        var totalRejected = 0
        for (index, card) in cards.enumerated() {
            let (compactText, compactColor) = updateCard(card)
            if index == 0 {
                compactRow1.stringValue = compactText
                compactRow1.textColor = compactColor
            } else if index == 1 {
                compactRow2.stringValue = compactText
                compactRow2.textColor = compactColor
            }
            totalBlocked += card.state["blocked_count"] as? Int ?? 0
            totalRejected += card.state["peer_rejected_count"] as? Int ?? 0
        }
        let trusted = AXIsProcessTrusted()
        let popupState = !trusted ? "普通提示需授权" : (popupEnabled ? "提示自动处理" : "提示暂停")
        detail.stringValue = "\(popupState) · 已处理 \(localPopupCount) · 拒绝 \(totalBlocked) · 跨实例拦截 \(totalRejected)"
        refresh.isEnabled = Date().timeIntervalSince(lastManual) >= 30
        if trusted && popupEnabled && previewPath == nil && Date().timeIntervalSince(lastPopupCheck) > 2 {
            lastPopupCheck = Date()
            for card in cards {
                let phase = card.state["phase"] as? String ?? ""
                let updated = card.state["updated_at"] as? Double ?? 0
                let stale = Date().timeIntervalSince1970 - updated > 10
                if phase == "active" && !stale { inspectOrdinaryDialogs(card) }
            }
        }
    }

    func inspectOrdinaryDialogs(_ card: InstanceCard) {
        guard let rawPid = card.state["app_pid"] as? Int,
              let expected = card.state["app_path"] as? String,
              let running = NSRunningApplication(processIdentifier: pid_t(rawPid)),
              running.bundleURL?.resolvingSymlinksInPath().path == URL(fileURLWithPath: expected).resolvingSymlinksInPath().path else { return }
        let application = AXUIElementCreateApplication(pid_t(rawPid))
        AXUIElementSetMessagingTimeout(application, 0.1)
        guard let windows = attribute(application, kAXWindowsAttribute) as? [AXUIElement] else { return }
        let deadline = Date().addingTimeInterval(0.18)
        var queue = windows.map { ($0, 0) }
        var count = 0
        while !queue.isEmpty && count < 120 && Date() < deadline {
            let (element, depth) = queue.removeFirst()
            count += 1
            let role = stringAttribute(element, kAXRoleAttribute)
            let subrole = stringAttribute(element, kAXSubroleAttribute)
            if role == "AXWebArea" {
                let raw = attribute(element, kAXURLAttribute)
                let url = (raw as? URL) ?? URL(string: (raw as? String) ?? "")
                let host = url?.host?.lowercased() ?? ""
                if host != "claude.ai" && host != "claude.com" && host != "www.claude.ai" { continue }
            }
            if role == "AXSheet" || role == "AXDialog" || subrole == "AXDialog" {
                if dismissOrdinary(element) { localPopupCount += 1; sendCommand(card, "popup_dismissed"); return }
            } else if depth < 7, let children = attribute(element, kAXChildrenAttribute) as? [AXUIElement] {
                queue.append(contentsOf: children.prefix(35).map { ($0, depth + 1) })
            }
        }
    }

    func dismissOrdinary(_ root: AXUIElement) -> Bool {
        var queue = [root]
        var text = ""
        var buttons: [(String, AXUIElement)] = []
        var count = 0
        while !queue.isEmpty && count < 80 && text.count < 8192 {
            let element = queue.removeFirst()
            count += 1
            let role = stringAttribute(element, kAXRoleAttribute)
            let title = stringAttribute(element, kAXTitleAttribute)
            let description = stringAttribute(element, kAXDescriptionAttribute)
            text += " " + title + " " + description
            if role == "AXStaticText" { text += " " + stringAttribute(element, kAXValueAttribute) }
            if role == "AXButton" { buttons.append((title.isEmpty ? description : title, element)) }
            if let children = attribute(element, kAXChildrenAttribute) as? [AXUIElement] { queue.append(contentsOf: children.prefix(30)) }
        }
        guard let wanted = safeDismiss(text, buttons.map { $0.0 }), let target = buttons.first(where: { $0.0 == wanted }) else { return false }
        return AXUIElementPerformAction(target.1, kAXPressAction as CFString) == .success
    }

    func render(_ path: String) {
        guard let view = panel.contentView, let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        if let png = bitmap.representation(using: .png, properties: [:]) { try? png.write(to: URL(fileURLWithPath: path)) }
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if previewPath == nil {
            for card in cards {
                sendCommand(card, "quit")
                if let backend = card.backend, backend.isRunning {
                    backend.terminate()
                }
            }
            for card in cards {
                if let backend = card.backend, backend.isRunning {
                    backend.waitUntilExit()
                }
            }
        }
        return .terminateNow
    }
}

umask(0o077)
if let index = arguments.firstIndex(of: "--policy-test"), index + 1 < arguments.count {
    let data = try Data(contentsOf: URL(fileURLWithPath: arguments[index + 1]))
    let cases = try JSONSerialization.jsonObject(with: data) as! [[String: Any]]
    let results: [Any] = cases.map { row in
        safeDismiss(row["text"] as? String ?? "", row["buttons"] as? [String] ?? []) as Any? ?? NSNull()
    }
    print(String(data: try JSONSerialization.data(withJSONObject: results), encoding: .utf8)!)
    exit(0)
}
let app = NSApplication.shared
let delegate = GuardUI()
app.delegate = delegate
app.run()
