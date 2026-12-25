import AppKit
import Combine
import Foundation
import SwiftUI

struct PingEntry {
    let rttMs: Double?
    let error: String?
}

final class AppModel: ObservableObject {
    static let autoSelection = "__auto__"

    @Published var status: HelperStatus = .disconnected
    @Published var profileName: String = ""
    @Published var metaUser: String = ""
    @Published var metaQuotaBytes: UInt64?
    @Published var metaUsedBytes: Int64?
    @Published var metaExpiresAt: UInt64?
    @Published var metaMaxDevices: Int?
    @Published var subscriptionUrl: String
    @Published var subIntervalMinutes: Int
    @Published var subStatus: String?
    @Published var subError: String?
    @Published var subRefreshing = false
    @Published var lastSubRefresh: Date?
    @Published var key: String
    @Published var carrierChoice: String
    @Published var serverSelection: String
    @Published var servers: [HelperServer] = []
    @Published var pings: [String: PingEntry] = [:]
    @Published var pingingAll: Bool = false
    @Published var errorText: String?
    @Published var helperInstalled: Bool = false
    @Published var busy: Bool = false

    var onStatusChanged: (() -> Void)?
    var onRequestSettings: (() -> Void)?

    private var timer: Timer?
    private var installing = false
    private var catalogLoading = false
    private var lastCatalogAttempt = Date.distantPast
    private var lastSubAttempt = Date.distantPast
    private var deviceName: String = "macOS"

    init() {
        key = UserDefaults.standard.string(forKey: "subscriptionKey") ?? ""
        carrierChoice = UserDefaults.standard.string(forKey: "carrierChoice") ?? ""
        serverSelection = UserDefaults.standard.string(forKey: "serverSelection") ?? AppModel.autoSelection
        subscriptionUrl = UserDefaults.standard.string(forKey: "subscriptionUrl") ?? ""
        let storedInterval = UserDefaults.standard.integer(forKey: "subIntervalMinutes")
        subIntervalMinutes = AppModel.normalizeInterval(storedInterval > 0 ? storedInterval : 15)
        let storedDevice = UserDefaults.standard.string(forKey: "deviceName") ?? ""
        if storedDevice.isEmpty {
            let host = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
            let suffix = String(format: "%04x", Int.random(in: 0...0xffff))
            deviceName = "macOS · \(host) · \(suffix)"
            UserDefaults.standard.set(deviceName, forKey: "deviceName")
        } else {
            deviceName = storedDevice
        }
        let ts = UserDefaults.standard.double(forKey: "lastSubRefresh")
        lastSubRefresh = ts > 0 ? Date(timeIntervalSince1970: ts) : nil
        startPolling()
        if !key.isEmpty {
            refreshCatalog()
        }
        maybeAutoRefreshSubscription()
    }

    static func normalizeInterval(_ value: Int) -> Int {
        return value == 60 || value == 180 ? value : 15
    }

    var hasSubscription: Bool { !subscriptionUrl.isEmpty }

    var isOn: Bool { status.isOn }
    var hasKey: Bool { !key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var isAutoSelection: Bool {
        serverSelection.isEmpty || serverSelection == AppModel.autoSelection || serverSelection.lowercased() == "auto"
    }

    var currentServerLabel: String {
        if servers.count == 1 {
            return servers[0].name
        }
        if !isAutoSelection {
            if status.state == "connected", let current = status.server,
               !current.isEmpty, current != serverSelection {
                return "\(serverSelection) → \(current)"
            }
            return serverSelection
        }
        if let current = status.server, !current.isEmpty {
            return "Авто · \(current)"
        }
        return "Авто"
    }

    func pingText(for name: String) -> String {
        guard let entry = pings[name] else { return pingingAll ? "…" : "—" }
        if let rtt = entry.rttMs {
            return "\(Int(rtt.rounded())) мс"
        }
        if let error = entry.error, !error.isEmpty {
            return "—"
        }
        return pingingAll ? "…" : "—"
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        let units = ["Б", "КБ", "МБ", "ГБ", "ТБ"]
        if bytes < 1024 { return "\(bytes) Б" }
        var value = Double(bytes)
        var index = 0
        while value >= 1024 && index < units.count - 1 {
            value /= 1024
            index += 1
        }
        if abs(value - value.rounded()) < 0.05 {
            return "\(Int(value.rounded())) \(units[index])"
        }
        return String(format: "%.1f %@", value, units[index])
    }

    private func formatExpiry(_ timestamp: UInt64) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "dd.MM.yyyy"
        return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(timestamp)))
    }

    var metaLine: String {
        var parts: [String] = []
        if !metaUser.isEmpty { parts.append(metaUser) }
        if let used = metaUsedBytes, used >= 0 {
            let usedText = formatBytes(UInt64(used))
            if let quota = metaQuotaBytes {
                parts.append("\(usedText) / \(formatBytes(quota))")
            } else {
                parts.append(usedText)
            }
        } else if let quota = metaQuotaBytes {
            parts.append(quota == 0 ? "лимит 0 Б" : "лимит \(formatBytes(quota))")
        }
        if let expires = metaExpiresAt {
            parts.append(expires > 0 ? "до \(formatExpiry(expires))" : "бессрочно")
        }
        return parts.joined(separator: " · ")
    }

    var statusTitle: String {
        switch status.state {
        case "connected":
            if let rtt = status.rtt_ms {
                return "Подключено · \(Int(rtt.rounded())) мс"
            }
            return "Подключено"
        case "connecting":
            if let message = status.message, !message.isEmpty {
                if message == "reconnecting" { return "Переподключение…" }
                return message
            }
            return "Подключение…"
        case "error":
            return "Ошибка"
        default:
            return "Отключено"
        }
    }

    var statusSymbol: String {
        switch status.state {
        case "connected": return "lock.shield.fill"
        case "connecting": return "lock.shield"
        default: return "lock.shield"
        }
    }

    @discardableResult
    func saveSettings(key newKey: String, carrier: String, intervalMinutes: Int) -> Bool {
        let trimmed = newKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let isUrl = trimmed.lowercased().hasPrefix("http://") || trimmed.lowercased().hasPrefix("https://")
        if !isUrl && !trimmed.hasPrefix("ATP1-") {
            errorText = "Нужен ключ ATP1-… или ссылка подписки https://…/sub/…"
            return false
        }
        let carrierChanged = carrier != carrierChoice
        subIntervalMinutes = AppModel.normalizeInterval(intervalMinutes)
        UserDefaults.standard.set(subIntervalMinutes, forKey: "subIntervalMinutes")
        UserDefaults.standard.removeObject(forKey: "subIntervalHours")
        errorText = nil
        if isUrl {
            let urlChanged = trimmed != subscriptionUrl
            subscriptionUrl = trimmed
            UserDefaults.standard.set(trimmed, forKey: "subscriptionUrl")
            carrierChoice = carrier
            UserDefaults.standard.set(carrier, forKey: "carrierChoice")
            if urlChanged {
                subError = nil
                subStatus = nil
                lastSubAttempt = .distantPast
                lastSubRefresh = nil
                UserDefaults.standard.removeObject(forKey: "lastSubRefresh")
                metaUsedBytes = nil
            }
            if carrierChanged && status.isOn { disconnect() }
            fetchSubscription(manual: true)
            return true
        }
        let urlRemoved = !subscriptionUrl.isEmpty
        subscriptionUrl = ""
        UserDefaults.standard.removeObject(forKey: "subscriptionUrl")
        let changed = trimmed != key
        key = trimmed
        carrierChoice = carrier
        UserDefaults.standard.set(trimmed, forKey: "subscriptionKey")
        UserDefaults.standard.set(carrier, forKey: "carrierChoice")
        if changed || urlRemoved {
            servers = []
            pings = [:]
            metaUser = ""
            metaQuotaBytes = nil
            metaUsedBytes = nil
            metaExpiresAt = nil
            metaMaxDevices = nil
            subStatus = nil
            subError = nil
            lastSubRefresh = nil
            UserDefaults.standard.removeObject(forKey: "lastSubRefresh")
            refreshCatalog()
            if status.isOn { disconnect() }
        } else if carrierChanged && status.isOn {
            disconnect()
        }
        return true
    }

    func fetchSubscription(manual: Bool = false) {
        guard !subscriptionUrl.isEmpty, !subRefreshing else { return }
        let url = subscriptionUrl
        subRefreshing = true
        lastSubAttempt = Date()
        subError = nil
        let device = deviceName
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var response: HelperResponse?
            var failure: String?
            do {
                response = try HelperClient.fetchSubscription(url: url, device: device)
            } catch {
                failure = error.localizedDescription
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.subRefreshing = false
                guard url == self.subscriptionUrl else { return }
                if let response, response.ok, let newKey = response.key, !newKey.isEmpty {
                    self.key = newKey
                    UserDefaults.standard.set(newKey, forKey: "subscriptionKey")
                    if let user = response.user, !user.isEmpty { self.metaUser = user }
                    self.metaQuotaBytes = response.quota_bytes
                    self.metaExpiresAt = response.expires_at
                    self.metaMaxDevices = response.max_devices
                    self.metaUsedBytes = response.used_bytes
                    self.subStatus = response.sub_status ?? "active"
                    self.subError = nil
                    let now = Date()
                    self.lastSubRefresh = now
                    UserDefaults.standard.set(now.timeIntervalSince1970, forKey: "lastSubRefresh")
                    self.errorText = nil
                    self.refreshCatalog()
                    if manual && self.status.isOn {
                        self.objectWillChange.send()
                    }
                } else {
                    let message = response?.error ?? failure ?? "не удалось обновить подписку"
                    self.subError = message
                    self.errorText = "Подписка: \(message)"
                }
            }
        }
    }

    func maybeAutoRefreshSubscription() {
        guard !subscriptionUrl.isEmpty, !subRefreshing else { return }
        if Date().timeIntervalSince(lastSubAttempt) < 30 { return }
        let lastTs = UserDefaults.standard.double(forKey: "lastSubRefresh")
        let due = lastTs == 0 || Date().timeIntervalSince1970 - lastTs >= Double(subIntervalMinutes) * 60
        if due {
            fetchSubscription(manual: false)
        }
    }

    func refreshCatalog() {
        guard hasKey, !catalogLoading else { return }
        catalogLoading = true
        lastCatalogAttempt = Date()
        let key = self.key
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var response: HelperResponse?
            do {
                response = try HelperClient.describe(key: key)
            } catch {
                response = nil
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.catalogLoading = false
                guard key == self.key, let response, response.ok else { return }
                if let name = response.name, !name.isEmpty {
                    self.profileName = name
                }
                if let servers = response.servers {
                    self.servers = servers
                    let names = Set(servers.map(\.name))
                    if !self.isAutoSelection && !names.contains(self.serverSelection) {
                        self.serverSelection = AppModel.autoSelection
                        UserDefaults.standard.set(self.serverSelection, forKey: "serverSelection")
                    }
                }
                self.applyMeta(response)
            }
        }
    }

    func pingAll() {
        guard hasKey, !pingingAll else { return }
        pingingAll = true
        let key = self.key
        let carrier = carrierChoice.isEmpty ? nil : carrierChoice
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var response: HelperResponse?
            do {
                response = try HelperClient.pingServers(key: key, carrier: carrier)
            } catch {
                response = nil
            }
            DispatchQueue.main.async {
                guard let self else { return }
                guard key == self.key else { return }
                if let response, response.ok {
                    if let servers = response.servers, !servers.isEmpty {
                        self.servers = servers
                    }
                    self.applyPingSnapshot(response)
                } else {
                    self.pingingAll = false
                }
            }
        }
    }

    private func applyPingSnapshot(_ response: HelperResponse) {
        if let pings = response.pings {
            var map: [String: PingEntry] = [:]
            for item in pings {
                map[item.name] = PingEntry(rttMs: item.rtt_ms, error: item.error)
            }
            self.pings = map
        }
        if let pending = response.ping_pending {
            self.pingingAll = pending
        }
    }

    func requestPing() {
        guard status.state == "connected", !status.pingPending else { return }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var response: HelperResponse?
            do {
                response = try HelperClient.requestPing()
            } catch {
                response = nil
            }
            DispatchQueue.main.async {
                guard let self else { return }
                if let response {
                    self.apply(response)
                }
            }
        }
    }

    func selectServer(_ value: String) {
        guard value != serverSelection else { return }
        serverSelection = value
        UserDefaults.standard.set(value, forKey: "serverSelection")
        errorText = nil
        if status.isOn {
            busy = true
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                _ = try? HelperClient.disconnect()
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.busy = false
                    let old = self.status.state
                    self.status = .disconnected
                    if old != "disconnected" { self.onStatusChanged?() }
                    self.connect()
                }
            }
        }
    }

    func startPolling() {
        refresh()
        timer?.invalidate()
        let timer = Timer(timeInterval: 0.7, repeats: true) { [weak self] _ in
            self?.refresh()
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func refresh() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            do {
                let response = try HelperClient.status()
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.helperInstalled = true
                    self.apply(response)
                    if self.servers.isEmpty && self.hasKey
                        && Date().timeIntervalSince(self.lastCatalogAttempt) > 3 {
                        self.refreshCatalog()
                    }
                    self.maybeAutoRefreshSubscription()
                }
            } catch {
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.helperInstalled = false
                    if self.status.state != "disconnected" && !self.installing && !self.busy {
                        let old = self.status.state
                        self.status = .disconnected
                        if old != "disconnected" { self.onStatusChanged?() }
                    }
                }
            }
        }
    }

    private func applyMeta(_ response: HelperResponse) {
        if let user = response.user {
            metaUser = user
        }
        if response.quota_bytes != nil || response.expires_at != nil {
            metaQuotaBytes = response.quota_bytes
            metaExpiresAt = response.expires_at
            metaMaxDevices = response.max_devices
        }
        if let used = response.used_bytes {
            metaUsedBytes = used
        }
        if let status = response.sub_status {
            subStatus = status
        }
    }

    private func apply(_ response: HelperResponse) {
        if let name = response.name, !name.isEmpty {
            profileName = name
        }
        applyMeta(response)
        applyPingSnapshot(response)
        if let next = response.status {
            let oldState = status.state
            status = next
            if oldState != next.state {
                onStatusChanged?()
            }
        }
        if !response.ok {
            errorText = response.error ?? "Не удалось подключиться"
        }
    }

    func toggle() {
        if status.isOn {
            disconnect()
        } else {
            connect()
        }
    }

    func connect() {
        guard hasKey else {
            onRequestSettings?()
            return
        }
        errorText = nil
        busy = true
        let key = self.key
        let carrier = carrierChoice.isEmpty ? nil : carrierChoice
        let server = serverSelection
        let device = deviceName
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                let response = try HelperClient.connect(key: key, carrier: carrier, server: server, device: device)
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.busy = false
                    self.helperInstalled = true
                    self.apply(response)
                    if !response.ok {
                        self.errorText = response.error ?? "Не удалось подключиться"
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    guard let self else { return }
                    if self.helperInstalled {
                        self.busy = false
                        self.errorText = error.localizedDescription
                    } else {
                        self.installHelperThenConnect()
                    }
                }
            }
        }
    }

    func disconnect() {
        busy = true
        errorText = nil
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var message: String?
            do {
                let response = try HelperClient.disconnect()
                DispatchQueue.main.async {
                    self?.apply(response)
                }
            } catch {
                message = error.localizedDescription
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                let old = self.status.state
                self.status = .disconnected
                if old != "disconnected" { self.onStatusChanged?() }
                if let message = message { self.errorText = message }
            }
        }
    }

    func disconnectAndQuit() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = try? HelperClient.disconnect()
            DispatchQueue.main.async {
                self?.status = .disconnected
                NSApp.terminate(nil)
            }
        }
    }

    private func installHelperThenConnect() {
        guard !installing else { return }
        installing = true
        busy = true
        errorText = nil

        guard let script = Bundle.main.path(forResource: "install-helper", ofType: "sh"),
              let atp = Bundle.main.path(forResource: "atp", ofType: nil)
        else {
            installing = false
            busy = false
            errorText = "В приложении нет helper-бинарника"
            return
        }
        let socket = HelperClient.socketPath
        let dir = (socket as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(
            atPath: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let uid = String(getuid())
        let appleScript = """
        on run argv
            do shell script "/bin/sh " & quoted form of (item 1 of argv) & " " & quoted form of (item 2 of argv) & " " & quoted form of (item 3 of argv) & " " & quoted form of (item 4 of argv) with administrator privileges
        end run
        """
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = ["-e", appleScript, script, atp, socket, uid]
            let errPipe = Pipe()
            let outPipe = Pipe()
            process.standardError = errPipe
            process.standardOutput = outPipe
            var success = false
            var failureMessage = "Не удалось установить системный помощник"
            do {
                try process.run()
                process.waitUntilExit()
                success = process.terminationStatus == 0
                if !success {
                    let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                    let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                    let err = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    let out = String(data: outData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    let combined = [err, out].filter { !$0.isEmpty }.joined(separator: "\n")
                    if !combined.isEmpty { failureMessage = combined }
                }
            } catch {
                failureMessage = error.localizedDescription
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.installing = false
                self.busy = false
                if success {
                    // Launchd needs a moment to create the socket.
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
                        self.helperInstalled = true
                        self.refreshCatalog()
                        self.connect()
                    }
                } else {
                    self.errorText = failureMessage
                }
            }
        }
    }
}
