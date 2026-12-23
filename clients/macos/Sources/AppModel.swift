import AppKit
import Combine
import Foundation
import SwiftUI

final class AppModel: ObservableObject {
    @Published var status: HelperStatus = .disconnected
    @Published var profileName: String = ""
    @Published var key: String
    @Published var carrierChoice: String
    @Published var errorText: String?
    @Published var helperInstalled: Bool = false
    @Published var busy: Bool = false

    var onStatusChanged: (() -> Void)?
    var onRequestSettings: (() -> Void)?

    private var timer: Timer?
    private var installing = false

    init() {
        key = UserDefaults.standard.string(forKey: "subscriptionKey") ?? ""
        carrierChoice = UserDefaults.standard.string(forKey: "carrierChoice") ?? ""
        startPolling()
    }

    var isOn: Bool { status.isOn }
    var hasKey: Bool { !key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var statusTitle: String {
        switch status.state {
        case "connected":
            if let rtt = status.rtt_ms {
                return "Подключено · \(Int(rtt.rounded())) мс"
            }
            return "Подключено"
        case "connecting":
            if let message = status.message, !message.isEmpty { return message }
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

    func saveSettings(key newKey: String, carrier: String) {
        let trimmed = newKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let changed = trimmed != key
        key = trimmed
        carrierChoice = carrier
        UserDefaults.standard.set(trimmed, forKey: "subscriptionKey")
        UserDefaults.standard.set(carrier, forKey: "carrierChoice")
        errorText = nil
        if changed && status.isOn {
            disconnect()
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

    private func apply(_ response: HelperResponse) {
        if let name = response.name, !name.isEmpty {
            profileName = name
        }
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
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do {
                let response = try HelperClient.connect(key: key, carrier: carrier)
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
                        self.connect()
                    }
                } else {
                    self.errorText = failureMessage
                }
            }
        }
    }
}
