import AppKit
import SwiftUI

// Compatibility helpers for older macOS releases (back to Big Sur 11).
extension Color {
    static func mac(_ nsColor: NSColor) -> Color {
        if #available(macOS 12.0, *) {
            return Color(nsColor: nsColor)
        }
        let c = nsColor.usingColorSpace(.sRGB) ?? nsColor.usingColorSpace(.deviceRGB) ?? nsColor
        return Color(red: Double(c.redComponent), green: Double(c.greenComponent), blue: Double(c.blueComponent), opacity: Double(c.alphaComponent))
    }
}

private struct HiddenScrollBackground: ViewModifier {
    @ViewBuilder
    func body(content: Content) -> some View {
        if #available(macOS 13.0, *) {
            content.scrollContentBackground(.hidden)
        } else {
            content
        }
    }
}

private struct HiddenMenuIndicator: ViewModifier {
    @ViewBuilder
    func body(content: Content) -> some View {
        if #available(macOS 12.0, *) {
            content.menuIndicator(.hidden)
        } else {
            content
        }
    }
}

struct MenuBarView: View {
    @ObservedObject var model: AppModel
    var onSettings: () -> Void
    var onQuit: () -> Void

    private var logoImage: NSImage? {
        Bundle.main.url(forResource: "logo", withExtension: "png").flatMap { NSImage(contentsOf: $0) }
    }

    @ViewBuilder
    private var serverPicker: some View {
        if model.servers.count <= 1 {
            HStack(spacing: 6) {
                Image(systemName: "server.rack")
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
                Text(model.servers.isEmpty ? model.currentServerLabel : model.servers[0].name)
                    .font(.system(size: 12, weight: .medium))
                    .lineLimit(1)
                Spacer(minLength: 4)
                if model.pingingAll {
                    ProgressView().controlSize(.mini)
                }
            }
            .padding(.horizontal, 2)
        } else {
            Menu {
                Button {
                    model.pingAll()
                } label: {
                    Label(model.pingingAll ? "Пинг…" : "Пропинговать все", systemImage: "waveform.path.ecg")
                }
                Divider()
                Button {
                    model.selectServer(AppModel.autoSelection)
                } label: {
                    Text((model.isAutoSelection ? "✓ " : "") + "Авто")
                }
                Divider()
                ForEach(model.servers) { server in
                    Button {
                        model.selectServer(server.name)
                    } label: {
                        Text((model.serverSelection == server.name ? "✓ " : "") + "\(server.name) · \(model.pingText(for: server.name))")
                    }
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "server.rack")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary)
                    Text(model.currentServerLabel + "  \u{25BE}")
                        .font(.system(size: 12, weight: .medium))
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if model.pingingAll {
                        ProgressView().controlSize(.mini)
                    }
                }
            }
            .menuStyle(.borderlessButton)
            .modifier(HiddenMenuIndicator())
        }
    }

    private var statusColor: Color {
        switch model.status.state {
        case "connected": return .green
        case "connecting": return .orange
        case "error": return .red
        default: return .secondary
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 10) {
                if let logo = logoImage {
                    Image(nsImage: logo)
                        .resizable()
                        .interpolation(.high)
                        .aspectRatio(contentMode: .fit)
                        .frame(width: 26, height: 26)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text(model.profileName.isEmpty ? "Allotrope" : model.profileName)
                        .font(.system(size: 14, weight: .semibold))
                    Text(model.busy && !model.isOn ? "Запуск…" : model.statusTitle)
                        .font(.system(size: 12))
                        .foregroundColor(statusColor)
                }
                Spacer(minLength: 8)
                Toggle("", isOn: Binding(
                    get: { model.isOn },
                    set: { _ in model.toggle() }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.large)
                .disabled(model.busy)
            }

            if !model.servers.isEmpty || model.hasKey {
                serverPicker
            }

            if !model.metaLine.isEmpty {
                Text(model.metaLine)
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                    .lineLimit(2)
            }

            if model.hasSubscription {
                HStack(spacing: 6) {
                    Button {
                        model.fetchSubscription(manual: true)
                    } label: {
                        Label(model.subRefreshing ? "Обновление…" : "Обновить подписку",
                              systemImage: "arrow.triangle.2.circlepath")
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                    }
                    .buttonStyle(.plain)
                    .disabled(model.subRefreshing)
                    Spacer()
                }
            }

            if model.status.state == "connected" {
                Button {
                    model.requestPing()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "waveform.path.ecg")
                            .font(.system(size: 11))
                            .foregroundColor(.secondary)
                        if model.status.pingPending {
                            Text("Измеряем пинг…")
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                        } else if let rtt = model.status.rtt_ms {
                            Text("Пинг \(Int(rtt.rounded())) мс")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.secondary)
                        } else {
                            Text("Пинг — нажми")
                                .font(.system(size: 11))
                                .foregroundColor(.secondary)
                        }
                        Spacer()
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(model.status.pingPending)
            }

            if let error = model.errorText, !error.isEmpty {
                Text(error)
                    .font(.system(size: 11))
                    .foregroundColor(.red)
                    .lineLimit(4)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            HStack {
                Button(action: onSettings) {
                    Label("Настройки…", systemImage: "gearshape")
                }
                .buttonStyle(.plain)
                .foregroundColor(.primary)
                .keyboardShortcut(",", modifiers: .command)
                Spacer()
                Button(action: onQuit) {
                    Label("Выйти", systemImage: "power")
                }
                .buttonStyle(.plain)
                .foregroundColor(.secondary)
                .keyboardShortcut("q", modifiers: .command)
            }
            .font(.system(size: 12))
        }
        .padding(16)
        .frame(width: 280)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Color.mac(.windowBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}

struct SettingsView: View {
    @ObservedObject var model: AppModel
    @State private var keyDraft: String
    @State private var carrierDraft: String
    @State private var intervalDraft: Int
    var onClose: () -> Void

    init(model: AppModel, onClose: @escaping () -> Void) {
        self.model = model
        self.onClose = onClose
        _keyDraft = State(initialValue: model.subscriptionUrl.isEmpty ? model.key : model.subscriptionUrl)
        _carrierDraft = State(initialValue: model.carrierChoice)
        _intervalDraft = State(initialValue: model.subIntervalMinutes)
    }

    private var trimmedKey: String {
        keyDraft.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Ключ или ссылка подписки")
                .font(.system(size: 15, weight: .semibold))
            Text("Вставь ключ ATP1-… или ссылку https://…/sub/… — по ссылке ключ, серверы, трафик и срок обновляются автоматически.")
                .font(.system(size: 11))
                .foregroundColor(.secondary)

            TextEditor(text: $keyDraft)
                .font(.system(size: 11, design: .monospaced))
                .modifier(HiddenScrollBackground())
                .padding(6)
                .frame(height: 96)
                .background(Color.mac(.textBackgroundColor))
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.35), lineWidth: 1)
                )

            VStack(alignment: .leading, spacing: 6) {
                Text("Протокол")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(.secondary)
                Picker("Протокол", selection: $carrierDraft) {
                    Text("Авто").tag("")
                    Text("TLS / WebSocket").tag("tls")
                    Text("Media (UDP)").tag("media")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Обновление подписки")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundColor(.secondary)
                Picker("Обновление подписки", selection: $intervalDraft) {
                    Text("Каждые 15 минут").tag(15)
                    Text("Каждый час").tag(60)
                    Text("Каждые 3 часа").tag(180)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                if let error = model.subError, !error.isEmpty {
                    Text(error)
                        .font(.system(size: 10))
                        .foregroundColor(.red)
                        .lineLimit(3)
                }
            }

            HStack {
                Text("При следующем подключении")
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                Spacer()
                Button("Закрыть") { onClose() }
                    .keyboardShortcut(.cancelAction)
                Button("Сохранить") {
                    if model.saveSettings(key: keyDraft, carrier: carrierDraft, intervalMinutes: intervalDraft) {
                        onClose()
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(trimmedKey.isEmpty)
            }
            .padding(.top, 4)
        }
        .padding(20)
        .frame(width: 420)
    }
}
