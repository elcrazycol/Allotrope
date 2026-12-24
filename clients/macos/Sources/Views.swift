import AppKit
import SwiftUI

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
                    .foregroundStyle(.secondary)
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
                        .foregroundStyle(.secondary)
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
            .menuIndicator(.hidden)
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
                        .foregroundStyle(statusColor)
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
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            if model.status.state == "connected" {
                HStack(spacing: 6) {
                    Image(systemName: "waveform.path.ecg")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    if let rtt = model.status.rtt_ms {
                        Text("Пинг \(Int(rtt.rounded())) мс")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Измеряем пинг…")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
            }

            if let error = model.errorText, !error.isEmpty {
                Text(error)
                    .font(.system(size: 11))
                    .foregroundStyle(.red)
                    .lineLimit(4)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            HStack {
                Button(action: onSettings) {
                    Label("Настройки…", systemImage: "gearshape")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.primary)
                .keyboardShortcut(",", modifiers: .command)
                Spacer()
                Button(action: onQuit) {
                    Label("Выйти", systemImage: "power")
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .keyboardShortcut("q", modifiers: .command)
            }
            .font(.system(size: 12))
        }
        .padding(16)
        .frame(width: 280)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Color(nsColor: .windowBackgroundColor))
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
    var onClose: () -> Void

    init(model: AppModel, onClose: @escaping () -> Void) {
        self.model = model
        self.onClose = onClose
        _keyDraft = State(initialValue: model.key)
        _carrierDraft = State(initialValue: model.carrierChoice)
    }

    private var trimmedKey: String {
        keyDraft.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Ключ подписки")
                .font(.system(size: 15, weight: .semibold))
            Text("Вставь ключ вида ATP1-…, который выдаёт сервер Allotrope.")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)

            TextEditor(text: $keyDraft)
                .font(.system(size: 11, design: .monospaced))
                .scrollContentBackground(.hidden)
                .padding(6)
                .frame(height: 96)
                .background(Color(nsColor: .textBackgroundColor))
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.35), lineWidth: 1)
                )

            VStack(alignment: .leading, spacing: 6) {
                Text("Протокол")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(.secondary)
                Picker("Протокол", selection: $carrierDraft) {
                    Text("Авто").tag("")
                    Text("TLS / WebSocket").tag("tls")
                    Text("Media (UDP)").tag("media")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }

            HStack {
                Text("При следующем подключении")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Закрыть") { onClose() }
                    .keyboardShortcut(.cancelAction)
                Button("Сохранить") {
                    model.saveSettings(key: keyDraft, carrier: carrierDraft)
                    onClose()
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
