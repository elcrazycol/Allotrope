import AppKit
import SwiftUI

/// Borderless panel that can become key (needed for SwiftUI controls inside).
final class DropdownPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let model = AppModel()
    var statusItem: NSStatusItem!
    var panel: DropdownPanel?
    var hostingView: NSHostingView<MenuBarView>?
    var settingsWindow: NSWindow?
    private var resizeTimer: Timer?
    private var hiddenByResignAt = Date.distantPast

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        model.onStatusChanged = { [weak self] in self?.updateIcon() }
        model.onRequestSettings = { [weak self] in self?.showSettings() }

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = statusItem.button {
            button.target = self
            button.action = #selector(togglePopover(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }

        let menu = MenuBarView(
            model: model,
            onSettings: { [weak self] in
                self?.hidePanel()
                self?.showSettings()
            },
            onQuit: { [weak self] in
                self?.hidePanel()
                self?.model.disconnectAndQuit()
            }
        )
        let host = NSHostingView(rootView: menu)
        hostingView = host

        let p = DropdownPanel(
            contentRect: NSRect(x: 0, y: 0, width: 280, height: 180),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = true
        p.level = .popUpMenu
        p.collectionBehavior = [.transient, .ignoresCycle]
        p.isMovable = false
        p.isReleasedWhenClosed = false
        p.hidesOnDeactivate = false
        p.delegate = self
        p.contentView = host
        panel = p
        updateIcon()

        if !model.hasKey {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
                self?.showSettings()
            }
        }
        // Visual preview hook for development/screenshots.
        if ProcessInfo.processInfo.environment["ATP_PREVIEW_POPOVER"] == "1" {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
                self?.showPanel()
            }
        }
    }

    @objc func togglePopover(_ sender: Any?) {
        guard let panel else { return }
        if panel.isVisible {
            hidePanel()
            return
        }
        if Date().timeIntervalSince(hiddenByResignAt) < 0.2 {
            return
        }
        showPanel()
    }

    func showPanel() {
        guard let panel, let button = statusItem.button else { return }
        updateIcon()
        layoutPanel()
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
        resizeTimer?.invalidate()
        let timer = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in
            guard let self, let panel = self.panel, panel.isVisible else { return }
            self.layoutPanel()
        }
        RunLoop.main.add(timer, forMode: .common)
        resizeTimer = timer
        if ProcessInfo.processInfo.environment["ATP_DEBUG_POPOVER"] == "1", let buttonWindow = button.window {
            let btnScreen = buttonWindow.convertToScreen(button.convert(button.bounds, to: nil))
            FileHandle.standardError.write(
                "POPDEBUG btn=\(btnScreen) panel=\(panel.frame)\n".data(using: .utf8)!
            )
        }
    }

    func hidePanel() {
        resizeTimer?.invalidate()
        resizeTimer = nil
        panel?.orderOut(nil)
    }

    /// Keep the panel exactly under the status item (anchored to the menu bar).
    private func layoutPanel() {
        guard let panel, let host = hostingView, let button = statusItem.button else { return }
        host.layoutSubtreeIfNeeded()
        var size = host.fittingSize
        if size.width < 100 { size.width = 280 }
        if size.height < 40 { size.height = 120 }
        if abs(panel.frame.width - size.width) > 0.5 || abs(panel.frame.height - size.height) > 0.5 {
            panel.setContentSize(size)
        }
        let buttonWindow = button.window
        let screen = buttonWindow?.screen ?? NSScreen.main ?? NSScreen.screens.first
        let visible = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let buttonRect = buttonWindow?.convertToScreen(button.convert(button.bounds, to: nil)) ?? .zero
        var x = buttonRect.midX - size.width / 2
        let minX = visible.minX + 8
        let maxX = visible.maxX - size.width - 8
        if x < minX { x = minX }
        if x > maxX { x = maxX }
        // visibleFrame.maxY is the bottom of the menu bar; sit right below it.
        let topY = min(buttonRect.minY - 4, visible.maxY - 4)
        let y = topY - size.height
        panel.setFrame(
            NSRect(x: x.rounded(), y: y.rounded(), width: size.width, height: size.height),
            display: true
        )
    }

    func windowDidResignKey(_ notification: Notification) {
        guard let panel, (notification.object as? NSWindow) === panel, panel.isVisible else { return }
        hiddenByResignAt = Date()
        hidePanel()
    }

    func updateIcon() {
        guard let button = statusItem.button else { return }
        let logo = Bundle.main.url(forResource: "menubar", withExtension: "png").flatMap { NSImage(contentsOf: $0) }
        let image = logo ?? NSImage(systemSymbolName: "lock.shield", accessibilityDescription: "Allotrope")
        image?.isTemplate = true
        image?.size = NSSize(width: 18, height: 18)
        button.image = image
        button.toolTip = model.statusTitle
    }

    func showSettings() {
        hidePanel()
        if settingsWindow == nil {
            let view = SettingsView(model: model, onClose: { [weak self] in
                self?.settingsWindow?.close()
            })
            let controller = NSHostingController(rootView: view)
            let window = NSWindow(contentViewController: controller)
            window.title = "Allotrope"
            window.styleMask = [.titled, .closable]
            window.isReleasedWhenClosed = false
            window.center()
            settingsWindow = window
        }
        NSApp.activate(ignoringOtherApps: true)
        settingsWindow?.makeKeyAndOrderFront(nil)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
