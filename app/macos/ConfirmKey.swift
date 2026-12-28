// Leads a person through confirming a new key with a passkey in Safari on this Mac, so that
// nobody needs Tailscale on the iPhone for it. The app opens the approval site at the key's card
// and reads the key's status, nothing more: the person compares the code and a passkey signs the
// confirmation there. The app has no way to confirm a key itself and must not gain one (rule 3).

import AppKit
import SwiftUI

// The guide, on a key's page and in the confirm step of each add sheet.
struct ConfirmGuide: View {
    @EnvironmentObject var store: Store
    let name: String
    // On a key's page the panel around it carries the title.
    var showsTitle = true

    // An object, not @State, as elsewhere in the app (see LoginItemState).
    @StateObject private var fold = GuideFold()

    private var key: AgentKey? { store.keys.first { $0.name == name } }

    var body: some View {
        if key?.status == "ready" {
            Label(ConfirmGuide.done, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        } else {
            VStack(alignment: .leading, spacing: 10) {
                if showsTitle { Text(ConfirmGuide.title(name)).font(.headline) }
                Text("A new key works only after it is confirmed.").fixedSize(horizontal: false, vertical: true)
                HStack(alignment: .top, spacing: 18) {
                    VStack(alignment: .leading, spacing: 7) {
                        step(1, "Click **Open in Safari** to open this key on the approval site.")
                        step(2, "Sign in with a passkey if asked.")
                        step(3, "Check that the site shows this code:")
                        Text(keyCode(key?.fingerprint) ?? "…")
                            .font(.system(.title2, design: .monospaced).weight(.medium)).textSelection(.enabled)
                            .padding(.leading, 22)
                        step(4, "Choose where the key's password is kept, then click **Confirm**.")
                        HStack(spacing: 10) {
                            Button { store.openConfirm(name) } label: { Label("Open in Safari", systemImage: "safari") }
                                .buttonStyle(.borderedProminent)
                                .disabled(Store.confirmURL(site: store.site, key: name) == nil)
                            if store.watchingConfirm(name) { ProgressView().controlSize(.small) }
                            Text("This window updates when the key is confirmed.").font(.callout).foregroundStyle(.secondary)
                        }
                        .padding(.top, 4)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    if let site = store.site, let words = ConfirmGuide.phoneWords(site: site) {
                        VStack(alignment: .leading, spacing: 6) {
                            QRCode(text: site + "/", side: 84)
                            Text(words)
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                        .frame(width: 150, alignment: .leading)
                    }
                }
                DisclosureGroup("If the passkey is only on an iPhone", isExpanded: $fold.open) {
                    Text(ConfirmGuide.otherDevice)
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading).padding(.top, 4)
                }
                .font(.callout)
            }
        }
    }

    private func step(_ n: Int, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text("\(n).").monospacedDigit().foregroundStyle(.secondary).frame(width: 16, alignment: .trailing)
            Text(LocalizedStringKey(text)).fixedSize(horizontal: false, vertical: true)
        }
    }

    static func title(_ name: String) -> String { "Confirm \(name) with a passkey" }
    static let done = "Confirmed. It can now be unlocked."
    // Safari's own words for this choice were not seen on this Mac, so they are described, not quoted.
    static let otherDevice = "When Safari asks for a passkey, choose a passkey from another device. "
        + "Scan the code Safari shows with the iPhone's camera, then approve with Face ID. "
        + "The iPhone needs Bluetooth and an internet connection, but not Tailscale."

    // What is said beside the code that leads a phone to the site. The site on localhost is
    // for this Mac alone: no phone opens it, Tailscale or not, so there is no code and nothing
    // is said. Elsewhere the site is on the tailnet, which the iPhone must be on.
    static func phoneWords(site: String) -> String? {
        if isLocal(site) { return nil }
        return "Or scan this with an iPhone's camera to confirm there, with Tailscale on."
    }

    static func isLocal(_ site: String) -> Bool {
        guard let h = URLComponents(string: site)?.host?.lowercased() else { return false }
        return h == "localhost" || h.hasSuffix(".localhost") || h == "127.0.0.1" || h == "::1" || h == "[::1]"
    }
}

extension Store {
    // Whether the approval site is on this Mac only (localhost): no phone opens it, so nothing
    // here sends a person to one for it.
    var siteOnThisMac: Bool { site.map(ConfirmGuide.isLocal) ?? false }
}

@MainActor
final class GuideFold: ObservableObject {
    @Published var open = probeGuideOpen
}

// Set only to draw the guide with its fold open (.claude/skills/app-ui).
#if PROBE
var probeGuideOpen = false
#else
let probeGuideOpen = false
#endif

// A row in the menu for a key that waits to be confirmed.
struct MenuConfirmRow: View {
    let key: AgentKey
    let open: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: "key").foregroundStyle(.secondary).frame(width: 18).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Button(action: open) { Text(key.name).fontWeight(.medium) }.buttonStyle(.plain)
                Text("Not confirmed yet").font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button("Confirm…", action: open)
                .help("Open the key's page to confirm it in Safari")
        }
    }
}

extension Store {
    // Keys that wait to be confirmed, for the menu.
    var unconfirmedKeys: [AgentKey] { keys.filter { $0.status == "unconfirmed" } }

    // The key's card on the approval site: this Mac's own site, http or https only, and a name
    // that passes the app's own check. Nothing from the page or the broker goes into it.
    static func confirmURL(site: String?, key: String) -> URL? {
        guard let s = site, var c = URLComponents(string: s), c.scheme == "https" || c.scheme == "http",
              let h = c.host, !h.isEmpty, Check.name(key),
              let enc = key.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._")))
        else { return nil }
        if c.path.isEmpty { c.path = "/" }
        c.query = nil
        c.percentEncodedFragment = "k-" + enc
        return c.url
    }

    // Opens the key's card in Safari and reads the status faster for ten minutes.
    func openConfirm(_ key: String) {
        guard let u = Store.confirmURL(site: site, key: key) else { return }
        confirmWatch[key] = Date().addingTimeInterval(600)
        openInSafari(u)
        nextRead = min(nextRead, Date().addingTimeInterval(3))
    }

    func watchingConfirm(_ key: String) -> Bool { (confirmWatch[key] ?? .distantPast) > Date() }

    private func openInSafari(_ u: URL) {
#if TESTS
        // The tests open no browser: they read the address, and that it was for Safari.
        TestRecord.opened.append(u)
        TestRecord.inSafari.append(u)
#else
        // Safari, since that is where the passkey of an iPhone is offered by its QR code; the
        // default browser when Safari is not there.
        guard let safari = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Safari") else {
            NSWorkspace.shared.open(u)
            return
        }
        NSWorkspace.shared.open([u], withApplicationAt: safari, configuration: NSWorkspace.OpenConfiguration()) { _, err in
            if err != nil { DispatchQueue.main.async { _ = NSWorkspace.shared.open(u) } }
        }
#endif
    }

    // After a read: a key that was waiting and is now confirmed says so on its page, and its
    // window comes forward if the confirmation was opened from here. A watch ends after ten
    // minutes either way.
    func confirmedSince(_ before: [String: String]) {
        for k in keys where k.status == "ready" && before[k.name] == "unconfirmed" {
            note(k.name, ConfirmGuide.done, .done)
            if confirmWatch[k.name] != nil {
                confirmWatch[k.name] = nil
                bringWindowForward()
            }
        }
        let now = Date()
        confirmWatch = confirmWatch.filter { name, until in
            until > now && keys.contains { $0.name == name && $0.status == "unconfirmed" }
        }
    }

    // The window, in front: the one open, or a new one.
    func bringWindowForward() {
#if TESTS
        TestRecord.forward += 1
#elseif !PROBE
        NSApp.setActivationPolicy(.regular)
        if let w = NSApp.windows.first(where: { $0.identifier?.rawValue.hasPrefix("main") == true }) {
            w.makeKeyAndOrderFront(nil)
        } else {
            openMain?()
        }
        NSApp.activate(ignoringOtherApps: true)
#endif
    }

    // A key's page, in front: from a notification's tap.
    func showKey(_ name: String) {
        guard Check.name(name), keys.contains(where: { $0.name == name }) else { return }
        selection = name
        bringWindowForward()
    }
}
