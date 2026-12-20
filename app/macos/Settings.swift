// The app's own settings, kept in its preferences. None of them can unlock anything or change
// what an approval covers: an unlock still needs the phone, and each key's limit still holds.

import Foundation
import SwiftUI
import UserNotifications

enum Prefs {
    static let unlockChoices = [15, 30, 60, 120, 240, 480].map { $0 * 60 }

    static func register() {
        UserDefaults.standard.register(defaults: [
            "connectSeconds": 1800,
            // On unless turned off: each time something on this Mac gets a key, or a request
            // ends without one, the person hears of it. The two about locking are a choice.
            "notifyAnswers": true, "notifySoon": false, "notifyLocked": false,
            "approveOn": ApproveOn.auto.rawValue,
        ])
    }

    static var approveOn: ApproveOn { ApproveOn(rawValue: UserDefaults.standard.string(forKey: "approveOn") ?? "") ?? .auto }

    // How long Connect asks for when the key is locked, and what the Unlock form starts at.
    static var connectSeconds: Int { UserDefaults.standard.integer(forKey: "connectSeconds") }
    static var notifyAnswers: Bool { UserDefaults.standard.bool(forKey: "notifyAnswers") }
    static var notifySoon: Bool { UserDefaults.standard.bool(forKey: "notifySoon") }
    static var notifyLocked: Bool { UserDefaults.standard.bool(forKey: "notifyLocked") }
}

// Where a request is approved first, with Touch ID on. Automatic: on this Mac while you use it
// (screen unlocked, keyboard or mouse in the last five minutes), else on the phone.
enum ApproveOn: String, CaseIterable, Identifiable {
    case auto, mac, phone
    var id: String { rawValue }
    var title: String {
        switch self {
        case .auto: return "Automatic"
        case .mac: return "This Mac"
        case .phone: return "Phone"
        }
    }
}

final class AppSettings: ObservableObject {
    @Published var terminal: TerminalApp = TerminalApp.chosen {
        didSet { UserDefaults.standard.set(terminal.rawValue, forKey: "terminal") }
    }
    @Published var connectSeconds = Prefs.connectSeconds {
        didSet { UserDefaults.standard.set(connectSeconds, forKey: "connectSeconds") }
    }
    @Published var notifyAnswers = Prefs.notifyAnswers {
        didSet { UserDefaults.standard.set(notifyAnswers, forKey: "notifyAnswers"); if notifyAnswers { askPermission() } }
    }
    @Published var notifySoon = Prefs.notifySoon {
        didSet { UserDefaults.standard.set(notifySoon, forKey: "notifySoon"); if notifySoon { askPermission() } }
    }
    @Published var notifyLocked = Prefs.notifyLocked {
        didSet { UserDefaults.standard.set(notifyLocked, forKey: "notifyLocked"); if notifyLocked { askPermission() } }
    }
    @Published var permission: String?

    init() { checkPermission() }

    private func askPermission() {
#if TESTS
        return
#endif
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in
            self.checkPermission()
        }
    }

    func checkPermission() {
#if TESTS
        return
#endif
        UNUserNotificationCenter.current().getNotificationSettings { s in
            let text: String?
            switch s.authorizationStatus {
            case .denied: text = "Notifications are off for SecondKey in System Settings, Notifications."
            case .notDetermined, .authorized, .provisional, .ephemeral: text = nil
            @unknown default: text = nil
            }
            DispatchQueue.main.async { self.permission = text }
        }
    }
}

// Tells the person about changes to their keys. The text is fixed and names only the key, like
// the phone's notifications: never a request's reason.
@MainActor
final class Notifier: NSObject, UNUserNotificationCenterDelegate {
    private var last: [String: AgentKey] = [:]
    private var warned: Set<String> = []  // grants already warned about
    private var first = true
    // Keys the app itself made, which its own page or sheet already leads through confirming.
    var madeHere: Set<String> = []
    // Keys, by name and fingerprint, already told as waiting to be confirmed: each once.
    private var toldNew: Set<String> = []
    // A tap on a notification about a key opens the key's page.
    var onOpen: ((String) -> Void)?

    override init() {
        super.init()
#if !TESTS
        UNUserNotificationCenter.current().delegate = self
#endif
    }

    // Asks macOS once whether SecondKey may notify, if a notification is turned on and the
    // person was never asked: one is on from the start.
    func askIfNeeded() {
        guard Prefs.notifyAnswers || Prefs.notifySoon || Prefs.notifyLocked else { return }
        UNUserNotificationCenter.current().getNotificationSettings { s in
            guard s.authorizationStatus == .notDetermined else { return }
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
    }

    // Compares what the agent says now with what it said last time.
    func update(_ keys: [AgentKey], secondsLeft: (AgentKey) -> Int) {
        // Touch ID: always, while it is on. A request it cannot approve yet would otherwise
        // wait for a window that does not come.
        if !first {
            for k in keys {
                let before = last[k.name]
                let newRequest = k.allWaiting.contains { w in !(before?.allWaiting.contains { $0.id == w.id } ?? false) }
                if k.touchId == "next", newRequest {
                    post("\(k.name) needs your phone this time",
                         "Approve it on your phone. That approval also sets up Touch ID for \(k.name), for next time.")
                }
                if before?.touchId == "next", k.touchId == "ready" {
                    post("Touch ID can now approve \(k.name)", "From its next unlock on, approve it here with one touch.")
                }
                // A key made elsewhere, `secondkey key create` in a terminal for one: nothing on
                // screen says it waits. Always, once per key: it can do nothing until confirmed.
                if k.status == "unconfirmed", before?.status != "unconfirmed" {
                    let id = k.name + " " + (k.fingerprint ?? "")
                    if madeHere.remove(k.name) == nil, !toldNew.contains(id) {
                        post("\(k.name) waits to be confirmed",
                             "Open SecondKey to compare its code and confirm it with your passkey.", key: k.name)
                    }
                    toldNew.insert(id)
                }
            }
        }
        defer { first = false }
        var now: [String: AgentKey] = [:]
        for k in keys { now[k.name] = k }
        defer { last = now }
        if first { return }
        for k in keys {
            let before = last[k.name]
            if Prefs.notifyAnswers, before?.isPending == true, !k.isPending {
                if k.isUnlocked {
                    post("\(k.name) is unlocked", "For \(formatDuration(secondsLeft(k))).")
                } else {
                    post("\(k.name) was not unlocked", "The request was denied, withdrawn or ran out.")
                }
            }
            if Prefs.notifyLocked, before?.isUnlocked == true, !k.isUnlocked {
                post("\(k.name) is locked", "Nothing can use the key now.")
            }
            if Prefs.notifySoon, k.isUnlocked, let g = k.grant, !warned.contains(g) {
                let left = secondsLeft(k)
                if left > 0 && left <= 300 {
                    warned.insert(g)
                    post("\(k.name) locks in \(max(1, left / 60)) min", "Ask for it again if you still need it.")
                }
            }
        }
    }

    // With a key, a tap opens that key's page.
    private func post(_ title: String, _ body: String, key: String? = nil) {
#if TESTS
        // The tests show no notification: they read what would have been shown.
        TestRecord.notifications.append(title + ": " + body)
        if let key { TestRecord.notificationKeys.append(key) }
        return
#endif
        let c = UNMutableNotificationContent()
        c.title = title
        c.body = body
        if let key { c.userInfo = ["key": key] }
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
    }

    // The key's name is checked again before its page opens (Store.showKey).
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                            withCompletionHandler done: @escaping () -> Void) {
        let key = response.notification.request.content.userInfo["key"] as? String
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                if let key { self.onOpen?(key) }
            }
            done()
        }
    }

    // For the tests: a tap on the notification of this key.
    func open(_ key: String) { onOpen?(key) }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                            withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void) {
        done([.banner, .sound])
    }
}

// What this Mac is called on your other Macs and in this app. The text being typed is an
// object, not @State (see LoginItemState).
final class MacNameState: ObservableObject {
    @Published var text = ""
    @Published var error: String?
    @Published var saving = false
    var loaded = false
}

struct MacNameField: View {
    @EnvironmentObject var store: Store
    @StateObject private var s = MacNameState()

    private var typed: String { s.text.trimmingCharacters(in: .whitespaces) }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Text("Name").foregroundStyle(.secondary)
                TextField(store.agentName ?? "Office Mac", text: $s.text)
                    .textFieldStyle(.roundedBorder).frame(width: 260)
                    .onSubmit(save)
                Button("Save", action: save)
                    .disabled(s.saving || typed == (store.macName ?? ""))
                if s.saving { ProgressView().controlSize(.small) }
            }
            if let e = s.error {
                Label(e, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
            }
            Text("How your other Macs and this app show this Mac. Its name in the policy"
                + (store.agentName.map { ", \($0)," } ?? "")
                + " stays: approvals and Touch ID windows name it, and your other Macs show it beside this name, "
                + "since it is the one they were paired with. Leave it empty to be shown by that name.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .onAppear {
            if !s.loaded {
                s.text = store.macName ?? ""
                s.loaded = true
            }
        }
    }

    private func save() {
        guard typed != (store.macName ?? "") else { return }
        s.saving = true
        let name = typed
        Task {
            s.error = await store.setMacName(name)
            s.saving = false
        }
    }
}

struct SettingsPane: View {
    @EnvironmentObject var store: Store
    @StateObject private var login = LoginItemState()
    @StateObject private var settings = AppSettings()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Settings")
            Panel(title: "This Mac") { MacNameField() }
            Panel(title: "Connecting") {
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                    GridRow {
                        Text("Terminal").foregroundStyle(.secondary)
                        Picker("Terminal", selection: $settings.terminal) {
                            ForEach(TerminalApp.installed) { Text($0.title).tag($0) }
                        }
                        .labelsHidden().fixedSize()
                    }
                    GridRow {
                        Text("Connect unlocks for").foregroundStyle(.secondary)
                        durationPicker($settings.connectSeconds)
                    }
                }
                More("Connect opens a window in this terminal, which asks for an unlock only that window can use.",
                     "It is for that server only, for this long (a key with a usual time of its own gets that, and one whose limit is shorter gets its limit), and it locks "
                     + "when you disconnect. AI agents ask for their own unlocks through MCP.")
            }
            NotifyRoute()
            Panel(title: "Approve with Touch ID") {
                Toggle("Approve unlocks on this Mac with Touch ID", isOn: Binding(
                    get: { store.touchID != nil },
                    set: { on in
                        // Touch ID approves only while this app runs: offer to open it at login.
                        if on && !login.on { login.set(true); login.byTouchID = login.on }
                        Task { await store.setTouchID(on) }
                    }
                ))
                .disabled(store.touchIDBusy)
                if login.byTouchID {
                    Label("Open at login was turned on too, so the Touch ID window can open after a restart. Untick it below if you do not want that.",
                          systemImage: "info.circle")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if let t = store.touchID {
                    if t.allowed {
                        Label("On. Code \(t.code).", systemImage: "touchid").font(.callout)
                    } else if t.approver {
                        Label("On, for your other Macs. Code \(t.code).", systemImage: "touchid").font(.callout)
                        Text("A passkey allowed it. This Mac approves a request of another Mac once that Mac accepts it: "
                            + "there, run sudo secondkey trust add in Terminal and say yes when it shows the code above. "
                            + "A request then opens its window here while this app runs.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text("One more step: on your phone, open the Passkeys page, check that it shows the code below for this Mac, all five groups, and tap Allow.")
                            .font(.callout).fixedSize(horizontal: false, vertical: true)
                        Text(t.code).font(.system(.title2, design: .monospaced)).textSelection(.enabled)
                    }
                }
                // The Macs with another broker that this Mac approves for (secondkey approve-for).
                ForEach(store.touchID?.links ?? [], id: \.site) { l in
                    // What that Mac calls itself, as its broker says, with the name it was paired as.
                    let m = store.macs.first { $0.remote == true && $0.site == l.site }
                    let shown = m?.pairedAs != nil ? "\(m!.shown) (paired as \(l.name))" : l.name
                    Label {
                        Text(l.allowed
                             ? "For the Mac \(shown): a passkey there allowed it. That Mac must accept it as well: there, run sudo secondkey trust add and say yes to the code above."
                             : "For the Mac \(shown): one more step. On your phone, open that Mac's approval page, Passkeys, and allow \"\(l.agent)\" if it shows the code above.")
                            .fixedSize(horizontal: false, vertical: true)
                    } icon: {
                        Image(systemName: l.allowed ? "checkmark.circle" : "hourglass")
                    }
                    .font(.callout)
                }
                if let e = store.touchIDError {
                    Label(e, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if store.touchID?.allowed == true {
                    // Where a request asks first is chosen above, under How you hear of a request.
                    // Only the keys Touch ID cannot approve yet are listed; the rest is one line.
                    let keys = store.keys.filter { $0.touchId != nil }
                    let later = keys.filter { $0.touchId != "ready" }
                    if !keys.isEmpty {
                        Label(later.isEmpty ? (keys.count == 1 ? "Touch ID can approve your key." : "Touch ID can approve all \(keys.count) keys.")
                              : "Touch ID can approve \(keys.count - later.count) of \(keys.count) keys.",
                              systemImage: later.isEmpty ? "checkmark.circle.fill" : "circle.lefthalf.filled")
                            .foregroundStyle(later.isEmpty ? Color.green : Color.primary).font(.callout)
                        ForEach(later) { k in
                            HStack(spacing: 8) {
                                Text(k.name).fontWeight(.medium)
                                Text("after your next approval of it on the phone").foregroundStyle(.secondary)
                            }
                            .font(.callout)
                        }
                    }
                }
                More("One touch approves a waiting request as asked. Anyone at this Mac with an enrolled finger can then approve any key.",
                     "A key kept only with passkeys needs your phone once more, at its next unlock, which gives Touch ID its copy. "
                     + "A shorter time or fewer servers need the phone too. Works only with the app installed from the package. "
                     + "Another Mac of yours can approve for this one the same way: turn this on there, allow it on the Passkeys page, "
                     + "then run sudo secondkey trust add here and compare its code.")
            }
            PhoneReach()
            Panel(title: "Notifications on this Mac") {
                Toggle("When an unlock is approved, or the request ends without one", isOn: $settings.notifyAnswers)
                Toggle("Five minutes before a key locks", isOn: $settings.notifySoon)
                Toggle("When a key locks", isOn: $settings.notifyLocked)
                if let p = settings.permission {
                    Label(p, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
                }
                Text("Shown while the app is running. They name the key only, never what a request was for.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Panel(title: "Updates") {
                Text("Installed: \(Update.installedVersion ?? "nothing in /Library/SecondKey")")
                    .font(.caption).foregroundStyle(.secondary)
                SiteUpdate()
            }
            Panel(title: "This app") {
                Toggle("Open at login", isOn: Binding(get: { login.on }, set: { login.set($0) }))
                if let e = login.error { Text(e).font(.caption).foregroundStyle(.orange) }
                if store.touchID != nil && !login.on {
                    Label("Touch ID is on, but after a restart its window opens only once you have opened this app.",
                          systemImage: "exclamationmark.triangle.fill")
                        .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
                Text("Touch ID approvals and notifications need the app running. It holds no key or password.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .onAppear { settings.checkPermission() }
    }

    private func durationPicker(_ value: Binding<Int>) -> some View {
        Picker("", selection: value) {
            ForEach(Prefs.unlockChoices, id: \.self) { Text(formatDuration($0)).tag($0) }
        }
        .labelsHidden().fixedSize()
    }
}

// A short explanation, with the rest behind "More": the first sentence is what a person needs
// on each visit, the rest once.
struct More: View {
    let first: String
    let rest: String
    @StateObject private var open = Shown()

    init(_ first: String, _ rest: String) {
        self.first = first
        self.rest = rest
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(first).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Button(open.value ? "Less" : "More") { open.value.toggle() }
                    .buttonStyle(.plain).foregroundStyle(Color.accentColor)
            }
            if open.value { Text(rest).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        }
        .font(.caption)
    }
}

func approveOnText(_ a: ApproveOn) -> String {
    switch a {
    case .auto:
        return "While you use this Mac, a request opens its window here and the phone hears of it only if it still waits after "
            + "30 seconds. When the screen is locked or you have been away five minutes, the phone is told at once."
    case .mac:
        return "A request opens its window here, and the phone hears of it only if it still waits after 30 seconds."
    case .phone:
        return "The phone is told at once and no window opens by itself; the Touch ID button stays."
    }
}
