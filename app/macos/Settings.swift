// The app's own settings, kept in its preferences. None of them can unlock anything or change
// what an approval covers: an unlock still needs the phone, and each key's limit still holds.

import Foundation
import SwiftUI
import UserNotifications

enum Prefs {
    // One list of times for everything that asks for an unlock, the same a key's longest unlock
    // is picked from: a time a key allows must be there to pick where it is asked for.
    static let unlockChoices = KeyTimes.choices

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
            case .denied: text = "Notifications are off for SecondKey. Turn them on in System Settings > Notifications."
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
                    post("Approve \(k.name) with a passkey",
                         "This approval also sets up Touch ID for \(k.name).")
                }
                if before?.touchId == "next", k.touchId == "ready" {
                    post("Touch ID can now approve \(k.name)", "Next time, approve it on this Mac with one touch.")
                }
                // A key made elsewhere, `secondkey key create` in a terminal for one: nothing on
                // screen says it waits. Always, once per key: it can do nothing until confirmed.
                if k.status == "unconfirmed", before?.status != "unconfirmed" {
                    let id = k.name + " " + (k.fingerprint ?? "")
                    if madeHere.remove(k.name) == nil, !toldNew.contains(id) {
                        post("\(k.name) needs to be confirmed",
                             "Open SecondKey to compare its code and confirm it with a passkey.", key: k.name)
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
                    post("\(k.name) was not unlocked", "The request was denied, withdrawn or expired.")
                }
            }
            if Prefs.notifyLocked, before?.isUnlocked == true, !k.isUnlocked {
                post("\(k.name) is locked", "No program can use the key now.")
            }
            if Prefs.notifySoon, k.isUnlocked, let g = k.grant, !warned.contains(g) {
                let left = secondsLeft(k)
                if left > 0 && left <= 300 {
                    warned.insert(g)
                    post("\(k.name) locks in \(max(1, left / 60)) min", "Request another unlock if it is still needed.")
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

    // The name in the policy stays, and says so with the name itself where it is known.
    private var help: String {
        guard let policy = store.agentName else {
            return "Shown in this app and on other Macs. Approval requests still show its original name."
        }
        return "Shown in this app and on other Macs. Approval requests still show \(policy)."
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            FormRow(title: "Name", about: help) {
                TextField(store.agentName ?? "Office Mac", text: $s.text)
                    .textFieldStyle(.roundedBorder).frame(width: 200)
                    .onSubmit(save)
                Button("Save", action: save)
                    .disabled(s.saving || typed == (store.macName ?? ""))
                if s.saving { ProgressView().controlSize(.small) }
            }
            if let e = s.error {
                Label(e, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
            }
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

// The app's own choices (General) and how a request is announced (Notifications): two pages,
// each a row of the sidebar under This Mac.
struct SettingsPane: View {
    @EnvironmentObject var store: Store
    // Which of the two pages this is.
    let notifications: Bool
    @StateObject private var login = LoginItemState()
    @StateObject private var settings = AppSettings()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: notifications ? "Notifications" : "General")
            // A phone that stopped showing notifications is said on both pages, not only its own.
            if let w = store.notifyWarning {
                if notifications {
                    NoticeCard(notice: w)
                } else {
                    NoticeCard(notice: w, button: "Notification Settings…") { store.selection = Pane.notifications }
                }
            }
            if notifications { notifyRows } else { general }
        }
        .onAppear { settings.checkPermission() }
        .task { await store.readNotify() }
    }

    @ViewBuilder private var general: some View {
        Panel(title: "This Mac") {
            MacNameField()
            Divider()
            FormRow(title: "Open at login", about: "Touch ID approvals and notifications need this app running.") {
                Toggle("Open at login", isOn: Binding(get: { login.on }, set: { login.set($0) })).settingSwitch()
            }
            if let e = login.error { Explain(e, tint: .orange) }
            if store.touchID != nil && !login.on {
                Label("Touch ID is on. After a restart, the Touch ID window appears only once this app is opened.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
        }
        Panel(title: "Connect") {
            FormRow(title: "Terminal", about: "The terminal app that Connect opens.") {
                Picker("Terminal", selection: $settings.terminal) {
                    ForEach(TerminalApp.installed) { Text($0.title).tag($0) }
                }
                .labelsHidden()
            }
            Divider()
            FormRow(title: "Unlock time", about: "For Connect and Unlock…, for a key with no default unlock of its own.") {
                Picker("Unlock time", selection: $settings.connectSeconds) {
                    ForEach(Prefs.unlockChoices, id: \.self) { Text(formatDuration($0)).tag($0) }
                }
                .labelsHidden()
            }
            More("Connect requests an unlock that only its window can use, for one server. It locks when the connection ends.",
                 points: [
                    "Unlock… requests one that every program can use, and starts at the same time.",
                    "A key never stays unlocked longer than its longest unlock.",
                 ])
        }
        Panel(title: "Updates") {
            FormRow(title: "Installed") {
                Text(Update.installedVersion ?? "Not installed on this Mac").foregroundStyle(.secondary).textSelection(.enabled)
            }
            Divider()
            SiteUpdate()
        }
    }

    @ViewBuilder private var notifyRows: some View {
        NotifyRoute(settings: settings)
    }
}

// The look of a switch in a settings row: small, on the right, its words beside it in the row.
extension View {
    func settingSwitch() -> some View {
        toggleStyle(.switch).labelsHidden().controlSize(.small)
    }
}

// What a test found: a tick or a warning, and the words.
struct TestLineView: View {
    let line: TestLine

    var body: some View {
        Label { Text(line.text).fixedSize(horizontal: false, vertical: true) } icon: {
            Image(systemName: line.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(line.ok ? Color.green : Color.orange)
                .accessibilityLabel(line.ok ? "Passed" : "Problem")
        }
        .font(.callout)
    }
}

// A short explanation, with the rest behind "More": the first sentence is what a person needs
// on each visit, the rest once. The rest is a paragraph, or points, one fact each.
struct More: View {
    let first: String
    let rest: [String]
    let points: Bool
    @StateObject private var open = Shown()

    init(_ first: String, _ rest: String) {
        self.first = first
        self.rest = [rest]
        self.points = false
    }

    init(_ first: String, points: [String]) {
        self.first = first
        self.rest = points
        self.points = true
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .lastTextBaseline, spacing: 6) {
                Text(first).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Button(open.value ? "Less" : "More") { open.value.toggle() }
                    .buttonStyle(.plain).foregroundStyle(Color.accentColor)
            }
            if open.value {
                ForEach(rest, id: \.self) { r in
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        if points { Text("\u{2022}").foregroundStyle(.secondary) }
                        Text(r).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .font(.callout)
        .frame(maxWidth: Explain.width, alignment: .leading)
    }
}

// What a choice of Approve first on means, in a sentence, for the menu's picker.
func approveOnText(_ a: ApproveOn) -> String {
    switch a {
    case .auto:
        return "While this Mac is in use, the Touch ID window opens here and a notification follows after 30 seconds. "
            + "When away, the notification is sent at once."
    case .mac:
        return "The Touch ID window opens here. A notification is sent if the request still waits after 30 seconds."
    case .phone:
        return "A notification is sent at once. The Touch ID window opens only from the menu."
    }
}
