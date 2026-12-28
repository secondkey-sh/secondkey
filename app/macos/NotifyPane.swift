// How you hear of a request, and what this Mac says of its keys. Every place that is told of
// a request is a row of one list, in the order it is told: this Mac, the phones, ntfy or
// Telegram. A row's value is when it is told, and what this Mac can turn on and off has a
// switch. The tests send the broker's fixed test text and approve nothing; changing ntfy or
// Telegram goes through the administrator dialog, like adding a key.

import AppKit
import LocalAuthentication
import SwiftUI
import UserNotifications

// What a test found, for the line under a step.
struct TestLine: Identifiable, Hashable {
    let id = UUID()
    var ok: Bool
    var text: String
    // Which way it is about: app, phone, ntfy, telegram. Empty for all of a test's ways.
    var way = ""
}

// "2 h ago", for when a phone last showed a notification.
func agoText(_ unix: Int64, now: Date = Date()) -> String {
    let s = Int(max(min(now.timeIntervalSince1970 - Double(unix), 1e10), -1e10))
    if s < 60 { return "just now" }
    if s < 3600 { return "\(s / 60) min ago" }
    if s < 48 * 3600 { return "\(s / 3600) h ago" }
    return "\(s / 86400) days ago"
}

@MainActor
final class NotifyModel: ObservableObject {
    // Which tests run now: mac, touch, phone, backup.
    @Published var busy: Set<String> = []
    @Published var mac: [TestLine] = []
    @Published var touch: [TestLine] = []
    @Published var phone: [TestLine] = []
    @Published var backup: [TestLine] = []
    // What went wrong at the switch for the way through the relay.
    @Published var reach: [TestLine] = []
    @Published var showQR = false
    // The steps that stop the approval site's notifications on a phone.
    @Published var showStop = false
    // The backup sheet.
    @Published var settingUp = false
    @Published var kind = "ntfy"
    @Published var newTopic = false
    @Published var token = ""
    @Published var chat = ""
    @Published var setupError: String?
    @Published var working = false
    // The ntfy topic just turned on, to put in the ntfy app.
    @Published var topic: String?
    // Finding the Telegram chat id: the bot's name and who wrote to it, or why not.
    @Published var finding = false
    @Published var bot: TelegramBot?
    @Published var findError: String?

    // A notification from this app, as the ones about your keys.
    func testMacNotification() async {
        busy.insert("mac")
        defer { busy.remove("mac") }
        let center = UNUserNotificationCenter.current()
        var status = await center.notificationSettings().authorizationStatus
        if status == .notDetermined {
            _ = try? await center.requestAuthorization(options: [.alert, .sound])
            status = await center.notificationSettings().authorizationStatus
        }
        guard status == .authorized || status == .provisional else {
            mac = [TestLine(ok: false, text: "Notifications are off for SecondKey. Turn them on in System Settings > Notifications > SecondKey.")]
            return
        }
        let c = UNMutableNotificationContent()
        c.title = "SecondKey test"
        c.body = "SecondKey notifications work on this Mac."
        do {
            try await center.add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
            mac = [TestLine(ok: true, text: "Notification sent. If it did not appear, check the Focus settings.")]
        } catch {
            mac = [TestLine(ok: false, text: error.localizedDescription)]
        }
    }

    // Touch ID signs a text the local agent made up for this test, and the agent checks the
    // signature against the key it allows: the whole way an approval takes, with no request.
    func testTouchID(_ store: Store) async {
        busy.insert("touch")
        defer { busy.remove("touch") }
        let c = store.client
        let first = await offPool { Result { try c.call(AgentRequest(op: "touchid.test")) } }
        guard case .success(let rep) = first, rep.error?.isEmpty ?? true, let p = rep.prompt else {
            touch = [TestLine(ok: false, text: Self.why(first, "Touch ID could not be tested."))]
            return
        }
        do {
            let a = try await TouchID.approve(p, context: TouchID.newContext(), reason: "check that Touch ID can approve for SecondKey")
            let second = await offPool {
                Result { try c.call(AgentRequest(op: "touchid.test", nonce: p.nonce, signature: a.signature)) }
            }
            if case .success(let r) = second, r.error?.isEmpty ?? true {
                touch = [TestLine(ok: true, text: "Touch ID works. Nothing was unlocked.")]
            } else {
                touch = [TestLine(ok: false, text: Self.why(second, "SecondKey did not accept the Touch ID approval. Try again."))]
            }
        } catch {
            touch = [TestLine(ok: false, text: TouchID.cancelled(error) ? "Cancelled." : error.localizedDescription)]
        }
    }

    private static func why(_ r: Result<AgentReply, Error>, _ fallback: String) -> String {
        switch r {
        case .success(let rep): return rep.error ?? fallback
        case .failure(let err): return err.localizedDescription
        }
    }

    // The broker's test text to the phones, the backup, or both (nil).
    func testRemote(_ store: Store, _ channel: String?) async {
        let steps = channel.map { [$0] } ?? ["phone", "backup"]
        steps.forEach { busy.insert($0) }
        defer { steps.forEach { busy.remove($0) } }
        let c = store.client
        let r = await offPool { Result { try c.call(AgentRequest(op: "notify.test", channel: channel), timeout: 60) } }
        var ph: [TestLine] = [], bk: [TestLine] = []
        if case .success(let rep) = r, rep.error?.isEmpty ?? true {
            for s in rep.sent ?? [] {
                if s.channel == "phone" || s.channel == "app" { ph.append(Self.line(s)) } else { bk.append(Self.line(s)) }
            }
            if ph.isEmpty { ph = [TestLine(ok: false, text: "Nothing was sent. No phone has notifications turned on.")] }
            if bk.isEmpty { bk = [TestLine(ok: false, text: "Nothing was sent. ntfy and Telegram are off.")] }
        } else {
            let l = TestLine(ok: false, text: Self.why(r, "The test could not be sent."))
            (ph, bk) = ([l], [l])
        }
        if steps.contains("phone") { phone = ph }
        if steps.contains("backup") { backup = bk }
        await store.readNotify()
    }

    private static func line(_ s: NotifySent) -> TestLine {
        var l = words(s)
        l.way = s.channel
        return l
    }

    private static func words(_ s: NotifySent) -> TestLine {
        switch s.channel {
        case "phone":
            if s.shown == true {
                let secs = String(format: "%.1f", Double(s.afterMs ?? 0) / 1000)
                return TestLine(ok: true, text: "The phone showed the notification after \(secs) seconds.")
            }
            if s.accepted {
                return TestLine(ok: false, text: "\(s.service ?? "The push service") accepted the notification, but the phone did not confirm it. "
                    + "If nothing appeared, tap Stop with Passkey on the approval site's Notifications page, then turn notifications on again.")
            }
            return TestLine(ok: false, text: s.error ?? "The notification could not be sent to the phone.")
        case "app":
            let name = "The SecondKey app on \(s.id ?? "the iPhone")"
            if s.accepted { return TestLine(ok: true, text: "\(name): sent. Apple cannot confirm that the iPhone showed it, so check the iPhone.") }
            return TestLine(ok: false, text: s.error ?? "\(name): the notification could not be sent.")
        default:
            let name = s.channel == "telegram" ? "Telegram" : "ntfy"
            if s.accepted { return TestLine(ok: true, text: "\(name): sent. \(name) cannot confirm that the phone showed it, so check the phone.") }
            return TestLine(ok: false, text: "\(name): \(s.error ?? "the notification could not be sent")")
        }
    }

    static func looksLikeToken(_ t: String) -> Bool {
        Check.whole(t, "^[0-9]{5,}:[A-Za-z0-9_-]{30,}$")
    }

    // Asks Telegram, through `secondkey notify telegram-chat`, who has written to the bot, so
    // nobody has to look a chat id up. The token goes on the command's standard input.
    func findChat(_ store: Store) async {
        finding = true
        defer { finding = false }
        bot = nil
        findError = nil
        setupError = nil
        let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.looksLikeToken(t) else {
            findError = "Paste the bot token first. @BotFather sends it in reply to /newbot."
            return
        }
        let r = await Program.run(["notify", "telegram-chat", "--json"], socket: store.client.path, timeout: 30, input: t + "\n")
        guard r.ok, let found = try? JSONDecoder().decode(TelegramBot.self, from: Data(r.output.utf8)) else {
            let said = r.output.hasPrefix("secondkey: ") ? String(r.output.dropFirst("secondkey: ".count)) : r.output
            findError = said.isEmpty || r.ok ? "Telegram's reply could not be read. Try again." : said
            return
        }
        bot = found
        if found.chats.count == 1 { chat = String(found.chats[0].id) }
    }

    // `secondkey admin phone reach on|off`, as an administrator: whether this Mac connects to
    // the relay so that an iPhone's app reaches it from anywhere.
    func switchReach(_ store: Store, on: Bool) async {
        working = true
        defer { working = false }
        reach = []
        do {
            _ = try store.runAsAdmin(["admin", "phone", "reach", on ? "on" : "off"], prompt: "SecondKey wants to change how the iPhone app reaches this Mac.")
            await store.readNotify()
        } catch ProvisionError.cancelled {
        } catch {
            reach = [TestLine(ok: false, text: error.localizedDescription, way: "reach")]
        }
    }

    // A row's switch: ntfy on or off at once, Telegram off at once. Turning Telegram on needs
    // its token, so that opens the sheet. What goes wrong is said under the row.
    func switchBackup(_ store: Store, _ way: String, on: Bool) async {
        (topic, setupError, newTopic) = (nil, nil, false)
        kind = on ? way : "none"
        if kind == "telegram" {
            settingUp = true
            return
        }
        await setBackup(store)
        if let e = setupError, !settingUp {
            backup = [TestLine(ok: false, text: e, way: way)]
            setupError = nil
        }
    }

    // `secondkey admin notify set ...`, as an administrator.
    func setBackup(_ store: Store) async {
        working = true
        defer { working = false }
        setupError = nil
        var args = ["admin", "notify", "set", kind]
        var tokenPath: String?
        defer { if let p = tokenPath { try? FileManager.default.removeItem(atPath: p) } }
        do {
            switch kind {
            case "ntfy":
                if newTopic { args.append("--new-topic") }
            case "telegram":
                let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
                let ch = chat.trimmingCharacters(in: .whitespacesAndNewlines)
                guard Self.looksLikeToken(t) else {
                    throw ProvisionError.badInput("This is not a bot token. Copy the token from @BotFather.")
                }
                guard Check.whole(ch, "^-?[0-9]{1,20}$") else {
                    throw ProvisionError.badInput("The chat ID must be a number.")
                }
                // The token is a secret: in a file only you and root read, for a moment, never
                // in the command the administrator dialog runs.
                let home = ProcessInfo.processInfo.environment["SECONDKEY_HOME"]
                    ?? (NSHomeDirectory() as NSString).appendingPathComponent(".secondkey")
                let path = (home as NSString).appendingPathComponent("telegram-token")
                guard FileManager.default.createFile(atPath: path, contents: Data(t.utf8), attributes: [.posixPermissions: 0o600]) else {
                    throw ProvisionError.failed("The token could not be saved. \(path) cannot be written.")
                }
                tokenPath = path
                args += ["--chat=\(ch)", "--token-file", path]
            case "none":
                break
            default:
                throw ProvisionError.badInput("Choose ntfy, Telegram or None.")
            }
            let out = try store.runAsAdmin(args, prompt: "SecondKey wants to change how requests are announced.")
            token = ""
            bot = nil
            backup = []
            await store.readNotify()
            if kind == "ntfy", let l = out.split(whereSeparator: \.isNewline).first(where: { $0.hasPrefix("topic: ") }) {
                // From a row's switch too: the name has to get into the ntfy app.
                topic = String(l.dropFirst("topic: ".count)).split(separator: "/").last.map(String.init)
                settingUp = true
            } else {
                settingUp = false
            }
        } catch ProvisionError.cancelled {
        } catch {
            setupError = error.localizedDescription
        }
    }
}

// What `secondkey notify telegram-chat --json` prints.
struct TelegramBot: Decodable {
    var username: String
    var chats: [TelegramChat]
    // The bot's page in Telegram, where Start is; nil for a name that is not a bot's name.
    var link: URL? {
        guard Check.whole(username, "^[A-Za-z0-9_]{3,40}$") else { return nil }
        return URL(string: "https://t.me/" + username)
    }
}

struct TelegramChat: Decodable, Identifiable, Hashable {
    var id: Int64
    var name: String
}

// One row of a list in Settings: what it is, its kind under the name, how it stands as a value
// on the right, then its buttons. Whatever there can be several of gets one row each, so a
// second iPhone is a second row and no name is ever part of a title.
struct DeviceRow<Buttons: View>: View {
    let icon: String
    let title: String
    var kind: String? = nil
    // The kind line's colour: orange when it says what is wrong.
    var kindTint: Color = .secondary
    var value: String? = nil
    // The value's colour: orange for one that needs a look.
    var tint: Color = .secondary
    // Off, or not in use: its icon is gray.
    var dim = false
    @ViewBuilder var buttons: Buttons

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            IconTile(systemName: icon, tint: dim ? .secondary : .accentColor, size: 28).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(title).lineLimit(1).truncationMode(.middle)
                if let kind { Text(kind).font(.caption).foregroundStyle(kindTint).lineLimit(1) }
            }
            Spacer(minLength: 12)
            if let value {
                Text(value).font(.callout).foregroundStyle(tint).lineLimit(1)
            }
            // A row with no button ends at its value, in line with the rows that have one.
            if Buttons.self != EmptyView.self { HStack(spacing: 8) { buttons } }
        }
        .frame(minHeight: 30)
    }
}

// The Notifications part of Settings, in two groups by what a notification is about: a request
// that waits for an approval, with every place that is told of it in the order it is told, and
// what this Mac says of its keys afterwards.
struct NotifyRoute: View {
    @EnvironmentObject var store: Store
    @ObservedObject var settings: AppSettings
    @StateObject private var m = NotifyModel()
    @StateObject private var ask = RemoveAsk()

    private var phones: [NotifyPhone] { store.notify?.phones ?? [] }
    private var apps: [String] { store.notify?.apps ?? [] }
    // Every iPhone on this Mac's list, told or not: the list names them "Face ID on NAME".
    private var iPhones: [String] {
        let paired = store.accepts.compactMap { $0.approver.hasPrefix("Face ID on ") ? String($0.approver.dropFirst("Face ID on ".count)) : nil }
        // Each name once: the rows go by name.
        return (paired + apps).once { $0 }
    }
    private var touchID: Bool { store.touchID?.allowed == true }
    private var approver: Bool { store.touchID?.approver == true }
    // A request opens its window here by itself.
    private var windowHere: Bool { approver || (touchID && store.approveOn != .phone) }

    var body: some View {
        Group {
            requests
            keyActivity
        }
        .sheet(isPresented: $m.settingUp) { BackupSheet(m: m).environmentObject(store) }
        .sheet(isPresented: $m.showQR) { SiteNotifySheet(m: m).environmentObject(store) }
        .sheet(isPresented: $m.showStop) { SiteNotifySheet(m: m, stop: true).environmentObject(store) }
        .removeApproverDialog(ask, store: store)
    }

    // Everything that is told of a waiting request, one row each, in the order it is told:
    // this Mac, the phones, then ntfy or Telegram. A row's value is when it is told.
    private var requests: some View {
        Panel(title: "Approval requests", footer: requestsFooter) {
            if touchID && !approver {
                FormRow(title: "Approve first on", about: awayAbout) {
                    Picker("Approve first on", selection: Binding(get: { store.approveOn }, set: { store.setApproveOn($0) })) {
                        ForEach(ApproveOn.allCases) { Text($0.title).tag($0) }
                    }
                    .labelsHidden()
                }
                Divider()
            }
            DeviceRow(icon: "touchid", title: "This Mac", kind: "Touch ID window", value: macWhen, dim: !windowHere) {
                if touchID {
                    Button("Test") { Task { await m.testTouchID(store) } }.disabled(m.busy.contains("touch"))
                        .help("Checks that Touch ID works. Nothing is unlocked.")
                } else {
                    Button("Set Up…") { store.selection = Pane.passkeys }.help("Set up Touch ID on the Approvers page")
                }
            }
            ForEach(m.touch) { TestLineView(line: $0) }
            if store.notify == nil {
                Divider()
                Text("Phones cannot be listed. The installed SecondKey may be older than this app.").font(.callout).foregroundStyle(.secondary)
            } else if iPhones.isEmpty && phones.isEmpty {
                // Rule 11: nobody hears of a request this way.
                Divider()
                Label("No phone gets notifications of requests.", systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange)
            }
            ForEach(iPhones, id: \.self) { name in
                Divider()
                let on = apps.contains(name)
                // Its notifications are the iPhone's to turn on and off, in the app there. What
                // this Mac can do is remove the iPhone altogether.
                DeviceRow(icon: "iphone", title: name, kind: on ? "SecondKey app" : "SecondKey app · turn on notifications in the app on the iPhone",
                          value: on ? phoneWhen : "Off", dim: !on) {
                    if let a = store.approvers.first(where: { $0.kind == .phone && $0.name == name }) {
                        Menu {
                            Button("Remove iPhone…", role: .destructive) { ask.error = nil; ask.who = a }
                        } label: { Image(systemName: "ellipsis.circle") }
                        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                        .help("To turn off its notifications, use the app on the iPhone. The iPhone can be removed here.")
                        .accessibilityLabel("Actions for \(name)")
                    } else {
                        // Not on this Mac's list: nothing to remove, and the value stays in line.
                        Image(systemName: "ellipsis.circle").hidden().accessibilityHidden(true)
                    }
                }
            }
            ForEach(phones, id: \.id) { p in
                Divider()
                let missed = (p.missed ?? 0) > 0
                DeviceRow(icon: "safari", title: "Approval site", kind: siteKind(p), kindTint: missed ? .orange : .secondary, value: phoneWhen) {
                    Menu {
                        Button("Stop Notifications…") { m.showStop = true }
                    } label: { Image(systemName: "ellipsis.circle") }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                    .help("Stopped on the approval site, with a passkey")
                    .accessibilityLabel("Actions for approval site notifications, \(p.service) push")
                }
            }
            ForEach(m.phone) { TestLineView(line: $0) }
            if let e = ask.error { TestLineView(line: TestLine(ok: false, text: e)) }
            Divider()
            others
            Divider()
            HStack(spacing: 8) {
                Button("Add iPhone…") { store.showAddPhone = true }
                // The approval site's own notifications are for a phone with the site on its Home
                // Screen. On localhost no phone opens the site.
                Button("Set Up Approval Site…") { m.showQR = true }
                    .disabled(store.siteOnThisMac)
                    .help(store.siteOnThisMac ? "The approval site is on this Mac only, so a phone cannot open it. The iPhone app has notifications of its own." : "Notifications from the approval site, for a phone with the site on its Home Screen")
                Spacer()
                Button(m.busy.contains("phone") ? "Waiting…" : "Test Phones") { Task { await m.testRemote(store, "phone") } }
                    .disabled(m.busy.contains("phone") || (apps.isEmpty && phones.isEmpty))
                    .help("Sends a test notification to every phone. Nothing is approved. One test every 30 seconds.")
            }
        }
    }

    // ntfy and Telegram: a second notification through another app, for when no phone shows
    // the first. The broker's word for the two is "backup"; a person reads their names.
    @ViewBuilder private var others: some View {
        let ntfy = store.notify?.ntfy == true, telegram = store.notify?.telegram == true
        DeviceRow(icon: "bell.badge", title: "ntfy", kind: ntfyKind, value: ntfy ? otherWhen : nil, dim: !ntfy) {
            if ntfy { backupTest }
            if ntfy || store.notify?.ntfyKept == true {
                Button("Topic…") { openSheet("ntfy") }.help("Show the topic name for the ntfy app, or create a new one")
            }
            backupSwitch("ntfy", on: ntfy)
        }
        ForEach(lines(m.backup, "ntfy", general: !telegram)) { TestLineView(line: $0) }
        Divider()
        DeviceRow(icon: "paperplane", title: "Telegram", kind: telegram ? "Uses your own bot" : "Requires your own bot",
                  value: telegram ? otherWhen : nil, dim: !telegram) {
            if telegram {
                backupTest
                Button("Change…") { openSheet("telegram") }
            }
            backupSwitch("telegram", on: telegram)
        }
        ForEach(lines(m.backup, "telegram", general: telegram)) { TestLineView(line: $0) }
    }

    // What this Mac shows of its keys, as macOS notifications from this app.
    private var keyActivity: some View {
        Panel(title: "Key activity", footer: "Shown by macOS while this app is running. They include the key's name, never what a request was for.") {
            FormRow(title: "Request results", about: "When a request is approved, denied or expires.") {
                Toggle("Request results", isOn: $settings.notifyAnswers).settingSwitch()
            }
            Divider()
            FormRow(title: "Lock warning", about: "Five minutes before a key locks.") {
                Toggle("Lock warning", isOn: $settings.notifySoon).settingSwitch()
            }
            Divider()
            FormRow(title: "Key locked") {
                Toggle("Key locked", isOn: $settings.notifyLocked).settingSwitch()
            }
            Divider()
            FormRow(title: "Test notification") {
                if settings.permission != nil {
                    Text("Off in System Settings").font(.callout).foregroundStyle(.orange)
                }
                Button("Test") { Task { await m.testMacNotification() } }.disabled(m.busy.contains("mac"))
                    .help("Shows a test notification from this app")
            }
            ForEach(m.mac) { TestLineView(line: $0) }
        }
    }

    private var backupTest: some View {
        Button("Test") { Task { await m.testRemote(store, "backup") } }.disabled(m.busy.contains("backup"))
            .help("Sends a test notification. Nothing is approved.")
    }

    // Shows what the broker has, not what was clicked: it moves once the change is made.
    @ViewBuilder private func backupSwitch(_ way: String, on: Bool) -> some View {
        AdminNote(short: true)
        Toggle(way == "ntfy" ? "ntfy" : "Telegram", isOn: Binding(get: { on }, set: { want in
            Task { await m.switchBackup(store, way, on: want) }
        }))
        .toggleStyle(.switch).labelsHidden().controlSize(.small)
        .disabled(store.notify == nil || m.working)
        .help(on ? AdminNote.words : "Turning this on turns the other off. " + AdminNote.words)
    }

    private func openSheet(_ kind: String) {
        m.kind = kind
        (m.topic, m.setupError, m.newTopic) = (nil, nil, false)
        m.settingUp = true
    }

    // What a test found for one way. A line about the whole test goes under one row only.
    private func lines(_ all: [TestLine], _ way: String, general: Bool = false) -> [TestLine] {
        all.filter { $0.way == way || (general && $0.way.isEmpty) }
    }

    private var macWhen: String {
        if approver { return "While in use, for other Macs" }
        guard touchID else { return "Off" }
        switch store.approveOn {
        case .auto: return "First, while in use"
        case .mac: return "First"
        case .phone: return "From the menu only"
        }
    }

    // When the phones hear of a request, which the choice above decides.
    private var phoneWhen: String {
        if approver || !touchID { return "At once" }
        switch store.approveOn {
        case .auto: return "After 30 seconds, or at once when away"
        case .mac: return "After 30 seconds"
        case .phone: return "At once"
        }
    }

    private var awayAbout: String? {
        store.approveOn == .auto ? "Away means the screen is locked or this Mac has been idle for five minutes." : nil
    }

    // When ntfy or Telegram goes out. Only a phone with the approval site says it showed a
    // notification, so only that can hold it back.
    private var otherWhen: String {
        phones.isEmpty ? "Every time" : "If no phone confirms within 15 seconds"
    }

    // Rule 9, then rule 11: what nobody is told with ntfy and Telegram off, and why one of
    // them goes out every time.
    private var requestsFooter: String {
        let fixed = "A notification never says what a request is for."
        guard let n = store.notify else { return fixed }
        if !n.hasBackup {
            return apps.isEmpty && phones.isEmpty ? fixed : fixed + " With ntfy and Telegram off, a request may wait unseen if no phone shows the notification."
        }
        if !phones.isEmpty { return fixed }
        return fixed + (apps.isEmpty ? " This is the only notification of a request." : " Apple cannot confirm that an iPhone showed a notification.")
    }

    // What the phone with the approval site is, or, in orange, that it has stopped showing
    // its notifications.
    private func siteKind(_ p: NotifyPhone) -> String {
        let missed = p.missed ?? 0
        let last = p.shown.map { agoText($0, now: store.now) }
        if missed > 0 {
            return "Missed \(missed)" + (last.map { ", last shown \($0)" } ?? ", never shown")
        }
        let f = DateFormatter()
        f.dateStyle = .medium
        return "\(p.service) push, " + (last.map { "shown \($0)" } ?? "added \(f.string(from: Date(timeIntervalSince1970: TimeInterval(p.added))))")
    }

    private var ntfyKind: String {
        guard let n = store.notify else { return "Unknown" }
        if n.ntfy { return "ntfy app on the phone" }
        return n.ntfyKept == true ? "Off, topic saved" : "Free app, no account needed"
    }
}

// Turning the approval site's notifications on, which only the phone can do: the site's
// address as a code to scan, and the taps there. Or stopping them, which takes a passkey on
// the site from any browser: the steps, and the page opened on this Mac.
struct SiteNotifySheet: View {
    @EnvironmentObject var store: Store
    @ObservedObject var m: NotifyModel
    var stop = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(stop ? "Stop approval site notifications" : "Approval site notifications").font(.title3.weight(.semibold))
            if stop { stopSteps } else { startSteps }
            HStack {
                Spacer()
                if stop {
                    Button("Done") { m.showStop = false }.keyboardShortcut(.cancelAction)
                    Button("Open Notifications Page") { store.openNotificationsPage() }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(store.site == nil)
                } else {
                    Button("Done") { m.showQR = false }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(20)
        .frame(width: 470)
    }

    // Stopping takes a passkey on the approval site, from any browser that is signed in
    // there: this Mac's as well as the phone's. The app only opens the page.
    @ViewBuilder private var stopSteps: some View {
        HStack(alignment: .top, spacing: 14) {
            // For whoever would rather do it on the phone.
            if let site = store.site, !store.siteOnThisMac { QRCode(text: site + "/notifications").accessibilityLabel("QR code for the Notifications page of the approval site") }
            VStack(alignment: .leading, spacing: 8) {
                Step(n: 1) {
                    Text(store.siteOnThisMac
                         ? "Open the Notifications page of the approval site: click Open Notifications Page."
                         : "Open the Notifications page of the approval site: click Open Notifications Page, or scan this code with the phone.")
                }
                Step(n: 2) { Text("Find the device by its push service and date.") }
                Step(n: 3) { Text("Click Stop with Passkey.") }
            }
        }
    }

    // Turning them on is the phone's to do: the browser that gets the notifications asks for them.
    @ViewBuilder private var startSteps: some View {
        HStack(alignment: .top, spacing: 14) {
            if let site = store.site { QRCode(text: site + "/notifications").accessibilityLabel("QR code for the Notifications page of the approval site") }
            VStack(alignment: .leading, spacing: 8) {
                Step(n: 1) { Text("Scan this code with the phone. In Safari, tap Share, then Add to Home Screen.") }
                Step(n: 2) { Text("Open SecondKey from the Home Screen and go to Notifications.") }
                Step(n: 3) { Text("Tap Turn On Notifications.") }
            }
        }
        Text("If a phone stopped showing notifications, stop them first, then turn them on again.")
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
}

// One way of being told: what it is, whether it is on, how it stands, its buttons, and what
// its last test found.
struct RouteStep<State: View, Buttons: View>: View {
    static var inset: CGFloat { 36 + 12 }
    let icon: String
    let title: String
    // Nil where it is not known, or where on and off is not the word for it.
    var on: Bool? = nil
    // A state in other words than On and Off, with its colour.
    var badge: (String, Color)? = nil
    let lines: [TestLine]
    @ViewBuilder let state: State
    @ViewBuilder let buttons: Buttons

    var body: some View {
        let off = on == false || badge?.0 == "Off"
        let tint = off ? Color.secondary : Color.accentColor
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 12) {
                IconTile(systemName: icon, tint: tint, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(title).fontWeight(.semibold)
                        if let badge {
                            Pill(badge.0, tint: badge.1)
                        } else if let on {
                            Pill(on ? "On" : "Off", tint: on ? .green : .secondary)
                        }
                    }
                    VStack(alignment: .leading, spacing: 4) { state }
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 12)
                HStack(spacing: 8) { buttons }.frame(minHeight: 36)
            }
            ForEach(lines) { TestLineView(line: $0).padding(.leading, Self.inset) }
        }
    }
}

// Choosing ntfy, Telegram or neither. The broker calls the two the backup; a person reads their names.
struct BackupSheet: View {
    @EnvironmentObject var store: Store
    @ObservedObject var m: NotifyModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Second notification").font(.title3.weight(.semibold))
            if let topic = m.topic {
                ntfyDone(topic)
            } else {
                choose
            }
        }
        .padding(20)
        .frame(width: 470)
    }

    @ViewBuilder private var choose: some View {
        Text("Get a second notification through another app when no phone confirms the first within 15 seconds. "
            + "It never says what a request is for.")
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        Picker("Sent by", selection: $m.kind) {
            Text("ntfy").tag("ntfy")
            Text("Telegram").tag("telegram")
            Text("None").tag("none")
        }
        .pickerStyle(.segmented).labelsHidden()
        switch m.kind {
        case "ntfy":
            Text("Install the free ntfy app on the phone and subscribe to a topic name that SecondKey creates. No account is needed. "
                + "Anyone who knows the topic name can read these notifications and send false ones.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            if store.notify?.ntfy == true || store.notify?.ntfyKept == true {
                Toggle("Create a new topic name", isOn: $m.newTopic)
                Text(m.newTopic ? "The old name stops working. Enter the new one in the ntfy app."
                     : "The existing topic is used. The ntfy app needs no change.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        case "telegram":
            telegram
        default:
            Text("No second notification is sent. If no phone shows a notification, a request may wait unseen. The ntfy topic is saved for later.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
        }
        if let e = m.setupError {
            Label(e, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
        }
        HStack {
            AdminNote()
            Spacer()
            Button("Cancel") { m.settingUp = false }.keyboardShortcut(.cancelAction)
            Button(m.kind == "none" ? "Turn Off" : m.kind == "telegram" ? "Turn On Telegram" : "Turn On ntfy") {
                Task { await m.setBackup(store) }
            }
            .buttonStyle(.borderedProminent).disabled(m.working).keyboardShortcut(.defaultAction)
        }
    }

    // The three things Telegram needs, in the order a person does them. The chat id is the
    // one nobody knows by heart, so the sheet asks Telegram for it.
    @ViewBuilder private var telegram: some View {
        VStack(alignment: .leading, spacing: 10) {
            Step(n: 1) {
                Text("In Telegram, send /newbot to @BotFather to create your own bot. Paste its token here:")
                SecureField("Bot token from @BotFather", text: $m.token)
            }
            Step(n: 2) {
                Text("Open your new bot in Telegram and press Start. A bot can message only people who messaged it first.")
            }
            Step(n: 3) {
                Text("Enter your chat ID, the number of your chat with the bot. SecondKey can look it up:")
                HStack(spacing: 8) {
                    TextField("Chat ID", text: $m.chat)
                    Button(m.finding ? "Asking Telegram…" : "Find My Chat ID") { Task { await m.findChat(store) } }
                        .disabled(m.finding || m.token.isEmpty)
                }
                found
            }
        }
        Text("The token is a secret: anyone who has it can read the bot's messages and send messages as the bot.")
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var found: some View {
        if let e = m.findError {
            Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        } else if let bot = m.bot {
            if bot.chats.isEmpty {
                Label("No one has messaged @\(bot.username) in the last day. Open it in Telegram, press Start, then click Find My Chat ID again.",
                      systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                if let link = bot.link {
                    Button("Open @\(bot.username) in Telegram") { NSWorkspace.shared.open(link) }
                }
            } else if bot.chats.count == 1, let c = bot.chats.first {
                Label("Found \(c.name.isEmpty ? String(c.id) : c.name). Check that this is you. Anyone who knows the bot's name can message it.",
                      systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            } else {
                Text("Several people messaged @\(bot.username) in the last day. Anyone who knows the bot's name can. Choose your chat:")
                ForEach(bot.chats.prefix(6)) { c in
                    Button {
                        m.chat = String(c.id)
                    } label: {
                        Label("\(c.name.isEmpty ? "No name" : c.name), \(String(c.id))",
                              systemImage: m.chat == String(c.id) ? "largecircle.fill.circle" : "circle")
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(m.chat == String(c.id) ? .isSelected : [])
                }
            }
        }
    }

    @ViewBuilder private func ntfyDone(_ topic: String) -> some View {
        Label("ntfy is on.", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        Text("On the phone, if the ntfy app does not have this topic yet:").font(.callout)
        VStack(alignment: .leading, spacing: 8) {
            Step(n: 1) { Text("Install the free ntfy app from the App Store, open it and allow notifications.") }
            Step(n: 2) {
                Text("Tap +, then enter this name under Topic name:")
                HStack(spacing: 8) {
                    Text(topic).font(.system(.callout, design: .monospaced)).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(topic, forType: .string)
                    }
                    .accessibilityLabel("Copy topic name")
                }
            }
            Step(n: 3) { Text("Leave \"Use another server\" off, and tap Subscribe.") }
        }
        ForEach(m.backup) { TestLineView(line: $0) }
        HStack {
            Spacer()
            Button("Send Test") { Task { await m.testRemote(store, "backup") } }.disabled(m.busy.contains("backup"))
            Button("Done") { m.settingUp = false; m.topic = nil }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
        }
    }
}
