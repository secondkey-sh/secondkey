// How you hear of a request: every way of being told, in the order a request takes them, this
// Mac first, then the phone, then the backup. Each way says whether it is on, when it is used,
// and has a test; what this Mac can turn on and off has a switch. The tests send the broker's
// fixed test text and approve nothing; changing the backup goes through the administrator
// dialog, like adding a key.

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
    let s = Int(now.timeIntervalSince1970) - Int(unix)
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
    @Published var phone: [TestLine] = []
    @Published var backup: [TestLine] = []
    // What went wrong at the switch for the way through the relay.
    @Published var reach: [TestLine] = []
    @Published var showQR = false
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
            mac = [TestLine(ok: false, text: "macOS does not let SecondKey notify. Allow it in System Settings, Notifications, SecondKey.")]
            return
        }
        let c = UNMutableNotificationContent()
        c.title = "SecondKey test"
        c.body = "Notifications from SecondKey show on this Mac."
        do {
            try await center.add(UNNotificationRequest(identifier: UUID().uuidString, content: c, trigger: nil))
            mac = [TestLine(ok: true, text: "A notification was shown on this Mac. If you saw none, a Focus is hiding it.")]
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
        let first = await Task.detached { Result { try c.call(AgentRequest(op: "touchid.test")) } }.value
        guard case .success(let rep) = first, rep.error?.isEmpty ?? true, let p = rep.prompt else {
            mac = [TestLine(ok: false, text: Self.why(first, "Touch ID could not be tested."))]
            return
        }
        do {
            let a = try await TouchID.approve(p, context: TouchID.newContext(), reason: "check that Touch ID can approve for SecondKey")
            let second = await Task.detached {
                Result { try c.call(AgentRequest(op: "touchid.test", nonce: p.nonce, signature: a.signature)) }
            }.value
            if case .success(let r) = second, r.error?.isEmpty ?? true {
                mac = [TestLine(ok: true, text: "Touch ID works: the local agent checked its signature. Nothing was unlocked.")]
            } else {
                mac = [TestLine(ok: false, text: Self.why(second, "The local agent did not accept Touch ID's signature."))]
            }
        } catch {
            mac = [TestLine(ok: false, text: TouchID.cancelled(error) ? "Cancelled." : error.localizedDescription)]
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
        let r = await Task.detached { Result { try c.call(AgentRequest(op: "notify.test", channel: channel), timeout: 60) } }.value
        var ph: [TestLine] = [], bk: [TestLine] = []
        if case .success(let rep) = r, rep.error?.isEmpty ?? true {
            for s in rep.sent ?? [] {
                if s.channel == "phone" || s.channel == "app" { ph.append(Self.line(s)) } else { bk.append(Self.line(s)) }
            }
            if ph.isEmpty { ph = [TestLine(ok: false, text: "No phone has notifications on, so nothing was sent.")] }
            if bk.isEmpty { bk = [TestLine(ok: false, text: "Neither ntfy nor Telegram is on, so nothing was sent.")] }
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
                return TestLine(ok: true, text: "The phone showed it after \(secs) seconds.")
            }
            if s.accepted {
                return TestLine(ok: false, text: "\(s.service ?? "The push service") took it, but the phone did not say it showed it. "
                    + "If nothing appeared: on the phone's Passkeys page tap Stop with passkey, then turn notifications on again.")
            }
            return TestLine(ok: false, text: s.error ?? "It could not be sent to the phone.")
        case "app":
            let name = "The SecondKey app on \(s.id ?? "the iPhone")"
            if s.accepted { return TestLine(ok: true, text: "\(name): Apple took it. Apple cannot say whether the iPhone showed it: look.") }
            return TestLine(ok: false, text: s.error ?? "\(name): it could not be sent.")
        default:
            let name = s.channel == "telegram" ? "Telegram" : "ntfy"
            if s.accepted { return TestLine(ok: true, text: "\(name) took it. It cannot say whether your phone showed it: look.") }
            return TestLine(ok: false, text: "\(name): \(s.error ?? "it could not be sent")")
        }
    }

    static func looksLikeToken(_ t: String) -> Bool {
        t.range(of: "^[0-9]{5,}:[A-Za-z0-9_-]{30,}$", options: .regularExpression) != nil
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
            findError = "Paste the bot's token first: @BotFather gives it when you write /newbot to it."
            return
        }
        let r = await Program.run(["notify", "telegram-chat", "--json"], socket: store.client.path, timeout: 30, input: t + "\n")
        guard r.ok, let found = try? JSONDecoder().decode(TelegramBot.self, from: Data(r.output.utf8)) else {
            let said = r.output.hasPrefix("secondkey: ") ? String(r.output.dropFirst("secondkey: ".count)) : r.output
            findError = said.isEmpty || r.ok ? "Telegram's answer could not be read." : said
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
            _ = try store.runAsAdmin(["admin", "phone", "reach", on ? "on" : "off"], prompt: "SecondKey wants to change how your iPhone reaches this Mac.")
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
                    throw ProvisionError.badInput("That does not look like a bot token from @BotFather.")
                }
                guard ch.range(of: "^-?[0-9]{1,20}$", options: .regularExpression) != nil else {
                    throw ProvisionError.badInput("The chat id is a number.")
                }
                // The token is a secret: in a file only you and root read, for a moment, never
                // in the command the administrator dialog runs.
                let home = ProcessInfo.processInfo.environment["SECONDKEY_HOME"]
                    ?? (NSHomeDirectory() as NSString).appendingPathComponent(".secondkey")
                let path = (home as NSString).appendingPathComponent("telegram-token")
                guard FileManager.default.createFile(atPath: path, contents: Data(t.utf8), attributes: [.posixPermissions: 0o600]) else {
                    throw ProvisionError.failed("The token could not be handed over: \(path) cannot be written.")
                }
                tokenPath = path
                args += ["--chat=\(ch)", "--token-file", path]
            case "none":
                break
            default:
                throw ProvisionError.badInput("Choose ntfy, Telegram or none.")
            }
            let out = try store.runAsAdmin(args, prompt: "SecondKey wants to change how you are told of a waiting request.")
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
        guard username.range(of: "^[A-Za-z0-9_]{3,40}$", options: .regularExpression) != nil else { return nil }
        return URL(string: "https://t.me/" + username)
    }
}

struct TelegramChat: Decodable, Identifiable, Hashable {
    var id: Int64
    var name: String
}

// The section of Settings for the iPhone app: whether it reaches this Mac from anywhere. It
// is about approving, not about being told, so it is no row of the section below. Shown once
// an iPhone is paired.
struct PhoneReach: View {
    @EnvironmentObject var store: Store
    @StateObject private var m = NotifyModel()

    var body: some View {
        if let reach = store.notify?.reach {
            Panel(title: "Approve in the iPhone app") {
                RouteStep(icon: "iphone", title: "Away from this Mac's network", on: reach != "off", lines: m.reach) {
                    Text(state(reach)).foregroundStyle(reach == "down" ? Color.orange : Color.secondary)
                } buttons: {
                    Toggle("Through the relay", isOn: Binding(get: { reach != "off" }, set: { want in
                        Task { await m.switchReach(store, on: want) }
                    }))
                    .toggleStyle(.switch).labelsHidden().controlSize(.small)
                    .disabled(m.working)
                    .help(reach != "off" ? "Turn it off. Asks for an administrator" : "Turn it on. Asks for an administrator")
                }
            }
        }
    }

    // Rule 11: what the relay learns is said where it is switched.
    private func state(_ reach: String) -> String {
        switch reach {
        case "up":
            return "Connected to the relay. Where the iPhone cannot reach this Mac's own address (no Tailscale on it), the app shows and approves requests through the relay. "
                + "The relay carries sealed calls and cannot read them or approve anything. It does see that an iPhone and this Mac talk, when, and from which addresses."
        case "down":
            return "Not connected to the relay right now. The Mac keeps trying. Until then the app works only where the iPhone reaches this Mac's own address."
        default:
            return "The app works only where the iPhone reaches this Mac's own address: on its network, or with Tailscale on. "
                + "On: this Mac stays connected to the relay, which then carries the app's sealed calls."
        }
    }
}

// The section of Settings.
struct NotifyRoute: View {
    @EnvironmentObject var store: Store
    @StateObject private var m = NotifyModel()

    private var phones: [NotifyPhone] { store.notify?.phones ?? [] }
    private var apps: [String] { store.notify?.apps ?? [] }
    private var phoneTrouble: Bool { (phones.isEmpty && apps.isEmpty) || phones.contains { ($0.missed ?? 0) > 0 } }
    private var touchID: Bool { store.touchID?.allowed == true }
    private var approver: Bool { store.touchID?.approver == true }
    // A request opens its window here by itself.
    private var windowHere: Bool { approver || (touchID && store.approveOn != .phone) }

    var body: some View {
        Panel(title: "How you hear of a request") {
            if let w = store.notifyWarning {
                Label(w, systemImage: "bell.slash.fill").font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            WayGroup(title: "On this Mac", when: "first, while you use it")
            RouteStep(icon: "touchid", title: "Touch ID window", on: windowHere, lines: m.mac) {
                Text(macState).foregroundStyle(.secondary)
                if touchID && !approver {
                    Picker("Approve first on", selection: Binding(get: { store.approveOn }, set: { store.setApproveOn($0) })) {
                        ForEach(ApproveOn.allCases) { Text($0.title).tag($0) }
                    }
                    .fixedSize()
                }
            } buttons: {
                Button("Test Touch ID") { Task { await m.testTouchID(store) } }
                    .disabled(!touchID || m.busy.contains("touch"))
                    .help("Touch ID signs a test text and the local agent checks it. Nothing is unlocked")
                Button("Test notification") { Task { await m.testMacNotification() } }
                    .disabled(m.busy.contains("mac"))
            }
            Divider()
            WayGroup(title: "On the phone", when: phoneWhen)
            RouteStep(icon: "iphone", title: appTitle, on: store.notify == nil ? nil : !apps.isEmpty, lines: lines(m.phone, "app")) {
                Text(appState).foregroundStyle(.secondary)
            } buttons: {
                if apps.isEmpty {
                    Button("Add an iPhone…") { store.showAddPhone = true }
                } else {
                    phoneTest
                }
            }
            RouteStep(icon: "safari", title: "Approval site on a phone's Home Screen",
                      on: store.notify == nil ? nil : !phones.isEmpty, lines: lines(m.phone, "phone", general: true)) {
                if store.notify == nil {
                    Text("Not known: the local agent did not say. It may be older than this app.").foregroundStyle(.secondary)
                } else if phones.isEmpty {
                    Text("No phone has the site's notifications on. Only the phone can turn them on.").foregroundStyle(.secondary)
                }
                ForEach(phones) { p in
                    let missed = p.missed ?? 0
                    Text(phoneState(p)).foregroundStyle(missed > 0 ? Color.orange : Color.secondary)
                }
            } buttons: {
                if !phones.isEmpty { phoneTest }
                Button(m.showQR ? "Hide" : "Set up…") { m.showQR.toggle() }
            }
            if m.showQR {
                HStack(alignment: .top, spacing: 12) {
                    if let site = store.site { QRCode(text: site + "/passkeys") }
                    Text("Only the phone can turn these on. Put SecondKey on its Home Screen (Safari, Share, Add to Home Screen), "
                        + "open it from there, and on the Passkeys page tap Turn on notifications. A phone that stopped showing them: "
                        + "tap Stop with passkey there first, then turn them on again.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .padding(.leading, RouteStep<EmptyView, EmptyView>.inset)
            }
            Divider()
            WayGroup(title: "Backup", when: backupWhen)
            RouteStep(icon: "bell.badge", title: "ntfy", on: store.notify?.ntfy, lines: lines(m.backup, "ntfy", general: store.notify?.telegram != true)) {
                Text(ntfyState).foregroundStyle(.secondary)
            } buttons: {
                if store.notify?.ntfy == true { backupTest }
                if store.notify?.ntfy == true || store.notify?.ntfyKept == true {
                    Button("Topic…") { openSheet("ntfy") }
                        .help("The topic name for the ntfy app, or a new one")
                }
                backupSwitch("ntfy", on: store.notify?.ntfy == true)
            }
            RouteStep(icon: "paperplane", title: "Telegram", on: store.notify?.telegram, lines: lines(m.backup, "telegram", general: store.notify?.telegram == true)) {
                Text(store.notify?.telegram == true ? "A bot of your own writes to you in Telegram."
                     : "Needs a bot of your own in Telegram. Turning it on walks you through that.")
                    .foregroundStyle(.secondary)
            } buttons: {
                if store.notify?.telegram == true {
                    backupTest
                    Button("Change…") { openSheet("telegram") }
                }
                backupSwitch("telegram", on: store.notify?.telegram == true)
            }
            if let n = store.notify {
                Text(n.hasBackup ? "ntfy and Telegram: one at a time, so turning one on turns the other off. A switch asks for an administrator."
                     : (apps.isEmpty ? "No backup is on. When no phone shows a notification, nobody is told."
                        : "No backup is on. When the iPhone does not show the app's notification, nobody else is told.")
                        + " A switch asks for an administrator.")
                    .font(.caption).foregroundStyle(!n.hasBackup && phoneTrouble ? Color.orange : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.leading, RouteStep<EmptyView, EmptyView>.inset)
            }
            Divider()
            HStack(spacing: 10) {
                Button("Test phone and backup") { Task { await m.testRemote(store, nil) } }
                    .disabled(m.busy.contains("phone") || m.busy.contains("backup") || (phones.isEmpty && apps.isEmpty && store.notify?.hasBackup != true))
                Text("A test sends a fixed text and approves nothing. One per half minute for each way.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .sheet(isPresented: $m.settingUp) { BackupSheet(m: m).environmentObject(store) }
        .task { await store.readNotify() }
    }

    // One test tells every phone, the app's and the site's: the broker has one test for them.
    private var phoneTest: some View {
        Button(m.busy.contains("phone") ? "Waiting…" : "Test") { Task { await m.testRemote(store, "phone") } }
            .disabled(m.busy.contains("phone"))
            .help("Sends a fixed test text to every phone. One with the approval site has 15 seconds to say it showed it")
    }

    private var backupTest: some View {
        Button("Test") { Task { await m.testRemote(store, "backup") } }.disabled(m.busy.contains("backup"))
    }

    // Shows what the broker has, not what was clicked: it moves once the change is made.
    private func backupSwitch(_ way: String, on: Bool) -> some View {
        Toggle(way == "ntfy" ? "ntfy" : "Telegram", isOn: Binding(get: { on }, set: { want in
            Task { await m.switchBackup(store, way, on: want) }
        }))
        .toggleStyle(.switch).labelsHidden().controlSize(.small)
        .disabled(store.notify == nil || m.working)
        .help(on ? "Turn it off. Asks for an administrator" : "Turn it on. Asks for an administrator")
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

    private var macState: String {
        if approver {
            return "A request of another Mac of yours opens its Touch ID window here while you use this Mac. The phone is told as well."
        }
        guard touchID else {
            return "Touch ID is off, so nothing asks here: the phone is told at once. The switch is under Approve with Touch ID."
        }
        return approveOnText(store.approveOn)
    }

    // When the phone hears of a request, which the choice above decides.
    private var phoneWhen: String {
        if approver || !touchID { return "at once" }
        switch store.approveOn {
        case .auto: return "at once when you are away; else if the request still waits after 30 seconds"
        case .mac: return "if the request still waits after 30 seconds"
        case .phone: return "at once"
        }
    }

    private var appTitle: String {
        switch apps.count {
        case 0: return "SecondKey app on an iPhone"
        case 1: return "SecondKey app on \(apps[0])"
        default: return "SecondKey app on \(apps.count) iPhones"
        }
    }

    private var appState: String {
        if store.notify == nil { return "Not known." }
        if apps.isEmpty {
            return "No iPhone's app is told. On an iPhone you added: open the app, its settings, and turn notifications on."
        }
        let who = apps.count > 1 ? apps.joined(separator: ", ") + ". " : ""
        return who + "Apple tells the app, and does not say whether the iPhone showed it. To turn it off: the app's settings, on the iPhone."
    }

    private func phoneState(_ p: NotifyPhone) -> String {
        let name = "On \(p.service)'s push service"
        let missed = p.missed ?? 0
        if missed > 0 {
            let n = missed == 1 ? "the last notification" : "the last \(missed) notifications"
            return "\(name). It has not said it showed \(n)" + (p.shown.map { "; the last one it showed was \(agoText($0, now: store.now))." } ?? ".")
        }
        if let s = p.shown { return "\(name). It last showed a notification \(agoText(s, now: store.now))." }
        return "\(name). Nothing was sent to it yet."
    }

    // When the backup goes out. Only a phone with the approval site says it showed a
    // notification, so only that can hold the backup back.
    private var backupWhen: String {
        if !phones.isEmpty { return "if no phone says within 15 seconds that it showed the approval site's notification" }
        if !apps.isEmpty { return "every time, with the app's notification: Apple does not say whether the iPhone showed that one" }
        return "every time: no phone is told another way"
    }

    private var ntfyState: String {
        guard let n = store.notify else { return "Not known." }
        if n.ntfy { return "The free ntfy app on the phone shows it." }
        return n.ntfyKept == true ? "Your topic is kept: turning it on needs nothing new in the ntfy app."
            : "Needs the free ntfy app on the phone, and no account."
    }
}

// What a group of ways is, and when a request gets to it.
struct WayGroup: View {
    let title: String
    let when: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(title).font(.callout.weight(.semibold))
            Text(when).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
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
    let lines: [TestLine]
    @ViewBuilder let state: State
    @ViewBuilder let buttons: Buttons

    var body: some View {
        let tint = on == false ? Color.secondary : Color.accentColor
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: icon)
                    .font(.system(size: 17, weight: .medium))
                    .foregroundStyle(tint)
                    .frame(width: 36, height: 36)
                    .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 8) {
                        Text(title).fontWeight(.semibold)
                        if let on {
                            Text(on ? "On" : "Off").font(.caption.weight(.semibold))
                                .padding(.horizontal, 7).padding(.vertical, 1)
                                .foregroundStyle(on ? Color.green : Color.secondary)
                                .background((on ? Color.green : Color.secondary).opacity(0.15), in: Capsule())
                        }
                    }
                    VStack(alignment: .leading, spacing: 4) { state }
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 12)
                HStack(spacing: 8) { buttons }.frame(minHeight: 36)
            }
            ForEach(lines) { l in
                Label { Text(l.text).fixedSize(horizontal: false, vertical: true) } icon: {
                    Image(systemName: l.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(l.ok ? Color.green : Color.orange)
                }
                .font(.callout)
                .padding(.leading, Self.inset)
            }
        }
    }
}

// Choosing the backup: ntfy, Telegram or none.
struct BackupSheet: View {
    @EnvironmentObject var store: Store
    @ObservedObject var m: NotifyModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Backup notification").font(.title3.weight(.semibold))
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
        Text("Sent when no phone says within 15 seconds that it showed the approval site's notification, and every time when no phone has the site's notifications on. "
            + "It carries the same fixed text and link, nothing of the request.")
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        Picker("Backup", selection: $m.kind) {
            Text("ntfy").tag("ntfy")
            Text("Telegram").tag("telegram")
            Text("None").tag("none")
        }
        .pickerStyle(.segmented).labelsHidden()
        switch m.kind {
        case "ntfy":
            Text("ntfy needs no account: you install the free ntfy app on the phone and subscribe to a topic name SecondKey makes up. "
                + "The name is the only secret. Whoever knows it can read these notifications, which say only that a request waits, and send false ones.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            if store.notify?.ntfy == true || store.notify?.ntfyKept == true {
                Toggle("Make a new topic name", isOn: $m.newTopic)
                Text(m.newTopic ? "The old name stops working: the ntfy app needs the new one."
                     : "The topic you had is used, and the ntfy app needs no change.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        case "telegram":
            telegram
        default:
            Text("Nothing is sent besides the phone's own notification: when the phone does not show it, nobody is told. An ntfy topic you had is kept for later.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
        }
        if let e = m.setupError {
            Label(e, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
        }
        HStack {
            Text("Asks for an administrator.").font(.caption).foregroundStyle(.secondary)
            Spacer()
            Button("Cancel") { m.settingUp = false }.keyboardShortcut(.cancelAction)
            Button(m.kind == "none" ? "Turn off" : m.kind == "telegram" ? "Turn on Telegram" : "Turn on ntfy") {
                Task { await m.setBackup(store) }
            }
            .buttonStyle(.borderedProminent).disabled(m.working).keyboardShortcut(.defaultAction)
        }
    }

    // The three things Telegram needs, in the order a person does them. The chat id is the
    // one nobody knows by heart, so the sheet asks Telegram for it.
    @ViewBuilder private var telegram: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("1. In Telegram, write /newbot to @BotFather. It makes a bot of your own and gives you its token. Paste it here:")
            SecureField("Bot token from @BotFather", text: $m.token)
            Text("2. Open your new bot in Telegram and press Start. A bot may write only to someone who wrote to it first. SecondKey need not know the bot yet.")
            Text("3. Your chat id is the number Telegram knows your chat with the bot by. SecondKey can ask Telegram for it:")
            HStack(spacing: 8) {
                TextField("Chat id, a number", text: $m.chat)
                Button(m.finding ? "Asking Telegram…" : "Find my chat id") { Task { await m.findChat(store) } }
                    .disabled(m.finding || m.token.isEmpty)
            }
            found
        }
        .font(.callout).fixedSize(horizontal: false, vertical: true)
        Text("The token goes to Telegram and into SecondKey's policy file, which only the signer's account reads. Whoever has it can read what is written to the bot and write as the bot.")
            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private var found: some View {
        if let e = m.findError {
            Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
        } else if let bot = m.bot {
            if bot.chats.isEmpty {
                Label("Nobody has written to @\(bot.username) in the last day. Open it in Telegram, press Start, then press Find my chat id again.",
                      systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                if let link = bot.link {
                    Button("Open @\(bot.username) in Telegram") { NSWorkspace.shared.open(link) }
                }
            } else if bot.chats.count == 1, let c = bot.chats.first {
                Label("Found: \(c.name.isEmpty ? String(c.id) : c.name). Check that this is you: anyone who knows the bot's name can write to it.",
                      systemImage: "checkmark.circle.fill").foregroundStyle(.green)
            } else {
                Text("Several wrote to @\(bot.username) in the last day. Anyone who knows the bot's name can. Choose yours:")
                ForEach(bot.chats.prefix(6)) { c in
                    Button {
                        m.chat = String(c.id)
                    } label: {
                        Label("\(c.name.isEmpty ? "No name" : c.name), \(String(c.id))",
                              systemImage: m.chat == String(c.id) ? "largecircle.fill.circle" : "circle")
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    @ViewBuilder private func ntfyDone(_ topic: String) -> some View {
        Label("ntfy is on.", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        Text("On the phone, unless this topic is in the ntfy app already:").font(.callout)
        VStack(alignment: .leading, spacing: 6) {
            Text("1. Install the free app \"ntfy\" from the App Store, open it and allow notifications.")
            Text("2. Tap +, and under Topic name enter this name. Copy it here and paste it on the phone:")
            HStack(spacing: 8) {
                Text(topic).font(.system(.callout, design: .monospaced)).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(topic, forType: .string)
                }
            }
            .padding(.leading, 16)
            Text("3. Leave \"Use another server\" off, and tap Subscribe.")
        }
        .font(.callout).fixedSize(horizontal: false, vertical: true)
        ForEach(m.backup) { l in
            Label { Text(l.text).fixedSize(horizontal: false, vertical: true) } icon: {
                Image(systemName: l.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(l.ok ? Color.green : Color.orange)
            }
            .font(.callout)
        }
        HStack {
            Spacer()
            Button("Send a test") { Task { await m.testRemote(store, "backup") } }.disabled(m.busy.contains("backup"))
            Button("Done") { m.settingUp = false; m.topic = nil }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
        }
    }
}
