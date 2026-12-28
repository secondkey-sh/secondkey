import AppKit
import ServiceManagement
import SwiftUI

// PROBE builds the views without the app, to draw them offscreen in a check.
#if !PROBE
@main
#endif
struct SecondKeyApp: App {
    @StateObject private var store = Store()

    init() {
        DispatchQueue.main.async { TouchIDTrial.openIfAsked() }
    }

    var body: some Scene {
        MenuBarExtra {
            MenuPanel().environmentObject(store)
        } label: {
            MenuLabel().environmentObject(store)
        }
        .menuBarExtraStyle(.window)

        Window("SecondKey", id: "main") {
            MainWindow().environmentObject(store)
        }
        .defaultSize(width: 980, height: 640)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Add Servers…") { store.addServers() }.keyboardShortcut("n")
                Button("Add GitHub or GitLab…") { store.addGitHost() }.keyboardShortcut("n", modifiers: [.command, .shift])
                Button("Add AWS Account…") { store.addAWS() }
                Button("Add Azure Sign-In…") { store.addAzure() }
                Button("Add DigitalOcean Token…") { store.addDigitalOcean() }
                Button("Add Signing Key…") { store.addSign() }
                Divider()
                Button("Lock All") { Task { await store.lockAll() } }.keyboardShortcut("l")
                    .disabled(store.unlockedKeys.isEmpty && store.pendingKeys.isEmpty)
            }
            // Settings… in the app's menu opens General, as Command-comma does everywhere.
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { store.selection = Pane.settings }.keyboardShortcut(",", modifiers: .command)
            }
            CommandGroup(after: .textEditing) {
                Button("Find") { Search.focus() }.keyboardShortcut("f")
            }
            CommandMenu("Go") {
                ForEach(Array(Search.pages.enumerated()), id: \.element.pane) { i, p in
                    if i < 9 {
                        Button(p.title) { store.selection = p.pane }.keyboardShortcut(KeyEquivalent(Character("\(i + 1)")))
                    } else if p.pane != Pane.settings {
                        Button(p.title) { store.selection = p.pane }
                    }
                }
                Divider()
                Button("Refresh") { Task { await store.refreshAll() } }.keyboardShortcut("r")
            }
        }
    }
}

// The icon says at a glance whether anything can use a key right now.
struct MenuLabel: View {
    @EnvironmentObject var store: Store
    // The label is drawn from the start, so a notification's tap can open the window through it.
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Group {
            // No answer twice in a row: what was last read, an unlock among it, is not known to
            // hold any more, as when the service has stopped.
            if store.problem != nil && (store.keys.isEmpty || store.failedReads >= 2) {
                Image(systemName: "exclamationmark.lock")
            } else if store.staysUnlocked {
                // A key that stays unlocked until it is locked: marked, so it is not forgotten.
                Image(systemName: "lock.open.trianglebadge.exclamationmark.fill")
            } else if !store.unlockedKeys.isEmpty {
                Image(systemName: "lock.open.fill")
            } else if !store.pendingKeys.isEmpty {
                Image(systemName: "lock.badge.clock")
            } else {
                Image(systemName: "lock.fill")
            }
        }
        .accessibilityLabel(store.menuSummary.isEmpty ? "SecondKey" : "SecondKey, \(store.menuSummary)")
        .onAppear { if store.openMain == nil { store.openMain = { showMainWindow(openWindow) } } }
    }
}

func showMainWindow(_ openWindow: OpenWindowAction) {
    NSApp.setActivationPolicy(.regular)
    openWindow(id: "main")
    NSApp.activate(ignoringOtherApps: true)
}

struct MenuPanel: View {
    @EnvironmentObject var store: Store
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("SecondKey").font(.headline)
                Spacer()
                Text(store.menuSummary).font(.caption).foregroundStyle(.secondary)
            }
            if let p = store.problem {
                Callout(systemImage: "exclamationmark.triangle.fill", tint: .orange, text: p).font(.callout)
            }
            if let w = store.notifyWarning, store.problem == nil {
                NoticeCard(notice: w, button: "Notification Settings…") {
                    store.selection = Pane.notifications
                    showMainWindow(openWindow)
                }
            }
            if store.loaded && store.keys.isEmpty && store.problem == nil {
                Text(store.touchID?.approver == true ? "No keys on this Mac. It approves requests from other Macs with Touch ID."
                     : "No keys yet. Open SecondKey to add one.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            // Only what can be used now, or waits for the phone. Unlocking is not done in the
            // menu: the program that will use the key asks for it (an AI agent through MCP, a
            // terminal window that Connect opens), so the unlock is tied to that program. The
            // window has Unlock…, for every program, behind a sheet that says so.
            if store.loaded && !store.keys.isEmpty && store.unlocks.isEmpty && store.waitingRequests.isEmpty {
                Text("Nothing is unlocked.").font(.callout).foregroundStyle(.secondary)
            }
            // Each on a card of its own, as the modules of Control Center are.
            VStack(spacing: 6) {
                // By place, not by the unlock's id: an older service gives none, and two rows
                // with one id are drawn wrong.
                ForEach(Array(store.unlocks.enumerated()), id: \.offset) { _, item in
                    MenuUnlockRow(key: item.key, unlock: item.unlock) {
                        store.selection = item.key.name
                        showMainWindow(openWindow)
                    }
                    .menuCard(tint: .orange)
                }
                ForEach(store.waitingRequests, id: \.request.id) { item in
                    MenuWaitingRow(key: item.key, request: item.request) {
                        store.selection = item.key.name
                        showMainWindow(openWindow)
                    }
                    .menuCard()
                }
                ForEach(store.others) { MenuOtherRow(request: $0).menuCard() }
                // A new key can do nothing until it is confirmed: its page leads you through that.
                ForEach(store.unconfirmedKeys, id: \.name) { k in
                    MenuConfirmRow(key: k) {
                        store.selection = k.name
                        showMainWindow(openWindow)
                    }
                    .menuCard()
                }
            }
            if store.touchID?.allowed == true {
                HStack {
                    Text("Approve first on")
                    Spacer()
                    Picker("Approve first on", selection: Binding(get: { store.approveOn }, set: { store.setApproveOn($0) })) {
                        ForEach(ApproveOn.allCases) { Text($0.title).tag($0) }
                    }
                    .labelsHidden().fixedSize()
                }
                .font(.callout)
                .help(approveOnText(store.approveOn))
            }
            HStack(spacing: 8) {
                Button { Task { await store.lockAll() } } label: { Label("Lock All", systemImage: "lock.fill").frame(maxWidth: .infinity) }
                    .disabled(store.unlockedKeys.isEmpty && store.pendingKeys.isEmpty)
                Button { showMainWindow(openWindow) } label: { Text("Open SecondKey").frame(maxWidth: .infinity) }
                    .keyboardShortcut("o")
            }
            .controlSize(.large)
            HStack {
                if store.site != nil {
                    Button { store.openSite() } label: { Label("Approval Site", systemImage: "arrow.up.right.square") }
                }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }.keyboardShortcut("q")
            }
            .buttonStyle(.borderless).font(.caption).foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(width: 330)
        .task { await store.refresh() }
        .onAppear { store.openMain = { showMainWindow(openWindow) } }
    }

}

extension View {
    // A row of the menu on a card of its own; orange for what is unlocked.
    func menuCard(tint: Color? = nil) -> some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        return padding(.horizontal, 10).padding(.vertical, 8)
            .background(tint.map { $0.opacity(0.1) } ?? Look.fill, in: shape)
    }
}

extension Store {
    // The menu's line beside its title.
    var menuSummary: String {
        let u = unlockedKeys.count, p = pendingKeys.count
        if u > 0 { return u == 1 ? "1 key unlocked" : "\(u) keys unlocked" }
        if p > 0 { return "Waiting for approval" }
        return keys.isEmpty ? "" : "All locked"
    }

    // A service installed on this Mac is stopped: the sidebar marks Services.
    var servicesDown: Bool { services.contains { $0.installed && !$0.running } }

    // Refresh in the Go menu: everything the window shows, read again now.
    func refreshAll() async {
        await refresh()
        await readNotify()
        await readServices()
    }
}

// One unlock in the menu: the key, the program it is for, the time left, and Lock.
struct MenuUnlockRow: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let unlock: AgentUnlock
    let open: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: "lock.open.fill").foregroundStyle(.orange).frame(width: 18).accessibilityLabel("Unlocked")
            VStack(alignment: .leading, spacing: 1) {
                Button(action: open) { Text(key.name).fontWeight(.medium) }.buttonStyle(.plain)
                Text(unlock.who).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    .help(unlock.who)
                // A git key opens its git host, by name; "all its servers" would say nothing.
                Text("\(leftWords(key, store.secondsLeft(unlock))) · \(key.isCloud ? key.cloudWords : key.isSign ? key.signWords(unlock.only) : key.isGit ? key.hostNames.joined(separator: ", ") : serversText(unlock.only))")
                    .font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1)
                // Why Lock did not work is said here: the key's page is not open while the menu is.
                // Once for a key: under its first unlock, unless a waiting row below says it.
                if let n = store.notes[key.name], n.kind == .problem, key.allWaiting.isEmpty, key.allUnlocks.first?.grant == unlock.grant {
                    Text(n.text).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer()
            Button("Lock") { Task { await store.lock(key: key.name, id: unlock.grant, wasPending: false) } }
                .help("Locks the key for this program only.")
        }
        .disabled(store.busy.contains(key.name))
    }
}

// A request in the menu that waits for the phone, with Withdraw.
struct MenuWaitingRow: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let request: AgentPending
    let open: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: "lock.badge.clock").foregroundStyle(.blue).frame(width: 18).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Button(action: open) { Text(key.name).fontWeight(.medium) }.buttonStyle(.plain)
                Text(request.who).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    .help(request.who)
                // Why Touch ID or Withdraw did not work is said here: the key's page, where
                // such a note also shows, is not open while the menu is.
                if let n = store.notes[key.name], n.kind == .problem {
                    Text(n.text).font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                } else {
                    Text(Words.waiting).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if store.touchIDCan(key) {
                Button { Task { await store.openTouchID(key: key.name, id: request.id) } } label: {
                    Image(systemName: "touchid")
                }
                .help("Approve with Touch ID").accessibilityLabel("Approve with Touch ID")
            }
            Button("Withdraw") { Task { await store.lock(key: key.name, id: request.id, wasPending: true) } }
        }
        .disabled(store.busy.contains(key.name))
    }
}

// A request of another Mac that waits, which Touch ID here may approve.
struct MenuOtherRow: View {
    @EnvironmentObject var store: Store
    let request: AgentOther

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: "lock.badge.clock").foregroundStyle(.blue).frame(width: 18).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text("\(request.key) on \(request.mac)").fontWeight(.medium)
                if request.anyProgram == true {
                    Text("For any program on that Mac").font(.caption).foregroundStyle(.orange)
                } else if let p = request.program, !p.isEmpty {
                    Text(p).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(p)
                }
                Text(request.ready ? Words.waiting : Words.passkeyFirst)
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if request.ready && store.touchID?.forOthers == true {
                Button { Task { await store.openTouchID(key: request.key, id: request.id) } } label: {
                    Image(systemName: "touchid")
                }
                .help("Approve with Touch ID").accessibilityLabel("Approve with Touch ID")
            }
        }
    }
}

func serversText(_ only: [String]?) -> String {
    guard let o = only, !o.isEmpty else { return "all servers" }
    return o.joined(separator: ", ")
}

struct KeyIcon: View {
    let key: AgentKey

    // A key's state as a picture and a colour, the same wherever a key is drawn.
    // Each state has a shape of its own, so it reads without the colour; word is what a
    // screen reader says for it.
    static func look(_ key: AgentKey) -> (symbol: String, tint: Color, word: String) {
        if key.isUnlocked { return ("lock.open.fill", .orange, "Unlocked") }
        if key.isPending { return ("lock.badge.clock", .blue, Words.waiting) }
        if key.status == "mismatch" { return ("exclamationmark.lock", .orange, "Key mismatch") }
        if key.status == "missing" { return ("key", .secondary, "Not created yet") }
        if key.status == "unconfirmed" { return ("key", .secondary, "Not confirmed yet") }
        return ("lock.fill", .secondary, "Locked")
    }

    var body: some View {
        let l = Self.look(key)
        Image(systemName: l.symbol).foregroundStyle(l.tint).frame(width: 18).accessibilityLabel(l.word)
    }
}

// A picture on a soft square of its own colour, as the lists of System Settings have them.
struct IconTile: View {
    let systemName: String
    var tint: Color = .accentColor
    var size: CGFloat = 30

    var body: some View {
        Image(systemName: systemName)
            .font(.system(size: size * 0.47, weight: .medium))
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(tint.opacity(tint == .secondary ? 0.14 : 0.15), in: RoundedRectangle(cornerRadius: size * 0.26, style: .continuous))
            // A picture beside the words that say the same.
            .accessibilityHidden(true)
    }
}

// A key's state on a tile, for a row of a list or the top of its page.
struct KeyTile: View {
    let key: AgentKey
    var size: CGFloat = 30

    var body: some View {
        let l = KeyIcon.look(key)
        IconTile(systemName: l.symbol, tint: l.tint, size: size)
            .accessibilityHidden(false).accessibilityLabel(l.word)
    }
}

// What things are called, the same on every page.
enum Words {
    static let waiting = "Waiting for approval"
    // Locks one key for every program that holds it. One unlock is locked with "Lock"; every
    // key with "Lock All".
    static let lockKey = "Lock Key"
    static let lockKeyHelp = "Locks this key for every program and withdraws its waiting requests"
    // The state of a key that stays unlocked until it is locked; the setting is named in
    // KeyTimes ("Until locked, up to 7 days").
    static let stays = "Stays unlocked"
    // A waiting request that Touch ID cannot take yet: a key kept only with passkeys gets Touch
    // ID's copy at its next approval with a passkey, on the phone or on this Mac.
    static let passkeyFirst = "Approve with a passkey once. After that, Touch ID can approve this key."
}

// The time an unlock has left, in words: "1:59:30 left", or "Stays unlocked" for one that
// stays until it is locked.
func leftWords(_ k: AgentKey, _ left: Int) -> String {
    k.staysUntilLocked(left) ? Words.stays : "\(formatLeft(left)) left"
}

// Until when an unlock that stays does so at most: "until Thu 1:17 PM at most".
func staysUntil(_ now: Date, _ left: Int) -> String { "until \(locksAt(now, left)) at most" }

// When an unlock ends by its time: "14:05", or with its day when that is not today.
func locksAt(_ now: Date, _ left: Int) -> String {
    let end = now.addingTimeInterval(Double(max(left, 0)))
    return Calendar.current.isDate(end, inSameDayAs: now)
        ? end.formatted(date: .omitted, time: .shortened)
        : end.formatted(.dateTime.weekday(.abbreviated).hour().minute())
}

// A key's state in words. left is the time its first unlock has; with detail, a single unlock
// also names its servers and its program.
func stateWords(_ k: AgentKey, left: Int, detail: Bool = true) -> String {
    let unlocks = k.allUnlocks
    if unlocks.count > 1 {
        return "Unlocked for \(unlocks.count) programs" + (k.isPending ? " · request waiting" : "")
    }
    if let u = unlocks.first {
        let base = k.staysUntilLocked(left) ? Words.stays : "Unlocked · \(formatLeft(left)) left"
        return detail ? "\(base) · \(k.isSign ? k.signWords(u.only) : serversText(u.only)) · \(u.who)" : base
    }
    if k.isPending { return Words.waiting }
    switch k.status {
    case "missing": return "Not created yet"
    case "mismatch": return "Key mismatch"
    case "unconfirmed": return "Not confirmed yet"
    case nil, "": return "Locked (status unavailable)"
    default: return "Locked"
    }
}

@MainActor
func stateText(_ k: AgentKey, _ store: Store) -> String {
    stateWords(k, left: store.secondsLeft(k))
}

// The top of every page: its name, as the sidebar has it, a line on what it shows, its actions.
struct PageHeader<Actions: View>: View {
    let title: String
    var about: String?
    @ViewBuilder var actions: Actions

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title).font(.system(size: 26, weight: .bold))
                Spacer()
                actions
            }
            if let about {
                Text(about).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: 700, alignment: .leading)
            }
        }
    }
}

extension PageHeader where Actions == EmptyView {
    init(title: String, about: String? = nil) {
        self.init(title: title, about: about) { EmptyView() }
    }
}

// One server, drawn the same on every page: its name and address, what the page adds, Connect.
struct ServerLine<Extra: View>: View {
    let name: String
    let address: String
    @ViewBuilder var extra: Extra

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            Text(name).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
            Text(address).font(.system(.callout, design: .monospaced)).foregroundStyle(.secondary)
                .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            Spacer(minLength: 8)
            extra
        }
    }
}

func serverAddress(_ address: String?, _ port: Int?) -> String {
    guard let a = address, !a.isEmpty else { return "" }
    // What an account at a cloud has for an address in the policy: it says nothing a person needs.
    if port == 443, let c = CloudKind.all.first(where: { $0.address == a }) { return c.word }
    if let p = port, p != 0, p != 22 { return "\(a):\(p)" }
    return a
}

// A list in a box with lines between its rows, as on the Keys and Servers pages.
struct RowList<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 0) { content }.card()
    }
}

// A row that opens a page: with a click anywhere on it, and with Space once Tab has reached it,
// which it does as for a button, with "Keyboard navigation" on in System Settings. Not with
// Return: from a button in the row that key comes up to the row, and would open the page for
// somebody who meant the button. For VoiceOver it is the row's own action, by name. A row that
// opens nothing takes none of it.
struct RowOpens: ViewModifier {
    let name: String
    var on = true
    let open: () -> Void

    func body(content: Content) -> some View {
        if on {
            content
                .contentShape(Rectangle())
                .onTapGesture(perform: open)
                .focusable(interactions: .activate)
                .onKeyPress(.space) { open(); return .handled }
                .accessibilityAction(named: Text(name), open)
        } else {
            content
        }
    }
}

extension View {
    func opens(_ name: String, on: Bool = true, _ open: @escaping () -> Void) -> some View {
        modifier(RowOpens(name: name, on: on, open: open))
    }
}

struct SidebarRow: View {
    @EnvironmentObject var store: Store
    let title: String
    let icon: String
    let pane: String
    var badge: Int?
    // The number is of things that wait for the person, not a count of what there is.
    var alert = false

    // A key's page keeps its list lit: the one it was opened from, or the page of its kind.
    // A server's page keeps Servers lit.
    private var lit: Bool {
        if store.selection == pane { return true }
        if Pane.serverName(store.selection) != nil { return pane == Pane.servers }
        guard let k = store.keys.first(where: { $0.name == store.selection }) else { return false }
        return pane == store.home(of: k)
    }

    // The row as a screen reader says it: a number that waits is said to wait, and the dot
    // that only has a colour gets words.
    private var spoken: String {
        if alert { return badge.map { "\(title), \($0) waiting" } ?? "\(title), needs attention" }
        return badge.map { "\(title), \($0)" } ?? title
    }

    var body: some View {
        Button { store.selection = pane } label: {
            SidebarLabel(title: title, icon: icon, lit: lit, badge: badge, alert: alert)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(spoken)
        .accessibilityAddTraits(lit ? .isSelected : [])
        .listRowInsets(EdgeInsets(top: 1, leading: 4, bottom: 1, trailing: 4))
    }
}

// How a row of the sidebar looks, for a page and for a part of Settings alike.
struct SidebarLabel: View {
    let title: String
    let icon: String
    let lit: Bool
    var badge: Int?
    var alert = false

#if PROBE
    // DRAWING TOOL ONLY (-D PROBE, .claude/skills/app-ui): a picture drawn offscreen does not
    // blend the sidebar's glass, which leaves these words nearly black on dark there. The app's
    // window shows them bright; a picture is given that as fixed colours. No build of the app
    // has these lines.
    @Environment(\.colorScheme) private var scheme
    private var words: Color { scheme == .dark ? Color.white.opacity(0.88) : Color.primary }
    private var count: Color { scheme == .dark ? Color.white.opacity(0.5) : Color.secondary }
#else
    private var words: Color { .primary }
    private var count: Color { .secondary }
#endif

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: icon).frame(width: 18).foregroundStyle(lit ? Color.white : Color.accentColor)
            Text(title).lineLimit(1).fixedSize().layoutPriority(1)
            Spacer(minLength: 4)
            if let badge, alert {
                Text("\(badge)").font(.caption2.weight(.bold)).foregroundStyle(lit ? Color.accentColor : Color.white)
                    .padding(.horizontal, 6).padding(.vertical, 1)
                    .background(Capsule().fill(lit ? Color.white : Color(nsColor: .systemOrange)))
            } else if let badge {
                Text("\(badge)").font(.caption).foregroundStyle(lit ? Color.white.opacity(0.8) : count)
            } else if alert {
                Circle().fill(lit ? Color.white : Color(nsColor: .systemOrange)).frame(width: 7, height: 7)
            }
        }
        .padding(.horizontal, 9).padding(.vertical, 6)
        .foregroundStyle(lit ? Color.white : words)
        .background(lit ? Color.accentColor : .clear, in: RoundedRectangle(cornerRadius: Look.inner, style: .continuous))
        .contentShape(Rectangle())
    }
}

// The window: a key's details and its unlocks, the passkeys this Mac accepts, and the agent.
struct MainWindow: View {
    @EnvironmentObject var store: Store

    var body: some View {
        NavigationSplitView {
            // The rows are drawn here rather than left to the list's selection: a click on Keys
            // while a key's page is open must go back to the list, and Keys must stay lit there.
            List {
                // What is left to set up, on top while there is something.
                if store.setupShown {
                    Section {
                        SidebarRow(title: "Setup", icon: "checklist", pane: Pane.setup,
                                   badge: store.setupLeft > 0 ? store.setupLeft : nil, alert: store.setupLeft > 0)
                    }
                }
                // One row for each kind of thing a key opens, the same kinds as the Add menu.
                Section("Access") {
                    SidebarRow(title: "Servers", icon: "server.rack", pane: Pane.servers,
                               badge: Set(store.serverKeys.flatMap { ($0.hosts ?? []).map(\.name) }).count)
                    SidebarRow(title: "Git", icon: "arrow.triangle.branch", pane: Pane.git, badge: store.gitKeys.count)
                    SidebarRow(title: "Cloud", icon: "cloud", pane: Pane.cloud, badge: store.cloudKeys.count)
                    SidebarRow(title: "Signing", icon: "signature", pane: Pane.signing, badge: store.signKeys.count)
                }
                // Every key, whatever it is for, and the picture of them all.
                Section("Overview") {
                    SidebarRow(title: "Keys", icon: "key", pane: Pane.keys, badge: store.keys.count)
                    SidebarRow(title: "Map", icon: "point.3.connected.trianglepath.dotted", pane: Pane.map)
                }
                if !store.macs.isEmpty {
                    Section("Other Macs") {
                        ForEach(store.macs) { m in
                            let waits = store.others.filter { $0.mac == m.name }.count
                            SidebarRow(title: m.shown, icon: "touchid", pane: Pane.otherMac(m.name), badge: waits > 0 ? waits : nil,
                                       alert: waits > 0)
                        }
                    }
                }
                Section("This Mac") {
                    SidebarRow(title: "Approvers", icon: "person.badge.key", pane: Pane.passkeys, badge: store.accepts.count)
                    SidebarRow(title: "Activity", icon: "clock.arrow.circlepath", pane: Pane.activity)
                    // No page of settings behind another list: its two parts are rows here.
                    SidebarRow(title: "Notifications", icon: "bell.badge", pane: Pane.notifications, alert: store.notifyWarning != nil)
                    SidebarRow(title: "Services", icon: "gearshape.2", pane: Pane.mac, alert: store.servicesDown)
                    SidebarRow(title: "General", icon: "gearshape", pane: Pane.settings)
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 170, ideal: 190)
        } detail: {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if let p = store.problem {
                        Label(p, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    // Something typed in the search field: what it finds, in place of the page.
                    // On the Servers page it narrows the list there, which shows the rest too.
                    if !store.query.trimmingCharacters(in: .whitespaces).isEmpty && store.selection != Pane.servers {
                        SearchResults()
                    } else {
                    switch store.selection {
                    case Pane.setup: SetupPane()
                    case Pane.passkeys: ApproversPane()
                    case Pane.activity: ActivityPane()
                    case Pane.mac: AgentPane()
                    case Pane.map: MapPane()
                    case Pane.settings: SettingsPane(notifications: false)
                    case Pane.notifications: SettingsPane(notifications: true)
                    case Pane.keys: KeysPane()
                    case Pane.servers: ServersPane()
                    case Pane.git: GitPane()
                    case Pane.cloud: CloudPane()
                    case Pane.signing: SigningPane()
                    case let name?:
                        if let m = store.selectedMac {
                            OtherMacPane(mac: m).id(m.name)
                        } else if let srv = Pane.serverName(name) {
                            Button { store.selection = Pane.servers } label: { Label("Servers", systemImage: "chevron.left") }
                                .buttonStyle(.link)
                            ServerPane(server: srv).id(srv)
                        } else if let k = store.keys.first(where: { $0.name == name }) {
                            let home = store.home(of: k)
                            Button { store.selection = home } label: {
                                Label(Pane.title(home), systemImage: "chevron.left")
                            }
                            .buttonStyle(.link)
                            KeyPane(key: k).id(k.name)
                        }
                    default: EmptyView()
                    }
                    }
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .searchable(text: $store.query, placement: .toolbar, prompt: "Search")
        .onSubmit(of: .search) {
            // Return opens the first thing found.
            if let first = Search.hits(store.query, keys: store.keys, macs: store.macs).first { store.selection = first.pane }
        }
        .toolbar {
            ToolbarItemGroup {
                // One way in for everything that can be added. A key is not on the list: it is
                // made with its first server or git host.
                Menu {
                    Button { store.addServers() } label: { Label("Servers…", systemImage: "server.rack") }
                    Button { store.addGitHost() } label: { Label("GitHub or GitLab…", systemImage: "arrow.triangle.branch") }
                    Button { store.addAWS() } label: { Label("AWS Account…", systemImage: "cloud") }
                    Button { store.addAzure() } label: { Label("Azure Sign-In…", systemImage: "cloud") }
                    Button { store.addDigitalOcean() } label: { Label("DigitalOcean Token…", systemImage: "cloud") }
                    Button { store.addSign() } label: { Label("Signing Key…", systemImage: "signature") }
                    Divider()
                    Button { store.showAddPasskey = true } label: { Label("Passkey…", systemImage: "person.badge.key") }
                    Button { store.showAddPhone = true } label: { Label("iPhone with Face ID…", systemImage: "faceid") }
                } label: { Label("Add", systemImage: "plus") }
                    .labelStyle(.titleAndIcon)
                    .help("Add servers, a git host, a cloud account, a signing key, a passkey or an iPhone")
                Button { Task { await store.lockAll() } } label: { Label("Lock All", systemImage: "lock.fill") }
                    .labelStyle(.titleAndIcon)
                    .help("Locks every key and withdraws waiting requests")
                    .disabled(store.unlockedKeys.isEmpty && store.pendingKeys.isEmpty)
            }
        }
        .sheet(isPresented: $store.showAdd) { AddServersSheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddAWS) { AddAWSSheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddAzure) { AddAzureSheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddDigitalOcean) { AddDigitalOceanSheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddSign) { AddSignSheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddPasskey) { AddPasskeySheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddPhone) { AddPhoneSheet().environmentObject(store) }
        .sheet(isPresented: Binding(get: { store.unlockAsk != nil }, set: { if !$0 { store.unlockAsk = nil } })) {
            if let k = store.keys.first(where: { $0.name == store.unlockAsk }) {
                UnlockSheet(key: k).environmentObject(store)
            } else {
                // The key went while the sheet was up: close, or it would stay, empty, with no button.
                Color.clear.frame(width: 1, height: 1).onAppear { store.unlockAsk = nil }
            }
        }
        .onDisappear { NSApp.setActivationPolicy(.accessory) }
    }
}

struct KeyPane: View {
    @EnvironmentObject var store: Store
    let key: AgentKey

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            header
            KeyNote(key: key.name)

            if key.isUnlocked { UnlocksPanel(key: key) }
            if key.isPending {
                Panel(title: "Waiting requests") {
                    Text(store.touchIDCan(key)
                         ? "Approve here with Touch ID, or on the approval site."
                         : store.touchID?.allowed == true
                         ? Words.passkeyFirst
                         : "Approve on the approval site.")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    ForEach(key.allWaiting) { w in
                        HStack {
                            Text(w.who).lineLimit(1).truncationMode(.middle).help(w.who)
                            Spacer()
                            if store.touchIDCan(key) {
                                Button { Task { await store.openTouchID(key: key.name, id: w.id) } } label: {
                                    Label("Touch ID", systemImage: "touchid")
                                }
                                .controlSize(.small)
                            }
                            Button("Withdraw") { Task { await store.lock(key: key.name, id: w.id, wasPending: true) } }
                                .controlSize(.small)
                        }
                    }
                }
            }
            if key.isUnlocked || key.isPending {
                EmptyView()
            } else if key.openOnly == true && (key.status == "ready" || key.status == nil) {
                EmptyView()
            } else if key.status == "ready" || key.status == nil {
                let words = KeyPane.lockedWords(key, touchIDOn: store.touchID?.allowed == true)
                if !words.isEmpty { Explain(words) }
            } else if key.status == "unconfirmed" {
                Panel(title: ConfirmGuide.title(key.name)) { ConfirmGuide(name: key.name, showsTitle: false) }
            } else if key.status == "mismatch" {
                Panel(title: "Key mismatch") {
                    Text("The key \(key.name) on this Mac does not match the one on record, so it cannot be unlocked. "
                        + "Use Rotate to create a new key, then confirm it with a passkey and install it on its servers.")
                        .fixedSize(horizontal: false, vertical: true)
                    Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                        GridRow {
                            Text("This Mac").foregroundStyle(.secondary)
                            Text(key.fingerprint ?? "unknown").font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        }
                        GridRow {
                            Text("On record").foregroundStyle(.secondary)
                            Text(key.brokerFingerprint ?? "No key with this name").font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                }
            } else if key.status == "missing" {
                Panel(title: "New key") {
                    Text("This key has not been created on this Mac yet. It is created in the Secure Enclave, where it cannot be copied. "
                        + "It is then confirmed with a passkey.")
                        .fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        Button { Task { await store.createKey(key.name) } } label: {
                            Label("Create Key", systemImage: "cpu")
                        }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                    }
                }
            }

            if key.isAzure {
                AzureTenantPanel(key: key)
            } else if key.isDigitalOcean {
                DigitalOceanTeamPanel(key: key)
            } else if let c = key.cloud {
                Panel(title: "AWS account") {
                    ServerLine(name: c.account, address: c.isStored ? (c.role ?? c.identity ?? "") : "No access key stored") { EmptyView() }
                    Text(c.isStored
                         ? "Use it with aws --profile \(key.name). " + Caveat.aws
                         : "No access key stored yet. In Terminal: secondkey aws add \(key.name)")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Divider()
                    KeySettingsLines(key: key)
                }
            } else if key.isSign {
                SignPanel(key: key)
            } else {
            Panel(title: key.isGit ? "Git hosts" : "Servers") {
                ForEach(Array((key.hosts ?? []).enumerated()), id: \.element) { i, h in
                    if i > 0 { Divider() }
                    // Where the key's users differ by server, each server says who it is for.
                    let who = key.usersDiffer ? key.usersOn(h.name).joined(separator: ",") + "@" : ""
                    ServerLine(name: h.name, address: who + serverAddress(h.address, h.port)) {
                        if let acc = key.accounts?[h.name] {
                            Text("account \(acc)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                .help("The account \(h.name) reported for this key")
                        }
                        if key.status == "ready" { ConnectButton(key: key, servers: [h.name]).controlSize(.small) }
                        if key.added?.contains(h.name) == true {
                            Text("added on the approval site").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                .help("Added on the approval site. Remove it there.")
                        }
                        if ServerRowMenu.offered(key, h.name, keys: store.keys) { ServerRowMenu(key: key, server: h.name) }
                        if !key.isGit { Image(systemName: "chevron.right").foregroundStyle(.tertiary).accessibilityHidden(true) }
                    }
                    // A git host has nothing of its own to show: nobody logs in there.
                    .opens("Open server \(h.name)", on: !key.isGit) { store.selection = Pane.server(h.name) }
                    .accessibilityAddTraits(key.isGit ? [] : .isButton)
                }
                // How taking a server out, or moving it, went: here, under the row it was started from.
                if let out = store.outputs[key.name], out.kind == .server { OutputBox(key: key.name, out: out) }
                if key.isGit {
                    Text("Covers git push and pull for every repository the account can reach. Each unlock is for the program that requested it.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Divider()
                HStack(alignment: .top, spacing: 16) {
                    KeySettingsLines(key: key)
                    Spacer()
                    if key.status != "missing" && key.status != "mismatch" && !key.isGit {
                        Button { store.addServers(to: key.name) } label: { Label("Add Servers…", systemImage: "plus") }
                            .controlSize(.small)
                            .help("Add servers to this key, from your ssh config or by hand")
                    }
                }
            }
            }

            ManageKey(key: key)
        }
        .disabled(store.busy.contains(key.name))
    }

    // A locked key: which approver cannot take it yet, or nothing. How a program requests an
    // unlock is under Details.
    static func lockedWords(_ key: AgentKey, touchIDOn: Bool) -> String {
        var lines: [String] = []
        if touchIDOn && key.touchId == "next" { lines.append("Touch ID can approve this key after its next approval with a passkey.") }
        if let phones = key.phonesNext, !phones.isEmpty {
            lines.append("\(phones.joined(separator: ", ")) can approve this key after its next approval with a passkey.")
        }
        return lines.joined(separator: " ")
    }

    // How a program requests an unlock of the key, by what the key is for.
    static func askWords(_ key: AgentKey) -> String {
        "AI agents request an unlock through MCP. " + (key.isAzure
            ? "In Terminal: secondkey unlock \(key.name), or secondkey az, which requests one itself."
            : key.isDigitalOcean
            ? "In Terminal: secondkey unlock \(key.name), or secondkey doctl, which requests one itself."
            : key.isCloud
            ? "In Terminal: secondkey unlock \(key.name), or aws, which requests one itself."
            : key.isSign
            ? "Sign Files… opens Terminal, where secondkey sign file \(key.name) FILE requests one too."
            : key.isGit
            ? "In Terminal: secondkey unlock \(key.name). git push and pull then work in that window."
            : "Connect requests one for the Terminal window it opens.")
    }

    // Name and state on the left, the one action that fits the state on the right.
    private var header: some View {
        HStack(alignment: .center, spacing: 12) {
            KeyTile(key: key, size: 46)
            VStack(alignment: .leading, spacing: 2) {
                Text(key.name).font(.system(size: 26, weight: .bold))
                // The unlocks have boxes of their own just below: here, only that it is unlocked.
                Text(stateWords(key, left: store.secondsLeft(key), detail: false)).foregroundStyle(.secondary).monospacedDigit()
            }
            Spacer()
            // Connect whenever the key can be used: its window asks for an unlock of its own.
            if key.status == "ready" && key.isSign { SignFilesButton(key: key, prominent: true) }
            if key.status == "ready" { ConnectButton(key: key, prominent: true) }
            UnlockButton(key: key, prominent: true)
            if key.isUnlocked {
                Button { Task { await store.lock(key: key.name) } } label: { Label(Words.lockKey, systemImage: "lock.fill") }
                    .buttonStyle(.bordered).tint(.orange).controlSize(.large)
                    .help(Words.lockKeyHelp)
            }
        }
    }
}

// What is rarely needed on a key's page, below the rest: putting the key on its servers, its
// fingerprint and lines to copy, replacing and removing it.
// Whether the question before forgetting an access key is open. An object, not @State (see
// LoginItemState below).
final class ForgetState: ObservableObject {
    @Published var forget = false
}

struct ManageKey: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var ask = ForgetState()

    var body: some View {
        Group {
            if key.isAzure, key.status == "ready" {
                AzureSignInPanel(key: key)
            } else if key.isDigitalOcean, key.status == "ready" {
                DigitalOceanTokenPanel(key: key)
            } else if let c = key.cloud, key.status == "ready" {
                Panel(title: "Access key") {
                    HStack {
                        Text(c.isStored
                             ? "\(c.keyId ?? "") of \(c.identity ?? ""), region \(c.region ?? "")."
                               + (c.role == nil ? "" : " aws acts as the role, not as the user.")
                             : "No access key stored. Add one so aws can get credentials from this key.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                        Spacer()
                        if !c.isStored {
                            Button { store.addAWS(to: key.name) } label: { Label("Add Access Key…", systemImage: "plus") }
                        }
                    }
                    if c.isStored {
                        HStack {
                            Button { copyToPasteboard(awsProfile(key.name, region: c.region)) } label: { Label("Copy Profile for ~/.aws/config", systemImage: "doc.on.doc") }
                                .help("A profile named \(key.name) that gets its credentials from SecondKey")
                            Spacer()
                            Button("Replace…") { store.addAWS(to: key.name) }
                                .help("Replace it with a new access key for the same AWS account")
                            Button("Forget", role: .destructive) { ask.forget = true }
                                .help("Removes the access key from this Mac. It still works at AWS.")
                                .disabled(store.busy.contains(key.name))
                        }
                        .confirmationDialog("Forget the access key for \(key.name)?", isPresented: $ask.forget, titleVisibility: .visible) {
                            Button("Forget", role: .destructive) { Task { await store.forgetAccessKey(key.name) } }
                        } message: {
                            Text("The access key is removed from this Mac, and aws gets no credentials from this key. The key itself stays. "
                                + "The access key still works at AWS until it is deleted in the IAM console."
                                + (key.needsAdmin == true ? " Requires an administrator password." : ""))
                        }
                    }
                }
            } else if key.isSign {
                // On no server: instead, the line for those who check what it signs.
                SignCheckPanel(key: key)
            } else if key.status == "ready" && key.isGit {
                Panel(title: "Git host account") {
                    HStack {
                        Text("Add the public key to the account at the git host. "
                            + "SecondKey copies it and opens the page where you paste it.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Check") { Task { await store.runOnServers(key.name, install: false) } }
                            .help("Checks that the git host accepts the key. No unlock needed.")
                        Button("Add to Account") { Task { await store.runOnServers(key.name, install: true) } }
                            .help("Copies the public key, opens the page for a new SSH key, and waits until the git host accepts it")
                    }
                    if let out = store.outputs[key.name], out.kind == .servers { OutputBox(key: key.name, out: out) }
                }
            } else if key.status == "ready" {
                Panel(title: "Server installation") {
                    HStack {
                        Text("A server accepts the key once it is in authorized_keys there. "
                            + "SecondKey installs it with your own ssh.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Check") { Task { await store.runOnServers(key.name, install: false) } }
                            .help("Checks that each server accepts the key. No unlock needed.")
                        Button("Install on Servers") { Task { await store.runOnServers(key.name, install: true) } }
                    }
                    if let out = store.outputs[key.name], out.kind == .servers { OutputBox(key: key.name, out: out) }
                }
            }
            KeyDetails(key: key)
            KeyActions(key: key)
        }
    }
}

// Whether a key's Details are open. An object, not @State (see LoginItemState below).
final class KeyDetailsState: ObservableObject {
    // A check that draws the page opens them, to look at what is inside.
    static var openAtFirst = false
    @Published var open = KeyDetailsState.openAtFirst
}

// What is read once and rarely again, closed until asked for: how a program asks for the key,
// where its password is kept, its fingerprint and the lines to copy.
struct KeyDetails: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var s = KeyDetailsState()

    private var password: String? { key.passwordText(brokerHere: Broker.onThisMac(store)) }
    private var hasFingerprint: Bool { !(key.fingerprint ?? "").isEmpty || !(key.authorized ?? "").isEmpty }
    private var asks: Bool { key.status == "ready" && key.openOnly != true }

    var body: some View {
        if asks || password != nil || hasFingerprint {
            VStack(alignment: .leading, spacing: 14) {
                Button { s.open.toggle() } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                            .rotationEffect(.degrees(s.open ? 90 : 0))
                        Text("Details").font(.headline)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain).padding(.leading, Look.inset)
                .help("How programs request this key, where its password is kept, and its fingerprint")
                .accessibilityLabel("Details").accessibilityValue(s.open ? "Expanded" : "Collapsed")
                if s.open {
                    // One box, so it reads as what Details opened and not as more of the page.
                    VStack(alignment: .leading, spacing: 10) {
                        if asks {
                            SettingRow(label: "Requests", width: 90) { Explain(KeyPane.askWords(key)) }
                        }
                        if let t = password {
                            if asks { Divider() }
                            SettingRow(label: "Password", width: 90) { Explain(t) }
                        }
                        if hasFingerprint {
                            if asks || password != nil { Divider() }
                            SettingRow(label: "Fingerprint", width: 90) {
                                if let f = key.fingerprint {
                                    Text(f).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                                        .textSelection(.enabled)
                                }
                                HStack(spacing: 8) {
                                    if let p = key.publicKey, !p.isEmpty, !key.isCloud {
                                        Button { copyToPasteboard(p) } label: { Label("Copy Public Key", systemImage: "doc.on.doc") }
                                    }
                                    if let a = key.authorized, !key.isGit, !key.noServers {
                                        Button { copyToPasteboard(a) } label: { Label("Copy authorized_keys Line", systemImage: "doc.on.doc") }
                                    }
                                }
                                .controlSize(.small)
                            }
                        }
                    }
                    .padding(.horizontal, Look.inset).padding(.vertical, 12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .card()
                }
            }
        }
    }
}

// The unlocks of a key: each for one program, with its servers, time left and Lock.
struct UnlocksPanel: View {
    @EnvironmentObject var store: Store
    let key: AgentKey

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            SectionTitle("Active unlocks")
            ForEach(key.allUnlocks) { u in UnlockCard(key: key, unlock: u) }
            Text("Each unlock is for the program shown and what it starts. Anything that program runs, such as an AI agent's commands, "
                 + (key.isSign ? "can sign any file as \(key.signNamespaces.joined(separator: ", ")) until the key locks. " + Caveat.sign
                    : "can use the key until it locks."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .padding(.top, 2).padding(.leading, Look.inset)
        }
    }
}

// One unlock, in a box of its own: the program it is for, the servers it opens, the time it
// has left and when that is, and Lock.
struct UnlockCard: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let unlock: AgentUnlock

    var body: some View {
        let left = store.secondsLeft(unlock)
        let program = programParts(unlock.who)
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "lock.open.fill").font(.title3).foregroundStyle(.orange).accessibilityLabel("Unlocked")
            VStack(alignment: .leading, spacing: 3) {
                Text(program.name).font(.title3.weight(.semibold)).lineLimit(1).truncationMode(.middle)
                if let d = program.detail {
                    Text(d).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Label(key.isCloud ? key.cloudWords : key.isSign ? key.signWords(unlock.only) : servers,
                      systemImage: key.isCloud ? "cloud" : key.isSign ? "signature" : "server.rack").font(.callout).foregroundStyle(.secondary)
                    .lineLimit(2).fixedSize(horizontal: false, vertical: true)
            }
            .help(unlock.who)
            Spacer(minLength: 12)
            VStack(alignment: .trailing, spacing: 1) {
                if key.staysUntilLocked(left) {
                    Text(Words.stays).font(.system(.title3, design: .rounded).weight(.semibold))
                    Text(staysUntil(store.now, left))
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                } else {
                    Text(formatLeft(left)).font(.system(.title, design: .rounded).weight(.semibold)).monospacedDigit()
                    Text("left · locks at \(locksAt(store.now, left))")
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
            }
            .fixedSize()
            Button { Task { await store.lock(key: key.name, id: unlock.grant, wasPending: false) } } label: {
                Label("Lock", systemImage: "lock.fill")
            }
            .buttonStyle(.bordered).tint(.orange).controlSize(.large)
            .help("Ends this unlock only. Other unlocks of the key continue.")
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .card(tint: .orange)
    }

    // The servers the unlock opens, by name: all the key's, or the ones it is for.
    private var servers: String {
        if let only = unlock.only, !only.isEmpty { return "only " + only.joined(separator: ", ") }
        let all = key.hostNames
        return all.count <= 1 ? (all.first ?? "all servers") : "all \(all.count) servers: " + all.joined(separator: ", ")
    }
}

// A program as the agent names it, "claude (process 4121) in T3 Code", in two parts: its name,
// and where it runs. Anything written another way is the name, whole.
func programParts(_ who: String) -> (name: String, detail: String?) {
    guard let open = who.range(of: " (process "), let close = who.range(of: ")", range: open.upperBound..<who.endIndex),
          !who[open.upperBound..<close.lowerBound].isEmpty, who[open.upperBound..<close.lowerBound].allSatisfy(\.isNumber) else {
        return (who, nil)
    }
    let pid = "process " + who[open.upperBound..<close.lowerBound]
    let rest = who[close.upperBound...].trimmingCharacters(in: .whitespaces)
    return (String(who[..<open.lowerBound]), rest.isEmpty ? pid : "\(rest) · \(pid)")
}

// How every box in the window looks: the soft fill, round corners and no border of this
// macOS's own grouped settings, kept in one place so the pages stay alike.
enum Look {
    // The corners of a box, and of what sits inside one.
    static let radius: CGFloat = 12
    static let inner: CGFloat = 8
    // How far a box's contents, and the title above it, stand in from its edge.
    static let inset: CGFloat = 14
    static var fill: Color { Color.primary.opacity(0.04) }
}

extension View {
    // A box. With a tint, one that stands for a state: orange for unlocked, green for running.
    func card(tint: Color? = nil) -> some View {
        let shape = RoundedRectangle(cornerRadius: Look.radius, style: .continuous)
        return background(tint.map { $0.opacity(0.09) } ?? Look.fill, in: shape)
            .overlay(shape.strokeBorder((tint ?? .clear).opacity(tint == nil ? 0 : 0.3)))
    }
}

// The title above a box, in line with what the box holds.
struct SectionTitle: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text).font(.headline).padding(.leading, Look.inset)
    }
}

// A titled box, with the title outside it as in System Settings.
struct Panel<Content: View>: View {
    let title: String
    // A line under the box, on what the whole of it is about.
    var footer: String?
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionTitle(title)
            VStack(alignment: .leading, spacing: 10) { content }
                .padding(.horizontal, Look.inset).padding(.vertical, 12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .card()
            if let footer { Footnote(footer) }
        }
    }
}

// The line under a box or a list, in line with what is in it.
struct Footnote: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        Explain(text).padding(.leading, Look.inset)
    }
}

// One row of a settings box, as System Settings has them: what it is on the left, with a line
// on what it does under it, and the switch, the choice or the value on the right.
struct FormRow<Control: View>: View {
    let title: String
    var about: String?
    @ViewBuilder var control: Control

    var body: some View {
        HStack(alignment: .center, spacing: 16) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                if let about {
                    Text(about).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: 520, alignment: .leading)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: 8) { control }.fixedSize()
        }
        .frame(minHeight: 22)
    }
}

struct Callout: View {
    let systemImage: String
    let tint: Color
    let text: String

    var body: some View {
        Label { Text(text).fixedSize(horizontal: false, vertical: true) } icon: {
            Image(systemName: systemImage).foregroundStyle(tint).accessibilityHidden(true)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
    }
}

// A warning: a few words on what is wrong, one line on what follows, and the button that
// leads to it. The menu and the pages show the same one.
struct NoticeCard: View {
    let notice: Notice
    var button: String? = nil
    var action: () -> Void = {}

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "bell.slash.fill").foregroundStyle(.orange).accessibilityLabel("Warning")
            VStack(alignment: .leading, spacing: 2) {
                Text(notice.title).font(.callout.weight(.semibold)).fixedSize(horizontal: false, vertical: true)
                Text(notice.detail).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if let button {
                    Button(button, action: action).buttonStyle(.link).font(.callout).padding(.top, 3)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
    }
}

// The one mark for a button or a switch that opens the system's administrator dialog: a lock
// and the same words, beside it. short: the lock alone, where a row has no room for words; its
// tip and what a screen reader says are those words. A confirmation's message, which is plain
// text, ends with the same sentence instead.
struct AdminNote: View {
    static let words = "Requires an administrator password."
    var text = AdminNote.words
    var short = false

    var body: some View {
        if short {
            Image(systemName: "lock.fill").font(.caption2).foregroundStyle(.secondary)
                .help(text).accessibilityLabel(text)
        } else {
            Label(text, systemImage: "lock.fill").font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

// Text that explains: the size of the page's own text, in grey, and no wider than a line reads
// well. Small print is for a few words beside a value, not for sentences.
struct Explain: View {
    static var width: CGFloat { 640 }
    let text: String
    var tint: Color = .secondary
    init(_ text: String, tint: Color = .secondary) {
        self.text = text
        self.tint = tint
    }

    var body: some View {
        Text(text).font(.callout).foregroundStyle(tint).fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: Self.width, alignment: .leading)
    }
}

// One setting or fact: its name on the left, in a column the rows around it share, then the
// control or the value, and under it a line on what it does.
struct SettingRow<Control: View>: View {
    let label: String
    var help: String?
    var width: CGFloat = 130
    @ViewBuilder var control: Control

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).foregroundStyle(.secondary).frame(width: width, alignment: .leading)
            VStack(alignment: .leading, spacing: 5) {
                control
                if let help { Explain(help) }
            }
            Spacer(minLength: 0)
        }
    }
}

// One step of several a person does in order, with its number.
struct Step<Content: View>: View {
    let n: Int
    @ViewBuilder var content: Content

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Text("\(n)").font(.caption.weight(.bold)).monospacedDigit()
                .foregroundStyle(Color.accentColor)
                .frame(width: 20, height: 20)
                .background(Color.accentColor.opacity(0.14), in: Circle())
            VStack(alignment: .leading, spacing: 6) { content }
                .font(.callout).fixedSize(horizontal: false, vertical: true)
                .padding(.top, 2)
            Spacer(minLength: 0)
        }
    }
}

// A state in a word or two: On, Off, One step left.
struct Pill: View {
    let text: String
    var tint: Color = .secondary
    init(_ text: String, tint: Color = .secondary) {
        self.text = text
        self.tint = tint
    }

    var body: some View {
        Text(text).font(.caption.weight(.semibold))
            .padding(.horizontal, 7).padding(.vertical, 1)
            .foregroundStyle(tint)
            .background(tint.opacity(0.15), in: Capsule())
            .fixedSize()
    }
}

// A code a person compares with another, group by group, and may copy.
struct CodeLine: View {
    let code: String
    var large = false
    init(_ code: String, large: Bool = false) {
        self.code = code
        self.large = large
    }

    var body: some View {
        HStack(spacing: 8) {
            Text(code).font(.system(large ? .title2 : .body, design: .monospaced)).textSelection(.enabled).lineLimit(1)
            Button { copyToPasteboard(code) } label: { Image(systemName: "doc.on.doc") }
                .buttonStyle(.borderless).help("Copy code").accessibilityLabel("Copy code")
        }
    }
}

// A key's note, wherever the key is shown. In a list only a problem is said: what Unlock…, Lock
// or Connect could not do would otherwise show on the key's own page alone.
struct KeyNote: View {
    @EnvironmentObject var store: Store
    let key: String
    var problemsOnly = false

    var body: some View {
        if let n = store.notes[key], !problemsOnly || n.kind == .problem {
            NoteBanner(note: n, install: n.kind == .next ? {
                store.notes[key] = nil
                Task { await store.runOnServers(key, install: true) }
            } : nil) { store.notes[key] = nil }
        }
    }
}

struct NoteBanner: View {
    let note: Note
    // What is left to do, for a note that says so: the same as Install on Servers below.
    var install: (() -> Void)?
    let close: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: note.kind == .done ? "checkmark.circle.fill" : note.kind == .next ? "arrow.right.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(note.kind == .done ? .green : .orange)
                .accessibilityLabel(note.kind == .done ? "Done" : note.kind == .next ? "Next" : "Problem")
            Text(note.text).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Spacer()
            if let install { Button("Install on Servers", action: install).controlSize(.small) }
            Button(action: close) { Image(systemName: "xmark") }
                .buttonStyle(.borderless).foregroundStyle(.secondary).help("Close").accessibilityLabel("Close")
        }
        .padding(10)
        .background((note.kind == .done ? Color.green : Color.orange).opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
    }
}

// What Make ready… could not do, if anything.
final class MakeReadyState: ObservableObject {
    @Published var error: String?
}

// A command to run in a terminal, as text to select, with a button that copies it.
struct CommandText: View {
    let cmd: String
    init(_ cmd: String) { self.cmd = cmd }

    var body: some View {
        Text(cmd).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
        Button { copyToPasteboard(cmd) } label: { Image(systemName: "doc.on.doc") }
            .buttonStyle(.borderless).help("Copy").accessibilityLabel("Copy command")
    }
}

// Adding a passkey, for another phone, another Mac or a hardware key. The app only opens the
// command in a terminal and says what to do: the codes are printed and compared in the root
// process there, so nothing running as you, this app included, can add a passkey.
final class AddPasskeyState: ObservableObject {
    @Published var name = ""
    @Published var opened = false
    @Published var error: String?
}

struct AddPasskeySheet: View {
    @EnvironmentObject var store: Store
    @StateObject private var s = AddPasskeyState()

    // Whose passkeys this Mac accepts: the name the command wants.
    private var names: [String] {
        var seen = Set<String>()
        return store.accepts.map(\.approver).filter { seen.insert($0).inserted }
    }
    private var name: String { names.contains(s.name) ? s.name : names.first ?? "" }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add a passkey").font(.title3.weight(.semibold))
            if names.isEmpty {
                Label("This Mac has no passkeys yet. Add the first one in Terminal: "
                    + "sudo /Library/SecondKey/setup.sh add-passkey",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            } else {
                Text("For another phone, another Mac or a hardware key. Requires an existing passkey and the administrator password.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if names.count > 1 {
                    Picker("For", selection: Binding(get: { name }, set: { s.name = $0 })) {
                        ForEach(names, id: \.self) { Text($0).tag($0) }
                    }
                    .frame(maxWidth: 260)
                }
                HStack(alignment: .top, spacing: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        Step(n: 1) {
                            Text("Open Terminal and enter the administrator password. A code appears. Leave the window open.")
                            Button(s.opened ? "Open Terminal Again" : "Open Terminal") { open() }
                                .buttonStyle(.borderedProminent)
                        }
                        Step(n: 2) {
                            Text(store.siteOnThisMac
                                 ? "Open the Passkeys page of the approval site on this Mac."
                                 : "On a device that already has a passkey, open the Passkeys page. Scan the QR code to get there.")
                        }
                        Step(n: 3) { Text("Tap Add a passkey, enter the code from Terminal, and tap Add with Passkey. A one-time link appears, valid for ten minutes.") }
                        Step(n: 4) { Text("Open the link on the new device and create the passkey there.") }
                        Step(n: 5) {
                            Text("Terminal shows the new passkey's code. If the Passkeys page shows the same code, answer y. "
                                + "This Mac then accepts approvals from the new passkey.")
                        }
                    }
                    if let site = store.site {
                        VStack(spacing: 6) {
                            if !store.siteOnThisMac { QRCode(text: site + "/passkeys") }
                            Text("Passkeys page").font(.caption).foregroundStyle(.secondary)
                            Button("Open on This Mac") { store.openSite() }.controlSize(.small)
                        }
                    }
                }
            }
            if let e = s.error {
                Label(e, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Done") { store.showAddPasskey = false }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 560)
    }

    private func open() {
        do {
            try Program.openInTerminal([["admin", "approver", "code", name]], sudo: true)
            (s.opened, s.error) = (true, nil)
        } catch {
            s.error = error.localizedDescription
        }
    }
}

struct AgentPane: View {
    @EnvironmentObject var store: Store

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Services", about: "The SecondKey services on this Mac hold the keys and check every approval.")
            ServicesPanel()
            Panel(title: "Details") {
                detail("Registered name", store.agentName)
                Divider()
                if let n = store.macName {
                    detail("Mac name", n)
                    Divider()
                }
                detail("Service address", store.broker)
                Divider()
                detail("Approval site", store.site)
                Divider()
                detail("Socket", store.client.path)
                if let p = store.agentPubkey {
                    Divider()
                    detail("Public key", p)
                }
            }
        }
    }

    // One detail: what it is, its value on one line, and a button that copies the whole of it.
    private func detail(_ k: String, _ v: String?) -> some View {
        HStack(spacing: 12) {
            Text(k).foregroundStyle(.secondary).frame(width: 120, alignment: .leading)
            Text(v ?? "—").font(.system(.callout, design: .monospaced)).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            Spacer(minLength: 8)
            if let v {
                Button { copyToPasteboard(v) } label: { Image(systemName: "doc.on.doc") }
                    .buttonStyle(.borderless).help("Copy").accessibilityLabel("Copy \(k.lowercased())")
            }
        }
    }
}

// A command to run in Terminal, with a copy button. The app does not run these itself: they
// need a terminal (a person to compare a code, or sudo) or keep ~/.secondkey in step.
struct CommandRow: View {
    let cmd: String
    var note: String?
    init(_ cmd: String, note: String? = nil) {
        self.cmd = cmd
        self.note = note
    }

    var body: some View {
        HStack {
            Text(cmd).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            if let n = note { Text(n).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail) }
            Spacer()
            Button { copyToPasteboard(cmd) } label: { Image(systemName: "doc.on.doc") }
                .buttonStyle(.borderless).help("Copy").accessibilityLabel("Copy command")
        }
    }
}

// Form state lives in small objects, not @State: @State is a macro in the current SDK, and the
// Command Line Tools ship without its plugin, so a build without Xcode could not use it.
final class LoginItemState: ObservableObject {
    @Published private(set) var on = SMAppService.mainApp.status == .enabled
    @Published private(set) var error: String?
    // Turned on because Touch ID was, in this visit to Settings: the page says so.
    @Published var byTouchID = false

    func set(_ want: Bool) {
        do {
            if want { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
        on = SMAppService.mainApp.status == .enabled
    }
}

// The lines for ~/.aws/config that make the aws command ask SecondKey for credentials, as
// `secondkey aws profile` prints them.
func awsProfile(_ key: String, region: String?) -> String {
    var out = "[profile \(key)]\ncredential_process = /Library/SecondKey/bin/secondkey aws credentials \(key)\n"
    if let r = region, !r.isEmpty { out += "region = \(r)\n" }
    return out
}
