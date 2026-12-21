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
                Button("Add a Key That Signs Files…") { store.addSign() }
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
            if store.problem != nil && store.keys.isEmpty {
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
                Label(p, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let w = store.notifyWarning, store.problem == nil {
                Label(w + " Settings has a test.", systemImage: "bell.slash.fill")
                    .font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if store.loaded && store.keys.isEmpty && store.problem == nil {
                Text(store.touchID?.approver == true ? "This Mac has no key of its own. It approves for your other Macs with Touch ID."
                     : "The policy gives this Mac no key.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            // Only what can be used now, or waits for the phone. Unlocking is not done here: the
            // program that will use the key asks for it (an AI agent through MCP, a terminal
            // window that Connect opens), so the unlock is tied to that program.
            if store.loaded && !store.keys.isEmpty && store.unlocks.isEmpty && store.waitingRequests.isEmpty {
                Text("Nothing is unlocked.").font(.callout).foregroundStyle(.secondary)
            }
            ForEach(store.unlocks, id: \.unlock.grant) { item in
                MenuUnlockRow(key: item.key, unlock: item.unlock) {
                    store.selection = item.key.name
                    showMainWindow(openWindow)
                }
            }
            ForEach(store.waitingRequests, id: \.request.id) { item in
                MenuWaitingRow(key: item.key, request: item.request) {
                    store.selection = item.key.name
                    showMainWindow(openWindow)
                }
            }
            ForEach(store.others) { MenuOtherRow(request: $0) }
            // A new key can do nothing until it is confirmed: its page leads you through that.
            ForEach(store.unconfirmedKeys, id: \.name) { k in
                MenuConfirmRow(key: k) {
                    store.selection = k.name
                    showMainWindow(openWindow)
                }
            }
            Divider()
            if store.touchID?.allowed == true {
                Picker("Approve first on", selection: Binding(get: { store.approveOn }, set: { store.setApproveOn($0) })) {
                    ForEach(ApproveOn.allCases) { Text($0.title).tag($0) }
                }
                .font(.caption)
                .help(approveOnText(store.approveOn))
            }
            HStack {
                Button { Task { await store.lockAll() } } label: { Label("Lock all", systemImage: "lock.fill") }
                    .disabled(store.unlockedKeys.isEmpty && store.pendingKeys.isEmpty)
                Spacer()
                Button("Open SecondKey") { showMainWindow(openWindow) }
                    .keyboardShortcut("o")
            }
            HStack {
                if store.site != nil {
                    Button { store.openSite() } label: { Label("Approval pages", systemImage: "arrow.up.right.square") }
                }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }.keyboardShortcut("q")
            }
            .buttonStyle(.borderless).font(.caption).foregroundStyle(.secondary)
        }
        .padding(12)
        .frame(width: 320)
        .task { await store.refresh() }
        .onAppear { store.openMain = { showMainWindow(openWindow) } }
    }

}

extension Store {
    // The menu's line beside its title.
    var menuSummary: String {
        let u = unlockedKeys.count, p = pendingKeys.count
        if u > 0 { return u == 1 ? "1 key unlocked" : "\(u) keys unlocked" }
        if p > 0 { return "waiting for your phone" }
        return keys.isEmpty ? "" : "all locked"
    }
}

// One unlock in the menu: the key, the program it is for, the time left, and Lock.
struct MenuUnlockRow: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let unlock: AgentUnlock
    let open: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: "lock.open.fill").foregroundStyle(.orange).frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Button(action: open) { Text(key.name).fontWeight(.medium) }.buttonStyle(.plain)
                Text(unlock.who).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    .help(unlock.who)
                // A git key opens its git host, by name; "all its servers" would say nothing.
                Text("\(leftWords(key, store.secondsLeft(unlock))) · \(key.isCloud ? key.cloudWords : key.isSign ? key.signWords(unlock.only) : key.isGit ? key.hostNames.joined(separator: ", ") : serversText(unlock.only))")
                    .font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1)
            }
            Spacer()
            Button("Lock") { Task { await store.lock(key: key.name, id: unlock.grant, wasPending: false) } }
                .help(key.staysUntilLocked(store.secondsLeft(unlock))
                      ? "It stays unlocked until you lock it, at most \(formatLeft(store.secondsLeft(unlock))) more. Lock it for this program; other unlocks of the key stay."
                      : "Lock it for this program. Other unlocks of the key stay.")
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
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: "lock.badge.clock").foregroundStyle(.blue).frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Button(action: open) { Text(key.name).fontWeight(.medium) }.buttonStyle(.plain)
                Text(request.who).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    .help(request.who)
                Text(Words.waiting).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if store.touchIDCan(key) {
                Button { Task { await store.openTouchID(key: key.name, id: request.id) } } label: {
                    Image(systemName: "touchid")
                }
                .help("Approve on this Mac with Touch ID")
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
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: "lock.badge.clock").foregroundStyle(.blue).frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Text("\(request.key) on \(request.mac)").fontWeight(.medium)
                if request.anyProgram == true {
                    Text("For any program on that Mac").font(.caption).foregroundStyle(.orange)
                } else if let p = request.program, !p.isEmpty {
                    Text(p).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(p)
                }
                Text(request.ready ? "Waits for an approval" : "Waits for your phone: this Mac can approve this key after its next unlock")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if request.ready && store.touchID?.forOthers == true {
                Button { Task { await store.openTouchID(key: request.key, id: request.id) } } label: {
                    Image(systemName: "touchid")
                }
                .help("Approve with Touch ID on this Mac")
            }
        }
    }
}

func serversText(_ only: [String]?) -> String {
    guard let o = only, !o.isEmpty else { return "all its servers" }
    return o.joined(separator: ", ")
}

struct KeyIcon: View {
    let key: AgentKey
    var body: some View {
        Group {
            if key.isUnlocked {
                Image(systemName: "lock.open.fill").foregroundStyle(.orange)
            } else if key.isPending {
                Image(systemName: "lock.badge.clock").foregroundStyle(.blue)
            } else if key.status == "mismatch" {
                Image(systemName: "exclamationmark.lock").foregroundStyle(.orange)
            } else if key.status == "missing" || key.status == "unconfirmed" {
                Image(systemName: "key").foregroundStyle(.secondary)
            } else {
                Image(systemName: "lock.fill").foregroundStyle(.secondary)
            }
        }
        .frame(width: 18)
    }
}

// What things are called, the same on every page.
enum Words {
    static let waiting = "Waiting for your phone"
    // Locks one key for every program that holds it. One unlock is locked with "Lock"; every
    // key with "Lock all".
    static let lockKey = "Lock key"
    static let lockKeyHelp = "Locks this key for every program, and withdraws its waiting requests"
}

// The time an unlock has left, in words: "1:59:30 left", or "until you lock it" for one that
// stays until it is locked.
func leftWords(_ k: AgentKey, _ left: Int) -> String {
    k.staysUntilLocked(left) ? "until you lock it" : "\(formatLeft(left)) left"
}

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
        return "Unlocked for \(unlocks.count) programs" + (k.isPending ? " · another asks" : "")
    }
    if let u = unlocks.first {
        let base = k.staysUntilLocked(left) ? "Unlocked until you lock it" : "Unlocked · \(formatLeft(left)) left"
        return detail ? "\(base) · \(k.isSign ? k.signWords(u.only) : serversText(u.only)) · \(u.who)" : base
    }
    if k.isPending { return Words.waiting }
    switch k.status {
    case "missing": return "Not made yet"
    case "mismatch": return "Not the broker's key"
    case "unconfirmed": return "Not confirmed yet"
    case nil, "": return "Locked (the broker did not answer)"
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
                Text(title).font(.title.weight(.semibold))
                Spacer()
                actions
            }
            if let about {
                Text(about).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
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
    // What an AWS account has for an address in the policy: it says nothing a person needs.
    if a == "sts.amazonaws.com" && port == 443 { return "AWS account" }
    if let p = port, p != 0, p != 22 { return "\(a):\(p)" }
    return a
}

// A list in a box with lines between its rows, as on the Keys and Servers pages.
struct RowList<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 0) { content }
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator.opacity(0.6)))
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

    // A key's page keeps its list lit: Git for a git key, Keys for the others. A server's page
    // keeps Servers lit.
    private var lit: Bool {
        if store.selection == pane { return true }
        if Pane.serverName(store.selection) != nil { return pane == Pane.servers }
        guard let k = store.keys.first(where: { $0.name == store.selection }) else { return false }
        return pane == (k.isGit ? Pane.git : Pane.keys)
    }

    var body: some View {
        Button { store.selection = pane } label: {
            HStack(spacing: 8) {
                Image(systemName: icon).frame(width: 18).foregroundStyle(lit ? Color.white : Color.accentColor)
                Text(title)
                Spacer()
                if let badge, alert {
                    Text("\(badge)").font(.caption2.weight(.bold)).foregroundStyle(lit ? Color.accentColor : Color.white)
                        .padding(.horizontal, 6).padding(.vertical, 1)
                        .background(Capsule().fill(lit ? Color.white : Color(nsColor: .systemOrange)))
                } else if let badge {
                    Text("\(badge)").font(.caption).foregroundStyle(lit ? Color.white.opacity(0.8) : .secondary)
                }
            }
            .padding(.horizontal, 8).padding(.vertical, 5)
            .foregroundStyle(lit ? Color.white : Color.primary)
            .background(lit ? Color.accentColor : .clear, in: RoundedRectangle(cornerRadius: 6))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .listRowInsets(EdgeInsets(top: 1, leading: 4, bottom: 1, trailing: 4))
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
                Section("SecondKey") {
                    SidebarRow(title: "Keys", icon: "key", pane: Pane.keys, badge: store.serverKeys.count)
                    SidebarRow(title: "Servers", icon: "server.rack", pane: Pane.servers,
                               badge: Set(store.serverKeys.filter { !$0.noServers }.flatMap { ($0.hosts ?? []).map(\.name) }).count)
                    SidebarRow(title: "Git", icon: "arrow.triangle.branch", pane: Pane.git, badge: store.gitKeys.count)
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
                    SidebarRow(title: "Passkeys", icon: "person.badge.key", pane: Pane.passkeys, badge: store.accepts.count)
                    SidebarRow(title: "Agent", icon: "desktopcomputer", pane: Pane.mac)
                    SidebarRow(title: "Settings", icon: "gearshape", pane: Pane.settings)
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
                    switch store.selection {
                    case Pane.passkeys: PasskeysPane()
                    case Pane.mac: AgentPane()
                    case Pane.map: MapPane()
                    case Pane.settings: SettingsPane()
                    case Pane.keys: KeysPane()
                    case Pane.servers: ServersPane()
                    case Pane.git: GitPane()
                    case let name?:
                        if let m = store.selectedMac {
                            OtherMacPane(mac: m).id(m.name)
                        } else if let srv = Pane.serverName(name) {
                            Button { store.selection = Pane.servers } label: { Label("Servers", systemImage: "chevron.left") }
                                .buttonStyle(.link)
                            ServerPane(server: srv).id(srv)
                        } else if let k = store.keys.first(where: { $0.name == name }) {
                            Button { store.selection = k.isGit ? Pane.git : Pane.keys } label: {
                                Label(k.isGit ? "Git" : "Keys", systemImage: "chevron.left")
                            }
                            .buttonStyle(.link)
                            KeyPane(key: k).id(k.name)
                        }
                    default: EmptyView()
                    }
                }
                .padding(20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .toolbar {
            ToolbarItemGroup {
                // One way in for everything that can be added. A key is not on the list: it is
                // made with its first server or git host.
                Menu {
                    Button { store.addServers() } label: { Label("Servers…", systemImage: "server.rack") }
                    Button { store.addGitHost() } label: { Label("GitHub or GitLab…", systemImage: "arrow.triangle.branch") }
                    Button { store.addAWS() } label: { Label("AWS account…", systemImage: "cloud") }
                    Button { store.addSign() } label: { Label("Key that signs files…", systemImage: "signature") }
                    Divider()
                    Button { store.showAddPasskey = true } label: { Label("Passkey…", systemImage: "person.badge.key") }
                    Button { store.showAddPhone = true } label: { Label("iPhone with Face ID…", systemImage: "faceid") }
                } label: { Label("Add", systemImage: "plus") }
                    .labelStyle(.titleAndIcon)
                    .help("Add servers, from your ssh config or typed in, a key for GitHub or GitLab, an AWS account, a key that signs files, a passkey for another phone or Mac, or an iPhone that approves with Face ID")
                Button { Task { await store.lockAll() } } label: { Label("Lock all", systemImage: "lock.fill") }
                    .labelStyle(.titleAndIcon)
                    .help("Lock every unlocked key and withdraw waiting requests")
                    .disabled(store.unlockedKeys.isEmpty && store.pendingKeys.isEmpty)
            }
        }
        .sheet(isPresented: $store.showAdd) { AddServersSheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddAWS) { AddAWSSheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddSign) { AddSignSheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddPasskey) { AddPasskeySheet().environmentObject(store) }
        .sheet(isPresented: $store.showAddPhone) { AddPhoneSheet().environmentObject(store) }
        .onDisappear { NSApp.setActivationPolicy(.accessory) }
    }
}

struct KeyPane: View {
    @EnvironmentObject var store: Store
    let key: AgentKey

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            header
            if let n = store.notes[key.name] { NoteBanner(note: n) { store.notes[key.name] = nil } }

            if key.isUnlocked { UnlocksPanel(key: key) }
            if key.isPending {
                Panel(title: Words.waiting) {
                    Text(store.touchIDCan(key)
                         ? "Approve here with Touch ID, or on your phone."
                         : store.touchID?.allowed == true
                         ? "Approve or deny on your phone. That approval also sets up Touch ID for this key, for next time."
                         : "Approve or deny on your phone.")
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
                Text("Only you unlock it, on the approval pages on your phone. A program on this Mac that asks for it is "
                    + "refused, and nothing asks you here with Touch ID, until you have opened it there.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else if key.status == "ready" || key.status == nil {
                Text("It unlocks when a program asks and you approve"
                    + (store.touchIDCan(key) ? " here with Touch ID, or on your phone" : " on your phone")
                    + (key.isCloud
                       ? ": an AI agent through MCP, secondkey unlock \(key.name) in a terminal, or the aws command itself when it needs credentials."
                       : key.isSign
                       ? ": an AI agent through MCP, or Sign files, for the terminal window it opens. In a terminal: secondkey sign file \(key.name) FILE"
                       : key.isGit
                       ? ": an AI agent through MCP, or secondkey unlock \(key.name) in a terminal. Then git push and pull work for that program alone."
                       : ": an AI agent through MCP, or Connect, for the terminal window it opens.")
                    + (store.touchID?.allowed == true && key.touchId == "next"
                       ? " Touch ID can approve it after your next approval of it on the phone." : "")
                    + ((key.phonesNext ?? []).isEmpty ? ""
                       : " The iPhone \(key.phonesNext!.joined(separator: ", ")) can approve it after your next approval of it with a passkey."))
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else if key.status == "unconfirmed" {
                Panel(title: ConfirmGuide.title(key.name)) { ConfirmGuide(name: key.name, showsTitle: false) }
            } else if key.status == "mismatch" {
                Panel(title: "This Mac and the broker disagree") {
                    Text("This Mac has a key called \(key.name), but the broker has another key under that name, or none. "
                        + "It cannot be unlocked until they agree. Rotate makes a new key here, which you then confirm with your passkey "
                        + "and put on its servers.")
                        .fixedSize(horizontal: false, vertical: true)
                    Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                        GridRow {
                            Text("This Mac").foregroundStyle(.secondary)
                            Text(key.fingerprint ?? "unknown").font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        }
                        GridRow {
                            Text("Broker").foregroundStyle(.secondary)
                            Text(key.brokerFingerprint ?? "no key under this name").font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                }
            } else if key.status == "missing" {
                Panel(title: "Make the key") {
                    Text("The policy names this key, but the Mac has not made it yet. The local agent makes it in the "
                        + "chip, where it cannot be copied off this Mac; then you confirm it with your passkey.")
                        .fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        Button { Task { await store.createKey(key.name) } } label: {
                            Label("Make the key", systemImage: "cpu")
                        }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                    }
                }
            }

            if let c = key.cloud {
                Panel(title: "AWS account") {
                    ServerLine(name: c.account, address: c.isStored ? (c.role ?? c.identity ?? "") : "no access key stored yet") { EmptyView() }
                    Text(c.isStored
                         ? "For the aws command, with --profile \(key.name). While the key is unlocked it gets credentials made from the access key kept here. "
                           + "They end with the unlock, and never sooner than 15 minutes after they were made. A copy a program took works until then, also after you lock."
                         : "The key keeps no access key yet. In a terminal: secondkey aws add \(key.name)")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    KeySettingsLines(key: key).font(.caption).foregroundStyle(.secondary)
                }
            } else if key.isSign {
                SignPanel(key: key)
            } else {
            Panel(title: key.isGit ? "Git hosts" : "Servers") {
                ForEach(key.hosts ?? [], id: \.self) { h in
                    // Where the key's users differ by server, each server says who it is for.
                    let who = key.usersDiffer ? key.usersOn(h.name).joined(separator: ",") + "@" : ""
                    ServerLine(name: h.name, address: who + serverAddress(h.address, h.port)) {
                        if let acc = key.accounts?[h.name] {
                            Text("account \(acc)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                .help("What \(h.name) said when this Mac logged in with the key")
                        }
                        if key.status == "ready" { ConnectButton(key: key, servers: [h.name]).controlSize(.small) }
                        if key.added?.contains(h.name) == true {
                            Text("added on the approval pages").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                .help("Added to this key on the approval pages, not in the policy: it is taken out there")
                        }
                        if MoveServer.offered(key, h.name, keys: store.keys) { MoveServerButton(key: key, server: h.name) }
                        if RemoveServerButton.offered(key) { RemoveServerButton(key: key, server: h.name) }
                        if !key.isGit { Image(systemName: "chevron.right").foregroundStyle(.tertiary) }
                    }
                    // A git host has nothing of its own to show: nobody logs in there.
                    .contentShape(Rectangle())
                    .onTapGesture { if !key.isGit { store.selection = Pane.server(h.name) } }
                }
                if key.isGit {
                    Text("For git: push and pull, to every repository your account there can reach. Each unlock is for the program that asked.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                HStack(alignment: .top, spacing: 16) {
                    KeySettingsLines(key: key)
                    Spacer()
                    if key.status != "missing" && key.status != "mismatch" && !key.isGit {
                        Button { store.addServers(to: key.name) } label: { Label("Add servers to this key…", systemImage: "plus") }
                            .controlSize(.small)
                            .help("Servers from your ssh config or typed in, each opened by this key as its own user")
                    }
                }
                .font(.caption).foregroundStyle(.secondary)
            }
            }

            ManageKey(key: key)
        }
        .disabled(store.busy.contains(key.name))
    }

    // Name and state on the left, the one action that fits the state on the right.
    private var header: some View {
        HStack(alignment: .center, spacing: 12) {
            KeyIcon(key: key).font(.title)
            VStack(alignment: .leading, spacing: 2) {
                Text(key.name).font(.title.weight(.semibold))
                // The unlocks have boxes of their own just below: here, only that it is unlocked.
                Text(stateWords(key, left: store.secondsLeft(key), detail: false)).foregroundStyle(.secondary).monospacedDigit()
            }
            Spacer()
            // Connect whenever the key can be used: its window asks for an unlock of its own.
            if key.status == "ready" && key.isSign { SignFilesButton(key: key, prominent: true) }
            if key.status == "ready" { ConnectButton(key: key, prominent: true) }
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
            if let c = key.cloud, key.status == "ready" {
                Panel(title: "Access key") {
                    HStack {
                        Text(c.isStored
                             ? "\(c.keyId ?? "") of \(c.identity ?? ""), asked for in \(c.region ?? "")."
                               + (c.role == nil ? "" : " The aws command acts as the role, not as the user.")
                               + " It is encrypted to this Mac's chip and opens only while the key is unlocked. The broker never sees it."
                             : "None stored: the aws command gets nothing from this key until it keeps an access key.")
                            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                        Spacer()
                        if !c.isStored {
                            Button { store.addAWS(to: key.name) } label: { Label("Add an access key…", systemImage: "plus") }
                        }
                    }
                    if c.isStored {
                        HStack {
                            Button { copyToPasteboard(awsProfile(key.name, region: c.region)) } label: { Label("Copy the lines for ~/.aws/config", systemImage: "doc.on.doc") }
                                .help("A profile named \(key.name) that makes the aws command ask SecondKey for credentials")
                            Spacer()
                            Button("Replace…") { store.addAWS(to: key.name) }
                                .help("Store another access key of the same AWS account under this key, for one you made anew in the IAM console")
                            Button("Forget", role: .destructive) { ask.forget = true }
                                .help("Take the access key off this Mac. The key stays, and the access key still works at AWS")
                                .disabled(store.busy.contains(key.name))
                        }
                        .confirmationDialog("Forget the access key of \(key.name)?", isPresented: $ask.forget, titleVisibility: .visible) {
                            Button("Forget it", role: .destructive) { Task { await store.forgetAccessKey(key.name) } }
                        } message: {
                            Text("This Mac keeps it no longer, and the aws command gets nothing from this key. The key itself stays. "
                                + "The access key still works at AWS until you delete it in the IAM console."
                                + (key.needsAdmin == true ? " This asks for an administrator." : ""))
                        }
                    }
                }
            } else if key.isSign {
                // On no server: instead, the line for those who check what it signs.
                SignCheckPanel(key: key)
            } else if key.status == "ready" && key.isGit {
                Panel(title: "On your account there") {
                    HStack {
                        Text("The key works once its public key is on your account at the git host. "
                            + "SecondKey cannot put it there: it copies the key and opens the site's page, you paste it.")
                            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Check") { Task { await store.runOnServers(key.name, install: false) } }
                            .help("Ask the git host whether it accepts the key; needs no unlock")
                        Button("Add it to your account") { Task { await store.runOnServers(key.name, install: true) } }
                            .help("Copies the public key, opens the site's page for a new SSH key, and waits until the site accepts it")
                    }
                    if let out = store.outputs[key.name], out.kind == .servers { OutputBox(key: key.name, out: out) }
                }
            } else if key.status == "ready" {
                Panel(title: "On its servers") {
                    HStack {
                        Text("The key works on a server once its line is in authorized_keys there. "
                            + "The app logs in with your own ssh keys to put it there.")
                            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Check") { Task { await store.runOnServers(key.name, install: false) } }
                            .help("Ask each server whether it accepts the key; needs no unlock")
                        Button("Put the key on its servers") { Task { await store.runOnServers(key.name, install: true) } }
                    }
                    if let out = store.outputs[key.name], out.kind == .servers { OutputBox(key: key.name, out: out) }
                }
            }
            if let t = key.passwordText(brokerHere: Broker.onThisMac(store)) {
                Panel(title: "Password") {
                    Text(t).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            if !(key.fingerprint ?? "").isEmpty || !(key.authorized ?? "").isEmpty {
                Panel(title: "Fingerprint") {
                    if let f = key.fingerprint {
                        Text(f).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    HStack(spacing: 8) {
                        if let p = key.publicKey, !p.isEmpty, !key.isCloud {
                            Button { copyToPasteboard(p) } label: { Label("Copy public key", systemImage: "doc.on.doc") }
                        }
                        if let a = key.authorized, !key.isGit, !key.noServers {
                            Button { copyToPasteboard(a) } label: { Label("Copy authorized_keys line", systemImage: "doc.on.doc") }
                        }
                    }
                    .controlSize(.small)
                }
            }
            KeyActions(key: key)
        }
    }
}

// The unlocks of a key: each for one program, with its servers, time left and Lock.
struct UnlocksPanel: View {
    @EnvironmentObject var store: Store
    let key: AgentKey

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(key.allUnlocks.count > 1 ? "Unlocked for \(key.allUnlocks.count) programs" : "Unlocked").font(.headline)
            ForEach(key.allUnlocks) { u in UnlockCard(key: key, unlock: u) }
            Text(key.isSign
                 ? "Only the program named, and what it starts, can use each unlock. Not protected: anything that program runs, "
                   + "for example an AI agent's commands, can sign any file as \(key.signNamespaces.joined(separator: ", ")) until it locks, "
                   + "and you are not shown the files. Locking stops new signatures. It does not take back one that was made."
                 : "Only the program named, and what it starts, can use each unlock. Not protected: anything that "
                   + "program runs, for example an AI agent's commands, can use the key on these servers until it locks.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                .padding(.top, 2)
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
            Image(systemName: "lock.open.fill").font(.title3).foregroundStyle(.orange)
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
                    Text("Until you lock it").font(.system(.title3, design: .rounded).weight(.semibold))
                    Text("locks \(locksAt(store.now, left)) at the latest")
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
            .help("Ends this one unlock. The key's other unlocks go on.")
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.07), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.orange.opacity(0.45)))
    }

    // The servers the unlock opens, by name: all the key's, or the ones it is for.
    private var servers: String {
        if let only = unlock.only, !only.isEmpty { return "only " + only.joined(separator: ", ") }
        let all = key.hostNames
        return all.count <= 1 ? (all.first ?? "all its servers") : "all \(all.count) servers: " + all.joined(separator: ", ")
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

// A titled box, with the title outside it as in System Settings.
struct Panel<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            VStack(alignment: .leading, spacing: 10) { content }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator.opacity(0.6)))
        }
    }
}

struct Callout: View {
    let systemImage: String
    let tint: Color
    let text: String

    var body: some View {
        Label { Text(text).fixedSize(horizontal: false, vertical: true) } icon: {
            Image(systemName: systemImage).foregroundStyle(tint)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
    }
}

struct NoteBanner: View {
    let note: Note
    let close: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: note.kind == .done ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(note.kind == .done ? .green : .orange)
            Text(note.text).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Spacer()
            Button(action: close) { Image(systemName: "xmark") }
                .buttonStyle(.borderless).foregroundStyle(.secondary).help("Close")
        }
        .padding(10)
        .background((note.kind == .done ? Color.green : Color.orange).opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
    }
}

// What Make ready… could not do, if anything.
final class MakeReadyState: ObservableObject {
    @Published var error: String?
}

struct PasskeysPane: View {
    @EnvironmentObject var store: Store
    @StateObject private var ready = MakeReadyState()

    // The iPhones on the list that cannot approve some key yet, each with those keys.
    private var phonesWait: [(phone: String, keys: [String])] {
        var by: [String: [String]] = [:]
        for k in store.keys { for p in k.phonesNext ?? [] { by[p, default: []].append(k.name) } }
        return by.keys.sorted().map { ($0, by[$0]!.sorted()) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Passkeys", about: "The passkeys this Mac accepts, and any Mac's Touch ID or iPhone's Face ID that a passkey allowed. "
                + "The local agent unlocks a key only on a signature from one of them, which it checks itself. The broker cannot change this list.")
            Panel(title: "Accepted") {
                VStack(alignment: .leading, spacing: 6) {
                    if store.accepts.isEmpty {
                        Label("None. The Mac unlocks nothing until you add one.", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    }
                    ForEach(store.accepts, id: \.self) { p in
                        HStack {
                            Text(p.approver)
                            Spacer()
                            Text(p.code).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        }
                    }
                    if let s = store.site {
                        Text("For the approval page at \(s)").font(.caption).foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            if !phonesWait.isEmpty {
                Panel(title: "An iPhone cannot approve every key yet") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(phonesWait, id: \.phone) { w in
                            Text("The iPhone \(w.phone) cannot approve \(w.keys.count == 1 ? "1 key" : "\(w.keys.count) keys") yet: \(w.keys.joined(separator: ", ")).")
                        }
                        HStack(alignment: .top) {
                            Text("The password of such a key is kept only with your passkeys, and this Mac can make the phone's copy only while the key is unlocked. "
                                + "Make ready asks a one-minute unlock of each in Terminal. Approve each with your passkey; the key is locked again at once. "
                                + "Without it, the phone gets its copy at the key's next unlock approved with a passkey.")
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            Spacer()
                            Button("Make ready…") {
                                do { try Phone.makeReady(); ready.error = nil } catch { ready.error = error.localizedDescription }
                            }
                        }
                        if let e = ready.error {
                            Label(e, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            Panel(title: "Changing the list") {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(alignment: .top) {
                        Text("This needs your admin password, on purpose: then a program running as you, or an AI agent, "
                            + "cannot add a passkey of its own. It happens in Terminal, where you compare each code with the one the page shows.")
                            .font(.callout).fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        VStack(alignment: .trailing, spacing: 6) {
                            Button("Add a passkey…") { store.showAddPasskey = true }
                            Button("Add an iPhone…") { store.showAddPhone = true }
                        }
                    }
                    CommandRow("sudo secondkey trust add", note: "accept passkeys the broker has")
                    CommandRow("sudo secondkey trust remove CODE", note: "stop accepting one")
                    CommandRow("sudo secondkey admin phone remove NAME", note: "take an iPhone away")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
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
                Label("This Mac accepts no passkey yet, and a new one is added with one you already have. "
                    + "The first one comes from the set-up: sudo /Library/SecondKey/setup.sh add-phone",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            } else {
                Text("For another phone, another Mac or a hardware key. You need a passkey you already have, and your Mac password.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if names.count > 1 {
                    Picker("For", selection: Binding(get: { name }, set: { s.name = $0 })) {
                        ForEach(names, id: \.self) { Text($0).tag($0) }
                    }
                    .frame(maxWidth: 260)
                }
                HStack(alignment: .top, spacing: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("1. Open Terminal here. It asks for your Mac password and prints a code. Leave that window open.")
                        Button(s.opened ? "Open Terminal again" : "Open Terminal") { open() }
                            .buttonStyle(.borderedProminent)
                        Text("2. On a device that has a passkey already, open the Passkeys page (the QR code leads there), "
                            + "then Add a passkey. Type the code and tap Add with passkey. You get a link that works once, for ten minutes.")
                        Text("3. Open that link on the new device and make the passkey there.")
                        Text("4. The Terminal window now shows the new passkey's code. If the page shows the same, answer y. "
                            + "Your yes is what lets this Mac unlock on its approvals.")
                    }
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                    if let site = store.site {
                        VStack(spacing: 6) {
                            QRCode(text: site + "/passkeys")
                            Button("Open it on this Mac") { store.openSite() }.controlSize(.small)
                        }
                    }
                }
                Text("The app never sees your password or either code. A code you did not ask for adds nothing by itself.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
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
            PageHeader(title: "Agent", about: "The local agent holds this Mac's keys and checks every approval itself.")
            ServicesPanel()
            Panel(title: "Details") {
                detail("Name in the policy", store.agentName)
                Divider()
                if let n = store.macName {
                    detail("Called", n)
                    Divider()
                }
                detail("Broker", store.broker)
                Divider()
                detail("Approval pages", store.site)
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
                    .buttonStyle(.borderless).help("Copy")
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
            if let n = note { Text(n).font(.caption).foregroundStyle(.secondary) }
            Spacer()
            Button { copyToPasteboard(cmd) } label: { Image(systemName: "doc.on.doc") }
                .buttonStyle(.borderless).help("Copy")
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
