// The Approvers page: everything that can approve an unlock on this Mac, in one place, one row
// each: passkeys, this Mac's Touch ID, other Macs (those that approve for this one, and those
// this one approves for) and iPhones. The list is the Mac's own (rule 12): the app shows it,
// and takes an entry off it only as an administrator. It adds nothing to it: adding is done
// in a terminal, where a code is compared.

import SwiftUI

// One entry of the list this Mac accepts, by what it is. The broker names a Mac's Touch ID
// "Touch ID on NAME" and an iPhone's Face ID "Face ID on NAME" (wire.MacApprover,
// wire.PhoneApprover), and a passkey's name has no space in it.
struct Approver: Identifiable, Hashable {
    enum Kind { case passkey, thisMac, otherMac, phone }
    let kind: Kind
    let name: String
    let code: String
    var id: String { code + name }

    init(_ entry: AcceptedPasskey, here: String?) {
        let a = entry.approver
        code = entry.code
        if a.hasPrefix("Face ID on ") {
            (kind, name) = (.phone, String(a.dropFirst("Face ID on ".count)))
        } else if a.hasPrefix("Touch ID on ") {
            let n = String(a.dropFirst("Touch ID on ".count))
            (kind, name) = (n == here ? .thisMac : .otherMac, n)
        } else {
            (kind, name) = (.passkey, a)
        }
    }

    // A code as this Mac's list shows it: groups of four hex digits, in either case.
    static func validCode(_ c: String) -> Bool { Check.whole(c, "^[0-9A-Fa-f]{4}(-[0-9A-Fa-f]{4}){1,9}$") }

    // What removes it, as the installed secondkey takes it. An iPhone is removed at the broker
    // too, which takes it off this Mac's list as well; anything else only off this Mac's list,
    // by its code. Nil for a name or a code the app will not put in a command.
    func removal(service: Bool) -> [String]? {
        if kind == .phone && service { return Phone.validName(name) ? ["admin", "phone", "remove", name] : nil }
        return Self.validCode(code) ? ["trust", "remove", code] : nil
    }
}

extension Store {
    var approvers: [Approver] { accepts.map { Approver($0, here: agentName) } }
    // The local agent is the installed service: its list belongs to its own account, so a
    // change to it takes an administrator.
    var agentIsService: Bool { serviceOverride ?? (client.path == AgentClient.systemSocket) }

    // Takes an approver off this Mac's list. It only takes access away, so it needs no code
    // compared, only an administrator. Returns what went wrong, if anything.
    func removeApprover(_ a: Approver) async -> String? {
        guard let args = a.removal(service: agentIsService) else {
            return "This name or code has unexpected characters, so it cannot be removed here. Remove it in Terminal: secondkey trust list"
        }
        do {
            if agentIsService {
                try runAsAdmin(args, prompt: "SecondKey wants to remove an approver from this Mac.")
            } else {
                let r = await Program.run(args, socket: client.path, timeout: 20)
                if !r.ok { throw ProvisionError.failed(r.output) }
            }
        } catch ProvisionError.cancelled {
            return nil
        } catch {
            return error.localizedDescription
        }
        await refresh()
        return nil
    }
}

// Which approver the question before removing is about, and what went wrong. An object, not
// @State (see LoginItemState).
final class RemoveAsk: ObservableObject {
    @Published var who: Approver?
    @Published var error: String?
}

extension View {
    // The question before an approver is removed, the same wherever a row offers Remove.
    func removeApproverDialog(_ ask: RemoveAsk, store: Store) -> some View {
        confirmationDialog(ask.who.map { "Remove \($0.name)?" } ?? "",
                           isPresented: Binding(get: { ask.who != nil }, set: { if !$0 { ask.who = nil } }), titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                guard let a = ask.who else { return }
                Task { ask.error = await store.removeApprover(a) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(ask.who.map { removeWords($0, passkeys: store.approvers.filter { $0.kind == .passkey }.count) } ?? "")
        }
    }
}

// What removing an approver does, and what it leaves.
func removeWords(_ a: Approver, passkeys: Int) -> String {
    switch a.kind {
    case .phone:
        return "This iPhone will no longer approve requests. Keys that are unlocked now stay unlocked until they lock. Requires an administrator password."
    case .otherMac, .thisMac:
        return "That Mac's Touch ID will no longer approve requests from this Mac. It stays on the approval site until it is removed on the Passkeys page. Requires an administrator password."
    case .passkey:
        return (passkeys <= 1 ? "This is the only passkey on this Mac. Keys cannot be unlocked until another is added. " : "")
            + "This passkey will no longer approve requests from this Mac. It stays on the approval site until it is removed on the Passkeys page. Requires an administrator password."
    }
}

// The steps a sheet of this page shows; which sheet is open.
final class ApproverSheets: ObservableObject {
    @Published var touchID = false
    @Published var accept = false
    // The Mac this one approves for whose steps are shown, by its row's id.
    @Published var mac: String?
}

// A way an approver reaches this Mac: none for Touch ID here, this Mac's own address (the
// approval site's, a Tailscale name in the usual set-up), or SecondKey's relay, which only
// the iPhone app can use.
enum Route: Hashable {
    case none
    case direct(tailscale: Bool)
    case relay

    var title: String {
        switch self {
        case .none: return "None needed"
        case .direct(let tailscale): return tailscale ? "Tailscale" : "Direct"
        case .relay: return "SecondKey"
        }
    }
}

// The widths of the table's columns, the same in its heading and in every row.
enum ApproverColumns {
    static let method: CGFloat = 168
    static let routes: CGFloat = 130
    static let code: CGFloat = 188
    static let actions: CGFloat = 60
    static let icon: CGFloat = 28
    static let gap: CGFloat = 10
}

// Everything that approves a request from this Mac, as one table: what it is, what it approves
// with, what it connects over, and its code. Under it, the connections themselves, with the
// one switch there is. A row never adds an approver: that stays where a code is compared.
struct ApproversPane: View {
    @EnvironmentObject var store: Store
    @StateObject private var ask = RemoveAsk()
    @StateObject private var sheets = ApproverSheets()
    @StateObject private var ready = MakeReadyState()
    @StateObject private var login = LoginItemState()
    @StateObject private var m = NotifyModel()

    private var passkeys: [Approver] { store.approvers.filter { $0.kind == .passkey } }
    private var macsIn: [Approver] { store.approvers.filter { $0.kind == .otherMac } }
    private var phones: [Approver] { store.approvers.filter { $0.kind == .phone } }

    private var host: String? { store.site.flatMap { URL(string: $0)?.host } }
    private var direct: Route { .direct(tailscale: host?.hasSuffix(".ts.net") == true) }
    // The iPhone app's ways: this Mac's address, and the relay while it is on.
    private var phoneRoutes: [Route] {
        guard let reach = store.notify?.reach, reach != "off" else { return [direct] }
        return [direct, .relay]
    }

    // The keys an iPhone cannot approve yet, by phone.
    private func waits(_ phone: String) -> [String] {
        store.keys.filter { ($0.phonesNext ?? []).contains(phone) }.map(\.name).sorted()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Approvers", about: "What can approve requests from this Mac, and how each connects to it.") {
                Menu {
                    Button { store.showAddPasskey = true } label: { Label("Passkey…", systemImage: "person.badge.key") }
                    Button { store.showAddPhone = true } label: { Label("iPhone with Face ID…", systemImage: "faceid") }
                    Divider()
                    Button { sheets.accept = true } label: { Label("Passkey from the Approval Site…", systemImage: "checkmark.shield") }
                } label: { Label("Add", systemImage: "plus") }
                .fixedSize()
            }
            if let e = ask.error {
                Callout(systemImage: "exclamationmark.triangle.fill", tint: .orange, text: e)
            }
            if passkeys.isEmpty {
                Callout(systemImage: "exclamationmark.triangle.fill", tint: .orange, text: "No passkeys. Add one to unlock keys on this Mac.")
            }
            VStack(alignment: .leading, spacing: 8) {
                RowList {
                    heading
                    Divider()
                    thisMac
                    ForEach(phones, id: \.self) { a in
                        Divider()
                        phone(a)
                    }
                    ForEach(macsIn, id: \.self) { a in
                        Divider()
                        ApproverLine(icon: "desktopcomputer", name: a.name, sub: "Mac", method: "Touch ID", routes: [direct], code: a.code) {
                            rowMenu(a)
                        } notes: { EmptyView() }
                    }
                    ForEach(passkeys, id: \.self) { a in
                        Divider()
                        ApproverLine(icon: "person.badge.key", name: a.name, sub: "Passkey", method: "Passkey on the approval site", routes: [direct], code: a.code) {
                            rowMenu(a)
                        } notes: { EmptyView() }
                    }
                }
                if let e = ready.error { Callout(systemImage: "exclamationmark.triangle.fill", tint: .orange, text: e) }
                Footnote("Each approver has a code. Before accepting one, check that the code matches the Passkeys page of the approval site.")
            }
            VStack(alignment: .leading, spacing: 8) {
                SectionTitle("Connections")
                RowList { connections }
            }
            if !macsOut.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    SectionTitle("Approving for other Macs")
                    RowList {
                        ForEach(Array(macsOut.enumerated()), id: \.element.id) { i, r in
                            if i > 0 { Divider() }
                            outRow(r)
                        }
                    }
                }
            }
        }
        .removeApproverDialog(ask, store: store)
        .sheet(isPresented: $sheets.touchID) { TouchIDSetupSheet(sheets: sheets).environmentObject(store) }
        .sheet(isPresented: $sheets.accept) { AcceptSheet(sheets: sheets) }
        .sheet(isPresented: Binding(get: { sheets.mac != nil }, set: { if !$0 { sheets.mac = nil } })) {
            if let r = macsOut.first(where: { $0.id == sheets.mac }) {
                OtherMacSetupSheet(row: r, code: store.touchID?.code ?? "", sheets: sheets)
            }
        }
    }

    // The names of the columns, over them.
    private var heading: some View {
        HStack(spacing: ApproverColumns.gap) {
            Text("Approver").frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, ApproverColumns.icon + ApproverColumns.gap)
            Text("Approves with").frame(width: ApproverColumns.method, alignment: .leading)
            Text("Connects over").frame(width: ApproverColumns.routes, alignment: .leading)
            Text("Code").frame(width: ApproverColumns.code, alignment: .leading)
            Color.clear.frame(width: ApproverColumns.actions, height: 1)
        }
        .font(.caption).foregroundStyle(.secondary)
        .padding(.horizontal, Look.inset).padding(.top, 9).padding(.bottom, 6)
    }

    private func rowMenu(_ a: Approver) -> some View {
        Menu {
            Button("Copy Code") { copyToPasteboard(a.code) }
            Divider()
            Button("Remove…", role: .destructive) { ask.error = nil; ask.who = a }
        } label: { Image(systemName: "ellipsis.circle") }
        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .help("Copy its code, or remove it from this Mac")
        .accessibilityLabel("Actions for \(a.name)")
    }

    // An iPhone with the app. What it cannot approve yet is said under its name, with the way
    // to make it ready.
    private func phone(_ a: Approver) -> some View {
        let w = waits(a.name)
        return ApproverLine(icon: "iphone", name: a.name, sub: w.isEmpty ? "iPhone" : "Not ready",
                            subTint: w.isEmpty ? .secondary : .orange,
                            method: "Face ID in the app", routes: phoneRoutes, code: a.code) {
            rowMenu(a)
        } notes: {
            if !w.isEmpty {
                HStack(spacing: 8) {
                    Text("Not ready: \(w.joined(separator: ", ")). Each is ready after one approval with a passkey.")
                        .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    Button("Make Keys Ready…") {
                        do { try Phone.makeReady(); ready.error = nil } catch { ready.error = error.localizedDescription }
                    }
                    .controlSize(.small)
                    .help("Requests a one-minute unlock of each key, in Terminal")
                }
            }
        }
    }

    // Touch ID on this Mac, as the first row: its switch, and under the row what a person
    // needs of it. Rule 11: who can approve once it is on is said at the switch, not behind a fold.
    private var thisMac: some View {
        let t = store.touchID
        let offered = t.map { !$0.allowed && !$0.approver } ?? false
        let all = store.keys.filter { $0.touchId != nil }
        let later = all.filter { $0.touchId != "ready" }
        let state: (String, Color) = {
            guard let t else { return ("Off", .secondary) }
            if offered { return ("Not active yet", .orange) }
            if t.approver { return ("On, for other Macs", .secondary) }
            if !later.isEmpty { return ("\(all.count - later.count) of \(all.count) keys ready", .orange) }
            return (all.isEmpty ? "On" : all.count == 1 ? "1 key ready" : "All \(all.count) keys ready", .secondary)
        }()
        return ApproverLine(icon: "touchid", name: "This Mac", sub: state.0, subTint: state.1, method: "Touch ID",
                            routes: t?.approver == true ? [direct] : [.none], code: offered ? nil : t?.code) {
            Toggle("Touch ID", isOn: Binding(
                get: { store.touchID != nil },
                set: { on in
                    // Touch ID approves only while this app runs: offer to open it at login.
                    if on && !login.on { login.set(true); login.byTouchID = login.on }
                    Task { await store.setTouchID(on) }
                }
            ))
            .settingSwitch()
            .accessibilityLabel("Approve with Touch ID on this Mac")
            .disabled(store.touchIDBusy)
            if let t, t.allowed {
                Menu {
                    Button("Test Touch ID") { Task { await m.testTouchID(store) } }.disabled(m.busy.contains("touch"))
                    Button("Copy Code") { copyToPasteboard(t.code) }
                } label: { Image(systemName: "ellipsis.circle") }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                .help("Checks that Touch ID works. Nothing is unlocked")
                .accessibilityLabel("Actions for Touch ID on this Mac")
            }
        } notes: {
            Text((t?.approver == true ? "This Mac has no keys of its own. " : "")
                 + "Anyone with a fingerprint on this Mac can approve any key.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if offered {
                HStack(spacing: 8) {
                    Text("Allow it with a passkey on the approval site.").font(.caption).foregroundStyle(.orange)
                    Button("Finish Setup…") { sheets.touchID = true }.controlSize(.small)
                }
            } else if !later.isEmpty {
                // No command makes them ready at once, as one does for an iPhone: each key's
                // page is a click away, where Unlock… starts the one approval it takes.
                Flow(leading: true) {
                    Text("Not ready:").foregroundStyle(.orange)
                    ForEach(later) { k in
                        Button(k.name) { store.selection = k.name }.buttonStyle(.link)
                            .help("Open \(k.name). After one approval with a passkey, Touch ID can approve it.")
                    }
                    Text("Each is ready after one approval with a passkey.").foregroundStyle(.orange)
                }
                .font(.caption)
            }
            if login.byTouchID {
                Text("Open at login was turned on, so the Touch ID window works after a restart.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if let e = store.touchIDError {
                Label(e, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(m.touch) { TestLineView(line: $0) }
        }
    }

    // The ways to this Mac, and who uses each: its own address, which is the approval site's
    // and in the usual set-up a Tailscale name, and SecondKey's relay for an iPhone that cannot
    // reach that address. The relay has the one switch. Rule 11, what the relay learns, is on
    // the switch's help and in the docs.
    @ViewBuilder private var connections: some View {
        let tailscale = direct == .direct(tailscale: true)
        VStack(alignment: .leading, spacing: 10) {
            DeviceRow(icon: "network", title: direct.title,
                      kind: "Used by the approval site, other Macs and the iPhone app" + (tailscale ? ". Each needs Tailscale on." : "."),
                      value: host) { EmptyView() }
            if let reach = store.notify?.reach {
                Divider()
                DeviceRow(icon: "arrow.triangle.swap", title: "SecondKey's server",
                          kind: tailscale ? "Used by the iPhone app only, when Tailscale is off on the iPhone" : "Used by the iPhone app only, when it cannot reach this Mac directly",
                          value: reach == "up" ? "Connected" : reach == "down" ? "Not connected" : "Off",
                          tint: reach == "down" ? .orange : .secondary, dim: reach == "off") {
                    AdminNote(short: true)
                    Toggle("SecondKey's server", isOn: Binding(get: { reach != "off" }, set: { want in
                        Task { await m.switchReach(store, on: want) }
                    }))
                    .settingSwitch()
                    .disabled(m.working)
                    .help("Requests pass through SecondKey's server, encrypted. It can see when your iPhone and this Mac connect, and from which addresses, and nothing else. Requires an administrator password")
                }
                ForEach(m.reach) { TestLineView(line: $0) }
            }
        }
        .padding(.horizontal, Look.inset).padding(.vertical, 10)
    }

    // A Mac this one approves for: whether a passkey there allowed it, and the way to its page.
    private func outRow(_ r: OutMac) -> some View {
        HStack(spacing: 12) {
            IconTile(systemName: "desktopcomputer", size: ApproverColumns.icon)
            VStack(alignment: .leading, spacing: 2) {
                Text(r.shown).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                Text(r.pairedAs.map { "This Mac's Touch ID approves its requests · paired as \($0)" } ?? "This Mac's Touch ID approves its requests")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 12)
            Text(r.allowed ? "Allowed" : "Waiting").font(.callout).foregroundStyle(r.allowed ? Color.secondary : Color.orange)
            if !r.allowed { Button("Finish Setup…") { sheets.mac = r.id } }
            Menu {
                if let pane = r.pane { Button("Show Requests and Keys") { store.selection = pane } }
                Button("Setup Steps…") { sheets.mac = r.id }
            } label: { Image(systemName: "ellipsis.circle") }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .accessibilityLabel("Actions for \(r.shown)")
        }
        .padding(.horizontal, Look.inset).padding(.vertical, 9)
    }

    // The Macs this one approves for. Whether such a Mac accepted this one is on that Mac's own
    // list, which nothing tells this Mac.
    private var macsOut: [OutMac] {
        var out: [OutMac] = []
        var seen = Set<String>()
        // The Macs with a broker of their own (secondkey approve-for).
        for l in store.touchID?.links ?? [] {
            let mac = store.macs.first { $0.remote == true && $0.site == l.site }
            if let mac { seen.insert(mac.name) }
            out.append(OutMac(id: l.site, shown: mac?.shown ?? l.name, pairedAs: mac?.pairedAs != nil ? l.name : nil,
                              allowed: l.allowed, agent: l.agent, pane: mac.map { Pane.otherMac($0.name) }))
        }
        for mac in store.macs where !seen.contains(mac.name) {
            out.append(OutMac(id: mac.name, shown: mac.shown, pairedAs: mac.pairedAs, allowed: mac.allowed, agent: mac.agent,
                              pane: Pane.otherMac(mac.name)))
        }
        return out
    }
}

// A Mac this one's Touch ID approves for.
struct OutMac: Identifiable {
    let id: String
    let shown: String
    let pairedAs: String?
    let allowed: Bool
    // This Mac's name at that Mac's broker, which its Passkeys page shows.
    let agent: String?
    // The page of that Mac in this app, when it has one.
    let pane: String?
}

// One row of the table: who approves, with what, over what, its code, and what can be done
// with it. What is left to do for it is said under the row, in line with the name.
struct ApproverLine<Actions: View, Notes: View>: View {
    let icon: String
    let name: String
    let sub: String
    var subTint: Color = .secondary
    let method: String
    let routes: [Route]
    let code: String?
    @ViewBuilder var actions: Actions
    @ViewBuilder var notes: Notes

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: ApproverColumns.gap) {
                IconTile(systemName: icon, size: ApproverColumns.icon)
                VStack(alignment: .leading, spacing: 1) {
                    Text(name).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                    Text(sub).font(.caption).foregroundStyle(subTint).lineLimit(1).truncationMode(.tail)
                }
                .frame(minWidth: 96, maxWidth: .infinity, alignment: .leading)
                Text(method).font(.callout).lineLimit(1).frame(width: ApproverColumns.method, alignment: .leading)
                HStack(spacing: 4) {
                    ForEach(routes, id: \.self) { r in
                        switch r {
                        case .none: Text(r.title).font(.caption).foregroundStyle(.secondary)
                        case .direct: Pill(r.title, tint: .blue)
                        case .relay: Pill(r.title, tint: .purple)
                        }
                    }
                }
                .frame(width: ApproverColumns.routes, alignment: .leading)
                Text(code ?? "").font(.system(.callout, design: .monospaced)).textSelection(.enabled).lineLimit(1)
                    .frame(width: ApproverColumns.code, alignment: .leading)
                    .accessibilityLabel("Code " + (code ?? "")).accessibilityHidden(code == nil)
                HStack(spacing: 6) { actions }.frame(width: ApproverColumns.actions, alignment: .trailing)
            }
            if Notes.self != EmptyView.self {
                VStack(alignment: .leading, spacing: 4) { notes }
                    .padding(.leading, ApproverColumns.icon + ApproverColumns.gap)
            }
        }
        .padding(.horizontal, Look.inset).padding(.vertical, 9)
    }
}

// What is left before this Mac's Touch ID approves anything: a passkey allows it, on the approval site.
struct TouchIDSetupSheet: View {
    @EnvironmentObject var store: Store
    @ObservedObject var sheets: ApproverSheets

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Finish Touch ID setup").font(.title3.weight(.semibold))
            VStack(alignment: .leading, spacing: 10) {
                Step(n: 1) {
                    Text("Open the approval site and go to Passkeys.")
                    Button("Open Approval Site") { store.openSite() }.controlSize(.small).disabled(store.site == nil)
                }
                Step(n: 2) {
                    Text("Under Touch ID on the Mac, check that all five groups of this code match:")
                    CodeLine(store.touchID?.code ?? "", large: true)
                }
                Step(n: 3) { Text("Choose Allow with Passkey. Touch ID cannot approve until then.") }
            }
            HStack {
                Spacer()
                Button("Done") { sheets.touchID = false }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 470)
    }
}

// Accepting a passkey the broker has and this Mac does not: done in a terminal, as root, where
// its code is compared. The app only shows the command.
struct AcceptSheet: View {
    @ObservedObject var sheets: ApproverSheets

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Accept a passkey from the approval site").font(.title3.weight(.semibold))
            Text("Use this for a passkey that is on the approval site but not on this Mac. Run the command in Terminal, and check each code against the Passkeys page before answering y.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) { CommandText("sudo secondkey trust add") }
            HStack {
                Spacer()
                Button("Done") { sheets.accept = false }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 470)
    }
}

// The steps before this Mac's Touch ID approves for another Mac: a passkey there allows it,
// and that Mac accepts it. The second this Mac cannot see, so the sheet says so.
struct OtherMacSetupSheet: View {
    let row: OutMac
    let code: String
    @ObservedObject var sheets: ApproverSheets

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Approve requests from \(row.shown)").font(.title3.weight(.semibold))
            VStack(alignment: .leading, spacing: 10) {
                Step(n: 1) { Text("Open that Mac's approval site and go to Passkeys.") }
                Step(n: 2) {
                    Text("Under Touch ID on the Mac, find \(row.agent.map { "\u{201C}\($0)\u{201D}" } ?? "this Mac") and check that it shows this Mac's code:")
                    CodeLine(code, large: true)
                }
                Step(n: 3) { Text(row.allowed ? "Choose Allow with Passkey. Already done." : "Choose Allow with Passkey.") }
                Step(n: 4) {
                    Text("On that Mac, run this in Terminal and answer y to the same code:")
                    HStack(spacing: 8) { CommandText("sudo secondkey trust add") }
                }
            }
            Text("Step 4 cannot be checked from this Mac. If Touch ID here does not unlock keys there, do step 4.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Done") { sheets.mac = nil }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 480)
    }
}
