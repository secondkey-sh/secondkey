// The Keys and Servers pages. Keys lists every key with its state; a click opens its page.
// Servers lists every server SecondKey knows, the keys that open it, and every place it is
// written down, from `secondkey servers --json`: the broker, SecondKey's ssh_config, and the
// person's ssh configs (their NAME-old, a clashing entry, or another name for the same address).

import SwiftUI

struct KeysPane: View {
    @EnvironmentObject var store: Store

    // What can be used now comes first, then what waits, then the rest by name.
    private var sorted: [AgentKey] {
        func rank(_ k: AgentKey) -> Int {
            if k.isUnlocked { return 0 }
            if k.isPending { return 1 }
            return k.status == "ready" || k.status == nil ? 2 : 3
        }
        return store.serverKeys.sorted { (rank($0), $0.name) < (rank($1), $1.name) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Keys", about: "Each key opens its servers, and only while it is unlocked for the program that asked.")
            if store.serverKeys.isEmpty && store.loaded {
                Text("No key for a server yet. Add servers with +, from your ssh config or typed in; each gets a key.")
                    .foregroundStyle(.secondary)
            } else {
                RowList {
                    ForEach(Array(sorted.enumerated()), id: \.element.name) { i, k in
                        if i > 0 { Divider() }
                        KeyRow(key: k)
                    }
                }
            }
        }
    }
}

// One key in the list, in three columns that start at the same place in every row: the key
// and its state, what it opens, and the one thing to do with it now.
struct KeyRow: View {
    @EnvironmentObject var store: Store
    let key: AgentKey

    static let opensWidth: CGFloat = 300
    static let actionWidth: CGFloat = 112

    var body: some View {
        HStack(spacing: 12) {
            KeyIcon(key: key).font(.title3)
            VStack(alignment: .leading, spacing: 2) {
                Text(key.name).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                Text(state).font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1).truncationMode(.tail)
                if let who {
                    Text(who).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(serversText).lineLimit(1).truncationMode(.tail)
                Text(usersText).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
            }
            .font(.callout)
            .frame(width: Self.opensWidth, alignment: .leading)
            // The same width with or without a button, so the columns line up.
            HStack(spacing: 0) { action }.frame(width: Self.actionWidth, alignment: .trailing)
            Image(systemName: "chevron.right").foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
        .contentShape(Rectangle())
        .onTapGesture { store.selection = key.name }
    }

    // Unlocked: Lock. Waiting: Withdraw. New: Confirm…. Locked and ready: Connect. Each fills the column, so
    // the buttons are one size down the list.
    @ViewBuilder private var action: some View {
        if key.isUnlocked {
            Button { Task { await store.lock(key: key.name) } } label: {
                Label("Lock", systemImage: "lock.fill").frame(maxWidth: .infinity)
            }
            .tint(.orange)
            .help(Words.lockKeyHelp)
            .disabled(store.busy.contains(key.name))
        } else if key.isPending {
            Button { Task { await store.lock(key: key.name) } } label: { Text("Withdraw").frame(maxWidth: .infinity) }
                .disabled(store.busy.contains(key.name))
        } else if key.status == "unconfirmed" {
            // The key's page leads through confirming it with a passkey in Safari.
            Button { store.selection = key.name } label: { Text("Confirm…").frame(maxWidth: .infinity) }
                .help("Opens the key's page, which leads you through confirming it with your passkey")
        } else if key.status == "ready" && key.isSign {
            SignFilesButton(key: key, fill: true)
        } else if key.status == "ready" {
            ConnectButton(key: key, fill: true)
        }
    }

    private var state: String {
        let unlocks = key.allUnlocks
        if unlocks.count == 1 { return "Unlocked · \(roughLeft(store.secondsLeft(key))) left" }
        return stateWords(key, left: store.secondsLeft(key), detail: false)
    }

    // The program a single unlock is for, on a line of its own so that neither is cut short.
    private var who: String? {
        let unlocks = key.allUnlocks
        guard unlocks.count == 1 else { return nil }
        return "for " + programParts(unlocks[0].who).name
    }

    private var serversText: String {
        if key.isCloud { return key.cloudWords }
        if key.isSign { return "Signs files" }
        let names = key.hostNames
        if names.count <= 2 { return names.joined(separator: ", ") }
        return "\(names[0]), \(names[1]) and \(names.count - 2) more"
    }

    private var usersText: String {
        if key.isCloud { return key.cloud?.isStored == true ? "for the aws command" : "no access key stored yet" }
        if key.isSign { return "as " + key.signNamespaces.joined(separator: ", ") }
        if key.usersDiffer { return "each as its own user" }
        let u = key.users ?? []
        return u.isEmpty ? "" : "as " + u.joined(separator: ", ")
    }
}

// What `secondkey servers --json` says.
struct ServerEntry: Decodable, Hashable {
    let alias: String
    let file: String
    let line: Int
    let clash: Bool?
}

struct ServerRecord: Decodable, Identifiable {
    let name: String
    let address: String
    let port: Int
    let keys: [String]
    let users: [String]
    let generated: Int
    let entries: [ServerEntry]?
    // Why SecondKey leaves the name out of its ssh_config: it means another place on this Mac.
    // held_at is the address to say yes to.
    var held: String?
    var held_at: String?
    var id: String { name }
}

private struct ServerList: Decodable {
    let servers: [ServerRecord]
    let others: [ImportCandidate]?
    let ssh_config: String?
}

@MainActor
final class ServersState: ObservableObject {
    @Published var servers: [ServerRecord] = []
    @Published var others: [ImportCandidate] = []
    @Published var generatedFile = ""
    @Published var loading = false
    @Published var error: String?
    @Published var supported: Bool?

    func load(socket: String) async {
        loading = true
        defer { loading = false }
        let r = await Program.run(["servers", "--json"], socket: socket, timeout: 60)
        guard r.ok, let data = r.output.data(using: .utf8),
              let list = try? JSONDecoder().decode(ServerList.self, from: data) else {
            supported = !r.output.contains("unknown command") && !r.output.contains("usage: secondkey <command>")
            if supported == true { error = r.output.isEmpty ? "Could not read the servers." : r.output }
            return
        }
        supported = true
        error = nil
        servers = list.servers
        others = list.others ?? []
        generatedFile = list.ssh_config ?? ""
    }
}

// Which servers the Servers page shows, and in what order. Kept between visits, in this Mac's
// settings for the app.
enum ServerShow: String, CaseIterable, Identifiable {
    case all, attention, open
    var id: String { rawValue }
}

enum ServerOrder: String, CaseIterable, Identifiable {
    case name, key, address
    var id: String { rawValue }
    var words: String {
        switch self {
        case .name: return "Name"
        case .key: return "Key"
        case .address: return "Address"
        }
    }
}

enum ServerFilter {
    // Every word typed is found in the server's name, its address, a key that opens it or a
    // user it is opened as, whatever the case.
    static func matches(_ s: ServerRecord, _ query: String) -> Bool {
        let words = query.lowercased().split(whereSeparator: \.isWhitespace)
        let hay = ([s.name, s.address] + s.keys + s.users).map { $0.lowercased() }
        return words.allSatisfy { w in hay.contains { $0.contains(w) } }
    }

    // Some program can log in to it now: a key that opens it is unlocked, for it.
    static func isOpen(_ s: ServerRecord, _ keys: [AgentKey]) -> Bool {
        keys.contains { s.keys.contains($0.name) && $0.isUnlocked && $0.opens(s.name) }
    }

    static func shows(_ s: ServerRecord, _ show: ServerShow, _ keys: [AgentKey]) -> Bool {
        switch show {
        case .all: return true
        case .attention: return ServerWritten.warning(s) != nil
        case .open: return isOpen(s, keys)
        }
    }

    static func apply(_ servers: [ServerRecord], query: String, show: ServerShow, order: ServerOrder,
                      keys: [AgentKey]) -> [ServerRecord] {
        // Names in the order a person reads them: web2 before web10.
        func sortKey(_ r: ServerRecord) -> [String] {
            switch order {
            case .name: return [r.name]
            case .key: return [r.keys.sorted().first ?? "", r.name]
            case .address: return [r.address, String(r.port), r.name]
            }
        }
        return servers.filter { matches($0, query) && shows($0, show, keys) }.sorted { a, b in
            for (x, y) in zip(sortKey(a), sortKey(b)) where x != y {
                return x.localizedStandardCompare(y) == .orderedAscending
            }
            return false
        }
    }
}

struct ServersPane: View {
    @EnvironmentObject var store: Store
    @StateObject private var s = ServersState()
    @AppStorage("serversShow") private var show = ServerShow.all
    @AppStorage("serversOrder") private var order = ServerOrder.name

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Servers", about: "Every server SecondKey opens, and the keys that open it.") {
                if s.loading { ProgressView().controlSize(.small) }
                Button { Task { await s.load(socket: store.client.path) } } label: { Image(systemName: "arrow.clockwise") }
                    .help("Read the ssh configs again")
            }
            if s.supported == false {
                UpdateOffer(reason: "Where each server is written down needs a newer SecondKey than the one installed.")
                fallback
            } else if let e = s.error {
                Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.callout)
            }
            if !servers.isEmpty {
                let shown = ServerFilter.apply(servers, query: store.serverQuery, show: show, order: order, keys: store.keys)
                finder(shown: shown.count)
                if shown.isEmpty {
                    HStack(spacing: 10) {
                        Text(show == .all ? "No server matches \u{201C}\(store.serverQuery)\u{201D}." : "No server here matches.")
                            .foregroundStyle(.secondary)
                        Button("Show all") {
                            store.serverQuery = ""
                            show = .all
                        }
                    }
                } else {
                    RowList {
                        ForEach(Array(shown.enumerated()), id: \.element.name) { i, srv in
                            if i > 0 { Divider() }
                            ServerCard(server: srv, generatedFile: s.generatedFile)
                        }
                    }
                }
            }
            if !s.others.isEmpty {
                HStack(spacing: 10) {
                    Image(systemName: "tray.and.arrow.down").foregroundStyle(.secondary)
                    Text("\(s.others.count) more in your ssh config are not in SecondKey.")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button { store.addServers(fromConfig: true) } label: { Label("Add from your ssh config…", systemImage: "plus") }
                }
                .padding(.horizontal, 12).padding(.vertical, 9)
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator.opacity(0.6)))
            }
        }
        .task { await s.load(socket: store.client.path) }
    }

    // The search, what to show and the order, on one line above the list, with how many of
    // all the servers are shown when that is not all of them.
    private func finder(shown: Int) -> some View {
        let all = servers
        let attention = all.filter { ServerWritten.warning($0) != nil }.count
        let open = all.filter { ServerFilter.isOpen($0, store.keys) }.count
        return HStack(spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Search by name, address, key or user", text: $store.serverQuery)
                    .textFieldStyle(.plain)
                if !store.serverQuery.isEmpty {
                    Button { store.serverQuery = "" } label: { Image(systemName: "xmark.circle.fill") }
                        .buttonStyle(.borderless).foregroundStyle(.secondary)
                        .help("Clear the search")
                }
            }
            .padding(.horizontal, 8).padding(.vertical, 5)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 7))
            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(.separator.opacity(0.6)))
            if shown != all.count {
                Text("\(shown) of \(all.count)").font(.callout).foregroundStyle(.secondary).monospacedDigit().fixedSize()
            }
            Picker("Show", selection: $show) {
                Text("All servers (\(all.count))").tag(ServerShow.all)
                Text("Need attention (\(attention))").tag(ServerShow.attention)
                Text("Open now (\(open))").tag(ServerShow.open)
            }
            .fixedSize()
            .help("Need attention: an entry of yours mixes with SecondKey's or goes around it, or the server is not in SecondKey's ssh_config yet. Open now: a key that opens it is unlocked for it.")
            Picker("Order by", selection: $order) {
                ForEach(ServerOrder.allCases) { Text($0.words).tag($0) }
            }
            .fixedSize()
        }
    }

    // Git hosts are on the Git page: nobody logs in to them. What a key signs files as is no
    // server at all, and is on that key's page.
    private var servers: [ServerRecord] {
        let none = Set(store.keys.filter { $0.isGit || $0.isSign }.map(\.name))
        return s.servers.filter { srv in srv.keys.isEmpty || !srv.keys.allSatisfy(none.contains) }
    }

    // With an older secondkey: the servers from the keys, without where they are written.
    private var fallback: some View {
        RowList {
            ForEach(store.serverKeys.filter { !$0.isSign }) { k in
                ForEach(k.hosts ?? [], id: \.self) { h in
                    ServerLine(name: h.name, address: serverAddress(h.address, h.port)) {
                        Text("key \(k.name)").font(.caption).foregroundStyle(.secondary)
                        if k.status == "ready" { ConnectButton(key: k, servers: [h.name]).controlSize(.small) }
                        Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                    }
                    .padding(.horizontal, 12).padding(.vertical, 8)
                    .contentShape(Rectangle())
                    .onTapGesture { store.selection = Pane.server(h.name) }
                }
            }
        }
    }
}

// One server on the Servers page, in the same three columns as a key on the Keys page: the
// server and its address, the key that opens it and as whom, and Connect. What needs attention
// is one orange line under the address. A click opens the server's page, with where it is
// written down and what can change for it.
struct ServerCard: View {
    @EnvironmentObject var store: Store
    let server: ServerRecord
    let generatedFile: String

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: placeIcon(server.name)).foregroundStyle(.secondary).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(server.name).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                Text(serverAddress(server.address, server.port))
                    .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
                if let w = ServerWritten.warning(server) {
                    Label(w, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
                        .lineLimit(1).truncationMode(.tail)
                        .help("The server's page shows where it is written down")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    ForEach(server.keys, id: \.self) { k in
                        Button(k) { store.selection = k }
                            .buttonStyle(.link).lineLimit(1).truncationMode(.middle)
                            .help("Open key \(k)")
                    }
                }
                Text("as " + server.users.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            .font(.callout)
            .frame(width: KeyRow.opensWidth, alignment: .leading)
            HStack(spacing: 0) { ServerConnectButton(server: server.name, keyNames: server.keys, fill: true) }
                .frame(width: KeyRow.actionWidth, alignment: .trailing)
            Image(systemName: "chevron.right").foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .onTapGesture { store.selection = Pane.server(server.name) }
    }
}

// One server's page: the keys that open it and as whom, what can change for this server alone,
// and where it is written down. What a key does on all its servers, its times and who may ask,
// stays on the key's page.
struct ServerPane: View {
    @EnvironmentObject var store: Store
    let server: String
    @StateObject private var s = ServersState()

    // Git hosts have no page: nobody logs in to them.
    private var keys: [AgentKey] {
        store.keys.filter { k in !k.isGit && !k.isSign && k.hostNames.contains(server) }
    }
    private var record: ServerRecord? { s.servers.first { $0.name == server } }
    private var address: String {
        if let r = record { return serverAddress(r.address, r.port) }
        let h = keys.lazy.compactMap { $0.hosts?.first { $0.name == self.server } }.first
        return serverAddress(h?.address, h?.port)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: placeIcon(server)).font(.title).foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(server).font(.title.weight(.semibold)).lineLimit(1).truncationMode(.middle)
                    Text(address).font(.system(.body, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Spacer()
                if !keys.isEmpty { ServerConnectButton(server: server, keyNames: keys.map(\.name)).controlSize(.large) }
            }
            if keys.isEmpty {
                Text("No key on this Mac opens \(server) now.").foregroundStyle(.secondary)
            } else {
                Panel(title: keys.count == 1 ? "The key that opens it" : "The keys that open it") {
                    ForEach(Array(keys.enumerated()), id: \.element.name) { i, k in
                        if i > 0 { Divider() }
                        ServerKeyRow(key: k, server: server)
                    }
                }
            }
            if let r = record {
                Panel(title: "Where it is written down") {
                    if let w = ServerWritten.warning(r) {
                        Label(w, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
                    }
                    ServerWritten(server: r, generatedFile: s.generatedFile)
                    if r.held != nil { ServerUseName(server: r) { await s.load(socket: store.client.path) } }
                }
            }
        }
        .task { await s.load(socket: store.client.path) }
    }
}

// One key on a server's page: its state, as whom it logs in there, and what can change for this
// server alone: a key of its own, or out of this key. The same sheets as on the key's page.
struct ServerKeyRow: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let server: String

    private var others: [String] { key.hostNames.filter { $0 != server } }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 12) {
                KeyIcon(key: key).font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Button(key.name) { store.selection = key.name }
                        .buttonStyle(.link).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                        .help("Open key \(key.name): how long it unlocks, who may ask, its other servers")
                    Text(stateWords(key, left: store.secondsLeft(key), detail: false))
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .leading, spacing: 2) {
                    Text(key.isCloud ? "for the aws command" : "as " + key.usersOn(server).joined(separator: ", "))
                    if let acc = key.accounts?[server] {
                        Text("account \(acc)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            .help("What \(server) said when this Mac logged in with the key")
                    }
                }
                .font(.callout)
                .frame(width: KeyRow.opensWidth, alignment: .leading)
            }
            Text(othersWords).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let why = notOffered {
                Text(why).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else {
                HStack(spacing: 8) {
                    if MoveServer.offered(key, server, keys: store.keys) { MoveServerButton(key: key, server: server, labelled: true) }
                    if RemoveServerButton.offered(key) { RemoveServerButton(key: key, server: server, labelled: true) }
                    if others.isEmpty && RotateKeyButton.offered(key) { RotateKeyButton(key: key, server: server) }
                }
            }
            if let n = store.notes[key.name] { NoteBanner(note: n) { store.notes[key.name] = nil } }
            if let out = store.outputs[key.name], out.kind == .remove { OutputBox(key: key.name, out: out) }
        }
        .disabled(store.busy.contains(key.name))
    }

    private var othersWords: String {
        if others.isEmpty { return "It is the only server of \(key.name): Rotate gives it a new key, and on another key \(key.name) is deleted." }
        let list = others.count <= 3 ? others.joined(separator: ", ") : "\(others[0]), \(others[1]) and \(others.count - 2) more"
        return "\(key.name) also opens \(list)."
    }

    // Why nothing can change here for this server, in words; nil when something can.
    private var notOffered: String? {
        if key.isCloud { return nil }
        if key.byLabel == true { return "\(key.name) names its servers by label in the policy: change that in the policy file." }
        if key.added?.contains(server) == true {
            return "\(server) was added to \(key.name) on the approval pages: take it out there, with your passkey."
        }
        return nil
    }
}

// Rotate, for a key with one server, on that server's page: the same question and the same
// `secondkey key rotate` as on the key's page.
struct RotateKeyButton: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let server: String
    @StateObject private var ask = Shown()

    static func offered(_ key: AgentKey) -> Bool {
        !key.isGit && !key.noServers && key.status != "missing" && key.status != "unconfirmed"
    }

    var body: some View {
        Button { ask.value = true } label: { Label("Rotate \(key.name)…", systemImage: "arrow.triangle.2.circlepath") }
            .help("Replace \(key.name) with a new key, under the same name")
            .disabled(store.busy.contains(key.name) || store.removalGuarded == false)
            .confirmationDialog("Replace the key \(key.name) with a new one?", isPresented: $ask.value, titleVisibility: .visible) {
                Button("Rotate") {
                    Task {
                        await store.removeAction(key.name, ["key", "rotate", key.name], doing: "Checking your own access, then making a new key…",
                                                 forceLabel: "Rotate anyway")
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("The old key stops working at once. You confirm the new one with your passkey, then put it on \(server) with your own ssh, "
                    + "which is checked first." + (key.needsAdmin == true ? " This asks for an administrator." : ""))
            }
    }
}

// For a server whose name means another place on this Mac: SecondKey takes the name only after a
// yes to the address shown. The same as `secondkey servers use`, which refuses another address.
struct ServerUseName: View {
    @EnvironmentObject var store: Store
    let server: ServerRecord
    let done: () async -> Void
    @State private var asking = false
    @State private var working = false
    @State private var failed: String?

    private var at: String { server.held_at ?? "" }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Until you say yes, ssh \(server.name) goes where it did before, not through SecondKey. If you did not add this server, leave it: somebody else may have changed what the broker says.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Button("Use this name for \(at)…") { asking = true }.disabled(working || at.isEmpty)
                if working { ProgressView().controlSize(.small) }
            }
            if let failed { Text(failed).font(.caption).foregroundStyle(.red).textSelection(.enabled) }
        }
        .confirmationDialog("Send \(server.name) to \(at)?", isPresented: $asking) {
            Button("Use the Name") { Task { await use() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("On this Mac \(server.held ?? "the name means another place"). From then on ssh, git and other programs go to \(at) when they are told \(server.name).")
        }
    }

    private func use() async {
        working = true
        defer { working = false }
        let r = await Program.run(["servers", "use", server.name, "--at", at], socket: store.client.path, timeout: 60)
        failed = r.ok ? nil : (r.output.isEmpty ? "The name could not be changed." : r.output)
        await done()
    }
}

// Every place a server is written down: the broker's policy, SecondKey's own ssh_config, and
// the person's own entries, which may mix with SecondKey's or go around it.
struct ServerWritten: View {
    let server: ServerRecord
    let generatedFile: String

    private var entries: [ServerEntry] { server.entries ?? [] }

    // What needs attention, in a few words; the server's page has every place in full.
    static func warning(_ server: ServerRecord) -> String? {
        let entries = server.entries ?? []
        // Entries of the person's own that mix with SecondKey's or go around it.
        let warnings = entries.filter { $0.clash == true || $0.alias != server.name + "-old" }
        if server.held != nil { return "its name is already taken here" }
        if server.generated == 0 { return "not in SecondKey's ssh_config yet" }
        let clash = warnings.filter { $0.clash == true }.count, around = warnings.count - clash
        if clash > 0 { return "your own entry of the same name mixes with SecondKey's" }
        if around > 0 { return around == 1 ? "1 other way in goes around SecondKey" : "\(around) other ways in go around SecondKey" }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            record("building.columns", "In the broker's policy", nil, .secondary)
            if server.generated > 0 {
                record("doc.text", "\(short(generatedFile)):\(server.generated)", "SecondKey's own, rewritten as keys change", .secondary)
            } else if let why = server.held {
                record("hand.raised", "Left out of SecondKey's ssh_config", why.replacingOccurrences(of: NSHomeDirectory() + "/", with: "~/"), .orange)
            } else {
                record("doc.text", "Not in SecondKey's ssh_config yet", "it is written when the key is confirmed", .orange)
            }
            ForEach(entries, id: \.self) { e in entry(e) }
        }
    }

    @ViewBuilder private func entry(_ e: ServerEntry) -> some View {
        if server.held != nil, e.alias == server.name {
            record("person", "\(short(e.file)):\(e.line) as \(e.alias)", "where the name goes now", .secondary)
        } else if e.clash == true {
            record("exclamationmark.triangle", "\(short(e.file)):\(e.line) as \(e.alias)",
                   "the same name as SecondKey's entry, so the two mix: rename it \(e.alias)-old", .orange)
        } else if e.alias == server.name + "-old" {
            record("person", "\(short(e.file)):\(e.line) as \(e.alias)", "your old way in", .secondary)
        } else {
            record("arrow.triangle.branch", "\(short(e.file)):\(e.line) as \(e.alias)",
                   "another name for this server, which goes around SecondKey", .orange)
        }
    }

    private func record(_ icon: String, _ text: String, _ note: String?, _ tint: Color) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: icon).foregroundStyle(tint).frame(width: 16)
            Text(text).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            if let note { Text(note).font(.caption).foregroundStyle(.secondary) }
        }
    }

    private func short(_ p: String) -> String {
        let h = NSHomeDirectory()
        return p.hasPrefix(h + "/") ? "~" + p.dropFirst(h.count) : p
    }
}
