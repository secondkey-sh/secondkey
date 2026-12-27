// Adding servers to SecondKey: the one way in. Servers come from an ssh config (what `secondkey
// import --list` says, ssh's own reading of it) or are typed in by hand; each gets a key, new or
// existing; the plan goes into the policy through the administrator dialog; the agent makes the
// new keys; a passkey confirms them; then each server from a config has its entry renamed
// NAME-old and the key put on through it, and each typed in gets the key directly. These are the
// steps of `secondkey import --plan`, which the app runs.

import AppKit
import SwiftUI

struct ImportCandidate: Decodable, Identifiable {
    let alias: String
    let address: String?
    let port: Int?
    let user: String?
    let file: String?
    let jump: String?
    let key: String?
    let problem: String?
    let suggest: String?

    var id: String { alias }
    var importable: Bool { (problem ?? "").isEmpty && (jump ?? "").isEmpty && (key ?? "").isEmpty }
    var why: String {
        if let k = key, !k.isEmpty { return "already in SecondKey, key \(k)" }
        if let j = jump, !j.isEmpty { return "uses a jump host, which is not supported yet" }
        return problem ?? ""
    }
    var target: String {
        "\(user ?? "?")@\(address ?? "?")" + ((port ?? 22) == 22 ? "" : ":\(port ?? 22)")
    }
}

// note: why another file was read as text, without ssh.
private struct CandidateList: Decodable { let candidates: [ImportCandidate]; let note: String? }

// The plan as wire.ImportPlan reads it.
private struct PlanServer: Encodable { let name: String; let address: String; let port: Int; let user: String; let rename: Bool; let file: String? }
private struct PlanKey: Encodable {
    let name: String
    let users: [String]
    let max_ttl: String?
    let servers: [PlanServer]
}
private struct Plan: Encodable { let keys: [PlanKey] }

// A server typed in by hand.
struct ManualServer: Identifiable {
    let id = UUID()
    var name = ""
    var address = ""
    var port = "22"
    var user = "root"
}

// A chosen server, from either source.
struct Pick: Identifiable {
    let name: String
    let address: String
    let port: Int
    let user: String
    let file: String?  // the config entry it came from; nil when typed in
    let suggest: String
    var id: String { name }
}

@MainActor
final class AddState: ObservableObject {
    enum Phase { case servers, keys, confirm, install, done }
    enum Source: Hashable { case config, hand, git }
    enum GitSite: Hashable { case github, gitlab, other }
    @Published var phase = Phase.servers
    @Published var source = Source.hand
    // Checking the chosen entries with ssh before the keys step, and what that changed.
    @Published var checking = false
    // The keys are being made, after the administrator dialog: no second run beside it.
    @Published var working = false
    @Published var checkNotes: [String] = []
    @Published var loading = false
    @Published var loaded = false
    @Published var candidates: [ImportCandidate] = []
    @Published var chosen: Set<String> = []
    @Published var manual: [ManualServer] = [ManualServer()]
    @Published var keyOf: [String: String] = [:]
    @Published var maxTTL = 7200
    // A git host: which, its address for another, and the key's name.
    @Published var gitSite = GitSite.github
    @Published var gitAddress = ""
    @Published var gitKey = "github"
    @Published var config: String?
    @Published var error: String?
    @Published var output: Output?
    @Published var supported: Bool?
    // How many entries ssh has resolved, of how many.
    @Published var progress: (done: Double, total: Double)?
    var presetKey: String?
    var planKeys: [String] = []
    // Every server of the plan with its key, to say at the end which of them are done.
    var planServers: [PlannedServer] = []

    var planPath: String {
        let home = ProcessInfo.processInfo.environment["SECONDKEY_HOME"]
            ?? (NSHomeDirectory() as NSString).appendingPathComponent(".secondkey")
        return (home as NSString).appendingPathComponent("import-plan.json")
    }

    func load(socket: String) async {
        loading = true
        error = nil
        defer { loading = false; loaded = true }
        if supported == nil {
            let h = await Program.run(["import", "--help"], socket: socket, timeout: 10)
            supported = h.output.contains("secondkey import")
        }
        guard supported == true else { return }
        // The list from the files' text: instant. ssh is asked only about the ones chosen.
        var args = ["import", "--list", "--fast"]
        if let c = config { args += ["--config", c] }
        progress = nil
        var r = await Program.runSplit(args, socket: socket, timeout: 60) { _ in }
        if !r.ok && r.err.contains("-fast") {
            // A secondkey from before --fast: ssh reads every entry, with progress if it can.
            args = args.filter { $0 != "--fast" } + ["--progress"]
            r = await Program.runSplit(args, socket: socket, timeout: 120) { line in
                self.takeProgress(line)
            }
            if !r.ok && r.err.contains("-progress") {
                r = await Program.runSplit(args.filter { $0 != "--progress" }, socket: socket, timeout: 120) { _ in }
            }
        }
        guard r.ok, let data = r.out.data(using: .utf8),
              let list = try? JSONDecoder().decode(CandidateList.self, from: data) else {
            error = (r.err + r.out).isEmpty ? "Could not read the ssh config." : r.err + r.out
            return
        }
        candidates = list.candidates
        chosen = []
    }

    // "progress DONE TOTAL", as ssh resolves each entry.
    nonisolated func takeProgress(_ line: String) {
        let f = line.split(separator: " ")
        if f.count == 3, f[0] == "progress", let d = Double(f[1]), let n = Double(f[2]), n > 0 {
            Task { @MainActor in self.progress = (d, n) }
        }
    }

    // Asks ssh about the chosen entries, as it would connect: what the files' text did not show
    // (a Match block, a token, an Include order) can change the address, port or user, and these
    // go into the policy. Replaces what was read from the text, and says what changed.
    func check(socket: String) async -> Bool {
        let names = candidates.filter { chosen.contains($0.alias) }.map(\.alias)
        checkNotes = []
        guard !names.isEmpty else { return true }
        checking = true
        progress = nil
        defer { checking = false }
        var args = ["import", "--list", "--only", names.joined(separator: ","), "--progress"]
        if let c = config { args += ["--config", c] }
        let r = await Program.runSplit(args, socket: socket, timeout: 120) { line in self.takeProgress(line) }
        if !r.ok && r.err.contains("-only") { return true } // a secondkey from before --only: the text is all there is
        guard r.ok, let data = r.out.data(using: .utf8), let list = try? JSONDecoder().decode(CandidateList.self, from: data) else {
            error = (r.err + r.out).isEmpty ? "ssh could not read the chosen entries." : r.err + r.out
            return false
        }
        if let n = list.note, !n.isEmpty { checkNotes.append(n + ".") }
        for got in list.candidates {
            guard let i = candidates.firstIndex(where: { $0.alias == got.alias }) else { continue }
            let was = candidates[i]
            if !got.importable {
                chosen.remove(got.alias)
                checkNotes.append("\(got.alias) skipped: \(got.why)")
            } else if was.address != got.address || was.port != got.port || was.user != got.user {
                checkNotes.append("\(got.alias): ssh connects as \(got.target), not \(was.target) as written in the file")
            }
            candidates[i] = got
        }
        return true
    }

    // The chosen servers, from the config and typed in, or why they cannot be taken.
    func picks(known: [HostAddr]) -> Result<[Pick], ProvisionError> {
        var out: [Pick] = []
        for c in candidates where chosen.contains(c.alias) {
            out.append(Pick(name: c.alias, address: c.address ?? "", port: c.port ?? 22, user: c.user ?? "",
                            file: c.file, suggest: c.suggest ?? c.alias.lowercased()))
        }
        for m in manual where !(m.name + m.address).trimmingCharacters(in: .whitespaces).isEmpty {
            let name = m.name.trimmingCharacters(in: .whitespaces), addr = m.address.trimmingCharacters(in: .whitespaces)
            let user = m.user.trimmingCharacters(in: .whitespaces)
            guard Check.name(name) else { return .failure(.badInput("Server name \"\(name)\" can contain only letters, digits, dots, dashes and underscores.")) }
            guard Check.address(addr) else { return .failure(.badInput("The address of \(name) must be a host name or an IPv4 address.")) }
            guard let port = Int(m.port.isEmpty ? "22" : m.port), (1...65535).contains(port) else {
                return .failure(.badInput("The port of \(name) must be a number from 1 to 65535."))
            }
            guard Check.user(user) else { return .failure(.badInput("The user of \(name) can contain only lowercase letters, digits, dots, dashes and underscores.")) }
            if let k = known.first(where: { $0.name == name }), k.address != addr || (k.port ?? 22) != port {
                return .failure(.badInput("SecondKey already has a server named \(name) at another address. Choose another name."))
            }
            out.append(Pick(name: name, address: addr, port: port, user: user, file: nil, suggest: name.lowercased()))
        }
        var seen = Set<String>()
        for p in out where !seen.insert(p.name).inserted {
            return .failure(.badInput("\(p.name) is selected twice."))
        }
        return out.isEmpty ? .failure(.badInput("Select or enter at least one server.")) : .success(out)
    }

    func proposeKeys(_ picks: [Pick]) {
        for p in picks where keyOf[p.name] == nil { keyOf[p.name] = presetKey ?? p.suggest }
    }

    // The keys the chosen servers would get, or why not.
    func plan(_ picks: [Pick], existing: [AgentKey]) -> Result<[(name: String, user: String, servers: [Pick], new: Bool)], ProvisionError> {
        var groups: [String: [Pick]] = [:]
        for p in picks {
            let k = (keyOf[p.name] ?? "").trimmingCharacters(in: .whitespaces)
            guard Check.name(k) else { return .failure(.badInput("\(p.name): \"\(k)\" is not a key name.")) }
            groups[k, default: []].append(p)
        }
        var out: [(String, String, [Pick], Bool)] = []
        for (name, servers) in groups.sorted(by: { $0.key < $1.key }) {
            // A key logs in to each server as that server's user. The key's own user, for the
            // policy file, is the one most of these servers have; the others are written with theirs.
            let counts = Dictionary(grouping: servers, by: \.user).mapValues(\.count)
            let user = counts.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key < $1.key }.first?.key ?? ""
            out.append((name, user, servers, !existing.contains { $0.name == name }))
        }
        return .success(out)
    }

    // The git host chosen, as a server, or why it cannot be taken. The address of another is
    // checked here, before it goes into the plan root reads.
    func gitServer(known: [HostAddr], keys: [AgentKey]) -> Result<(server: Pick, key: String), ProvisionError> {
        var name = "", address = "", port = 22
        switch gitSite {
        case .github: (name, address) = ("github.com", "github.com")
        case .gitlab: (name, address) = ("gitlab.com", "gitlab.com")
        case .other:
            let t = gitAddress.trimmingCharacters(in: .whitespaces).lowercased()
            let parts = t.split(separator: ":", omittingEmptySubsequences: false)
            address = String(parts.first ?? "")
            if parts.count == 2 {
                guard let p = Int(parts[1]), (1...65535).contains(p) else {
                    return .failure(.badInput("The port after the address must be a number from 1 to 65535."))
                }
                port = p
            }
            guard parts.count <= 2, Check.address(address) else {
                return .failure(.badInput("Enter the git host's address, such as git.example.com. Add :PORT if the port is not 22."))
            }
            name = port == 22 ? address : "\(address)-\(port)"
        }
        let key = gitKey.trimmingCharacters(in: .whitespaces)
        guard Check.name(name) else { return .failure(.badInput("\(name) cannot be used as a server name in SecondKey.")) }
        guard Check.name(key) else { return .failure(.badInput("A key name can contain letters, digits, dots, dashes and underscores.")) }
        if keys.contains(where: { $0.name == key }) {
            return .failure(.badInput("A key named \(key) already exists. Choose another name."))
        }
        if let k = keys.first(where: { ($0.hosts ?? []).contains { $0.name == name || ($0.address == address && ($0.port ?? 22) == port) } }) {
            return .failure(.badInput("Key \(k.name) is already for \(name). Add it to the account there from the key's page."))
        }
        // Your own entry of that name, if there is one, becomes NAME-old: your old way in.
        let file = candidates.first(where: { $0.alias == name })?.file
        return .success((Pick(name: name, address: address, port: port, user: "git", file: file, suggest: key), key))
    }

    // The key a git host gets by default: github, gitlab, or the first part of the address.
    func proposeGitKey() {
        switch gitSite {
        case .github: gitKey = "github"
        case .gitlab: gitKey = "gitlab"
        case .other:
            let a = gitAddress.trimmingCharacters(in: .whitespaces).lowercased()
            let first = a.split(separator: ".").first.map(String.init) ?? ""
            gitKey = first.isEmpty || first == "git" ? "git-host" : first
        }
    }

    // What a key of the plan opens, in words: "a, b as root; c as ubuntu".
    static func opens(_ servers: [Pick]) -> String {
        var order: [String] = []
        var names: [String: [String]] = [:]
        for s in servers {
            if names[s.user] == nil { order.append(s.user) }
            names[s.user, default: []].append(s.name)
        }
        return order.map { "\(names[$0]!.joined(separator: ", ")) as \($0)" }.joined(separator: "; ")
    }
}

struct AddServersSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @StateObject private var s: AddState

    // A state is given only to draw a later step (.claude/skills/app-ui).
    init(state: AddState? = nil) {
        _s = StateObject(wrappedValue: state ?? AddState())
    }

    private var known: [HostAddr] { store.keys.flatMap { $0.hosts ?? [] } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(title).font(.title2.weight(.semibold))
                Spacer()
                // A git host is its own choice in the + menu, so the sheet for one has no switch.
                if s.phase == .servers && s.source != .git {
                    Picker("Source", selection: $s.source) {
                        Text("Typed in").tag(AddState.Source.hand)
                        Text("From your ssh config").tag(AddState.Source.config)
                    }
                    .pickerStyle(.segmented).labelsHidden().fixedSize()
                }
            }
            switch s.phase {
            case .servers: s.source == .git ? AnyView(gitHost) : s.source == .config ? AnyView(fromConfig) : AnyView(byHand)
            case .keys: keysStep
            case .confirm: confirm
            case .install, .done: install
            }
            HStack {
                if let e = s.error {
                    Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.callout)
                        .fixedSize(horizontal: false, vertical: true).lineLimit(4)
                }
                Spacer()
                if s.working {
                    ProgressView().controlSize(.small)
                    Text("Creating the keys…").font(.caption).foregroundStyle(.secondary)
                }
                Button(s.phase == .done ? "Close" : "Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    .disabled(s.working)
                switch s.phase {
                case .servers:
                    if s.checking {
                        ProgressView().controlSize(.small)
                        Text(s.progress.map { "Checking with ssh: \(Int($0.done)) of \(Int($0.total))" } ?? "Checking with ssh…")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if s.source == .git {
                        Button("Add Key…") { applyGit() }
                            .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                            .disabled(s.working)
                    } else {
                        Button("Next: Keys") { toKeys() }
                            .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                            .disabled(s.checking)
                    }
                case .keys:
                    Button("Back") { s.error = nil; s.phase = .servers }.disabled(s.working)
                    Button("Add Servers…") { apply() }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                        .disabled(s.working)
                default: EmptyView()
                }
            }
        }
        .padding(20)
        // A git host's first step is two fields: as tall as they are. The lists of the other
        // steps take what a fixed height gives them.
        .frame(width: 780, height: s.source == .git && s.phase == .servers ? nil : 600)
        .fixedSize(horizontal: false, vertical: s.source == .git && s.phase == .servers)
        .onAppear {
            s.presetKey = store.addPresetKey
            s.source = store.addPresetGit ? .git : store.addPresetConfig ? .config : .hand
            store.addPresetGit = false
            store.addPresetConfig = false
        }
        .task(id: s.source) {
            // A git host looks in the ssh config too, for an entry of its name to rename. It does
            // without one, so a config that cannot be read says nothing there.
            if s.source != .hand && !s.loaded { await s.load(socket: store.client.path) }
            if s.source == .git { s.error = nil }
        }
        .onReceive(store.$keys) { keys in
            // On to the servers once every new key of the plan is confirmed.
            if s.phase == .confirm, !s.planKeys.isEmpty,
               s.planKeys.allSatisfy({ n in keys.contains { $0.name == n && $0.status == "ready" } }) {
                Task { await runInstall() }
            }
        }
    }

    private var title: String {
        if let k = s.presetKey { return "Add servers to \(k)" }
        return s.source == .git ? "Add GitHub or GitLab" : "Add servers"
    }

    // Step 1 for a git host: which, and the key's name. There is no step 2: a git host gets a
    // key of its own, as git.
    private var gitHost: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("A key on this Mac for git push and pull. Once it is confirmed with a passkey, SecondKey copies its public key "
                + "and opens the git host's page for a new SSH key, to paste it there.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Git host").foregroundStyle(.secondary)
                    Picker("Git host", selection: $s.gitSite) {
                        Text("GitHub").tag(AddState.GitSite.github)
                        Text("GitLab").tag(AddState.GitSite.gitlab)
                        Text("Another").tag(AddState.GitSite.other)
                    }
                    .pickerStyle(.segmented).labelsHidden().fixedSize()
                }
                if s.gitSite == .other {
                    GridRow {
                        Text("Address").foregroundStyle(.secondary)
                        TextField("git.example.com", text: $s.gitAddress).textFieldStyle(.roundedBorder).frame(width: 280)
                            .accessibilityLabel("Address")
                    }
                }
                GridRow {
                    Text("Key").foregroundStyle(.secondary)
                    TextField("github", text: $s.gitKey).textFieldStyle(.roundedBorder).frame(width: 180)
                        .accessibilityLabel("Key")
                }
            }
            Text("An unlock covers every repository the account can reach. SecondKey cannot see which one git uses. "
                + "The old key keeps working until it is removed from the account there.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
        .onChange(of: s.gitSite) { _, _ in s.proposeGitKey() }
        .onChange(of: s.gitAddress) { _, _ in s.proposeGitKey() }
    }

    // Step 1, from a config: which servers.
    private var fromConfig: some View {
        VStack(alignment: .leading, spacing: 10) {
            if s.loading {
                if let p = s.progress {
                    ProgressView(value: p.done, total: p.total) {
                        Text("Reading the ssh config: \(Int(p.done)) of \(Int(p.total)) entries").foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: 420)
                } else {
                    HStack { ProgressView().controlSize(.small); Text("Reading the ssh config…").foregroundStyle(.secondary) }
                }
                Text("ssh looks up each host name. A name that does not resolve, such as one behind a VPN that is off, takes a few seconds.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Spacer()
            } else if s.supported == false {
                UpdateOffer(reason: "Reading your ssh config requires a newer version of SecondKey.")
                Spacer()
            } else {
                HStack {
                    Text("From \(s.config ?? "~/.ssh/config"). ssh checks the selected servers at the next step. "
                        + "Each entry is renamed NAME-old so that ssh NAME goes through SecondKey. NAME-old still connects as before.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Other File…") { otherFile() }.controlSize(.small)
                    Button(s.chosen.count == s.candidates.filter(\.importable).count ? "None" : "All") {
                        let all = Set(s.candidates.filter(\.importable).map(\.alias))
                        s.chosen = s.chosen == all ? [] : all
                    }
                    .controlSize(.small)
                }
                List {
                    ForEach(s.candidates) { c in
                        HStack(spacing: 10) {
                            Toggle("", isOn: Binding(
                                get: { s.chosen.contains(c.alias) },
                                set: { if $0 { s.chosen.insert(c.alias) } else { s.chosen.remove(c.alias) } }))
                                .labelsHidden().disabled(!c.importable)
                                .accessibilityLabel(c.importable ? "Add \(c.alias)" : "\(c.alias): \(c.why)")
                            VStack(alignment: .leading, spacing: 1) {
                                Text(c.alias).fontWeight(.medium).foregroundStyle(c.importable ? .primary : .secondary)
                                Text(c.target).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if !c.importable {
                                Text(c.why).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }
                    }
                }
                .listStyle(.bordered(alternatesRowBackgrounds: true))
                Text("\(s.chosen.count) selected. To add servers manually as well, switch to Typed in.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    // Step 1, by hand.
    private var byHand: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("For servers that are not in your ssh config. The key is added to each server using your own ssh, logged in as its user.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 8) {
                GridRow {
                    Text("Name").font(.caption).foregroundStyle(.secondary)
                    Text("Address").font(.caption).foregroundStyle(.secondary)
                    Text("Port").font(.caption).foregroundStyle(.secondary)
                    Text("User").font(.caption).foregroundStyle(.secondary)
                    Text("")
                }
                ForEach($s.manual) { $m in
                    GridRow {
                        TextField("web1", text: $m.name).frame(width: 170).accessibilityLabel("Name")
                        TextField("203.0.113.10", text: $m.address).frame(minWidth: 200).accessibilityLabel("Address")
                        TextField("22", text: $m.port).frame(width: 60).accessibilityLabel("Port")
                        TextField("root", text: $m.user).frame(width: 110).accessibilityLabel("User")
                        Button { s.manual.removeAll { $0.id == m.id } } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless).disabled(s.manual.count == 1)
                            .help("Remove this row")
                            .accessibilityLabel(m.name.isEmpty ? "Remove this row" : "Remove \(m.name)")
                    }
                    .textFieldStyle(.roundedBorder)
                }
            }
            Button { s.manual.append(ManualServer()) } label: { Label("Add Another Server", systemImage: "plus") }
                .buttonStyle(.borderless)
            if !s.chosen.isEmpty {
                Text("Plus \(s.chosen.count) selected from your ssh config.").font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
        }
    }

    // Step 2: which key for each server.
    private var keysStep: some View {
        let picks = (try? s.picks(known: known).get()) ?? []
        return VStack(alignment: .leading, spacing: 10) {
            Text("Choose a key for each server. Servers can share a key, new or existing, even when their users differ.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Text("Propose:").foregroundStyle(.secondary)
                Button("By Name Prefix") { for p in picks { s.keyOf[p.name] = p.suggest } }
                Button("One per Server") { for p in picks { s.keyOf[p.name] = p.name.lowercased() } }
                Menu("All to an Existing Key") {
                    ForEach(store.keys) { k in
                        Button("\(k.name) (as \((k.users ?? []).joined(separator: ", ")))") { for p in picks { s.keyOf[p.name] = k.name } }
                    }
                }
                .fixedSize()
                Spacer()
                Text("New keys unlock for up to").foregroundStyle(.secondary)
                Picker("Longest unlock of new keys", selection: $s.maxTTL) {
                    ForEach([1800, 3600, 7200, 14400, 28800], id: \.self) { Text(formatDuration($0)).tag($0) }
                }
                .labelsHidden().fixedSize()
            }
            .controlSize(.small)
            List {
                ForEach(picks) { p in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(p.name).fontWeight(.medium)
                            Text("\(p.user)@\(p.address)" + (p.port == 22 ? "" : ":\(p.port)") + (p.file == nil ? "  typed in" : ""))
                                .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text("key").font(.caption).foregroundStyle(.secondary)
                        TextField("key", text: Binding(get: { s.keyOf[p.name] ?? "" }, set: { s.keyOf[p.name] = $0 }))
                            .textFieldStyle(.roundedBorder).frame(width: 190)
                            .accessibilityLabel("Key for \(p.name)")
                        let k = (s.keyOf[p.name] ?? "").trimmingCharacters(in: .whitespaces)
                        Text(store.keys.contains { $0.name == k } ? "existing" : "new")
                            .font(.caption).foregroundStyle(.secondary).frame(width: 50, alignment: .leading)
                    }
                }
            }
            .listStyle(.bordered(alternatesRowBackgrounds: true))
            if !s.checkNotes.isEmpty {
                Label(s.checkNotes.joined(separator: "\n"), systemImage: "info.circle")
                    .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if case .success(let groups) = s.plan(picks, existing: store.keys) {
                Text(groups.map { "\($0.name) (\($0.new ? "new" : "existing")): \(AddState.opens($0.servers))" }
                    .joined(separator: "\n"))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(5)
            }
        }
    }

    private var confirm: some View {
        // One key at a time: the guide is for the first that still waits, and the list shows them all.
        let next = s.planKeys.first { n in store.keys.first { $0.name == n }?.status != "ready" }
        return VStack(alignment: .leading, spacing: 12) {
            if s.planKeys.count > 1 {
                Text("Confirm each new key with a passkey. The servers are set up automatically afterwards.")
                    .fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(s.planKeys, id: \.self) { n in
                        let k = store.keys.first { $0.name == n }
                        HStack {
                            Image(systemName: k?.status == "ready" ? "checkmark.circle.fill" : "circle.dotted")
                                .foregroundStyle(k?.status == "ready" ? .green : .secondary)
                                .accessibilityLabel(k?.status == "ready" ? "Confirmed" : "Not confirmed yet")
                            Text(n).fontWeight(n == next ? .semibold : .regular)
                            Spacer()
                            Text(keyCode(k?.fingerprint) ?? "…").font(.system(.body, design: .monospaced))
                        }
                    }
                }
                .frame(maxWidth: 360)
            }
            if let next { ConfirmGuide(name: next) }
            HStack {
                if s.planKeys.count == 1 {
                    Text("The servers are set up automatically afterwards.").font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Continue Without Waiting") { Task { await runInstall() } }
            }
            Spacer()
        }
    }

    private var install: some View {
        InstallOutcome(servers: s.planServers, out: s.output,
                       retry: { Task { await runInstall() } })
    }

    private func otherFile() {
        let panel = NSOpenPanel()
        panel.title = "Choose an ssh config"
        panel.showsHiddenFiles = true
        panel.directoryURL = URL(fileURLWithPath: (NSHomeDirectory() as NSString).appendingPathComponent(".ssh"))
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let u = panel.url else { return }
        s.config = u.path
        s.loaded = false
        Task { await s.load(socket: store.client.path) }
    }

    private func toKeys() {
        s.error = nil
        Task {
            guard await s.check(socket: store.client.path) else { return }
            switch s.picks(known: known) {
            case .success(let p):
                s.proposeKeys(p)
                s.phase = .keys
            case .failure(let e):
                s.error = e.localizedDescription
            }
        }
    }

    // The policy through the administrator dialog, then the new keys, then the servers.
    private func apply() {
        s.error = nil
        let picks: [Pick]
        switch s.picks(known: known) {
        case .success(let p): picks = p
        case .failure(let e): s.error = e.localizedDescription; return
        }
        let groups: [(name: String, user: String, servers: [Pick], new: Bool)]
        switch s.plan(picks, existing: store.keys) {
        case .success(let g): groups = g
        case .failure(let e): s.error = e.localizedDescription; return
        }
        let plan = Plan(keys: groups.map { g in
            PlanKey(name: g.name, users: [g.user], max_ttl: g.new ? "\(s.maxTTL / 60)m" : nil, servers: g.servers.map {
                PlanServer(name: $0.name, address: $0.address, port: $0.port, user: $0.user, rename: $0.file != nil, file: $0.file)
            })
        })
        let count = groups.reduce(0) { $0 + $1.servers.count }
        run(plan, groups: groups, prompt: "SecondKey wants to add \(count) servers, with the keys \(groups.map(\.name).joined(separator: ", ")).")
    }

    // A git host: one new key, as git, for one server.
    private func applyGit() {
        s.error = nil
        switch s.gitServer(known: known, keys: store.keys) {
        case .failure(let e):
            s.error = e.localizedDescription
        case .success(let (server, key)):
            let plan = Plan(keys: [PlanKey(name: key, users: ["git"], max_ttl: "8h", servers: [
                PlanServer(name: server.name, address: server.address, port: server.port, user: "git", rename: server.file != nil, file: server.file),
            ])])
            run(plan, groups: [(key, "git", [server], true)],
                prompt: "SecondKey wants to add a key for git on \(server.name), called \(key).")
        }
    }

    // The plan into the policy through the administrator dialog, then the new keys, then the
    // passkey, then the servers.
    private func run(_ plan: Plan, groups: [(name: String, user: String, servers: [Pick], new: Bool)], prompt: String) {
        guard !s.working else { return }
        s.working = true
        do {
            try store.importPlan(plan, path: s.planPath, prompt: prompt)
        } catch {
            s.working = false
            s.error = error.localizedDescription
            return
        }
        s.planKeys = groups.filter(\.new).map(\.name)
        s.planServers = groups.flatMap { g in g.servers.map { PlannedServer(name: $0.name, key: g.name, git: g.user == "git") } }
        store.makingKeys(s.planKeys)
        Task {
            defer { s.working = false }
            await store.refresh()
            let r = await Program.run(["import", "--plan", s.planPath, "--keys"], socket: store.client.path, timeout: 120)
            if !r.ok {
                s.error = r.output
                return
            }
            await store.refresh()
            if s.planKeys.isEmpty {
                await runInstall()
            } else {
                s.phase = .confirm
            }
        }
    }

    private func runInstall() async {
        guard s.phase != .install else { return }
        s.phase = .install
        let cmd = ["import", "--plan", s.planPath, "--install"]
        let git = s.planServers.contains(where: \.git)
        s.output = Output(text: git
                          ? "The public key is on the clipboard, and the git host's page for a new SSH key is open in the browser. "
                            + "Paste the key there and save it. SecondKey waits up to five minutes for the git host to accept it."
                          : "Adding the keys to the servers…", ok: true, running: true, commands: [cmd])
        let r = await Program.run(cmd, socket: store.client.path, timeout: 900)
        s.output = Output(text: r.output, ok: r.ok, running: false, commands: [cmd])
        s.phase = .done
        await store.refresh()
    }
}

struct PlannedServer: Identifiable, Hashable {
    let name: String
    let key: String
    var git = false  // a git host: the person adds the key on the site
    var id: String { name }

    // What `secondkey import --install` said about this server: nil when it accepts its key,
    // else why it is not done, in a few words.
    func problem(in text: String) -> String? {
        let mine = text.split(separator: "\n").filter { $0.hasPrefix(name + ": ") }.map { String($0.dropFirst(name.count + 2)) }
        if let l = mine.first(where: { $0.hasPrefix("the line was written, but") }) { return String(l) }
        if mine.contains(where: { $0.hasPrefix("not done") }) { return "your own ssh could not log in" }
        if let l = mine.first(where: { $0.hasPrefix("not on ") }) {
            return String(l) + ": add its public key to the account there, then click Try Again"
        }
        if mine.contains(where: { $0.hasPrefix("done;") }) { return nil }
        if text.contains("key \(key) is not confirmed yet") { return "its key \(key) is not confirmed yet" }
        return "not done"
    }
}

// The last step of adding servers: which servers accept their key, which do not and what to
// do about them, and under that what the commands said.
struct InstallOutcome: View {
    let servers: [PlannedServer]
    let out: Output?
    let retry: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let out, !out.running {
                let failed = servers.filter { $0.problem(in: out.text) != nil }
                if out.ok && failed.isEmpty {
                    Label("Done", systemImage: "checkmark.circle.fill").font(.headline).foregroundStyle(.green)
                    Text(servers.allSatisfy(\.git)
                         ? "The site accepts the key. git now goes through SecondKey, and the first git command in each app requires an approval. Remove the old key from the account there once this one works."
                         : "Every server accepts its key. ssh NAME now goes through SecondKey. The old entry is NAME-old.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } else {
                    Label(failed.isEmpty ? "Not finished"
                          : "Not finished: \(failed.count) of \(servers.count == 1 ? "1 server" : "\(servers.count) servers") \(failed.count == 1 ? "needs" : "need") attention",
                          systemImage: "exclamationmark.triangle.fill")
                        .font(.headline).foregroundStyle(.orange)
                }
                if !out.ok || !failed.isEmpty {
                    HStack {
                        Text(servers.allSatisfy(\.git)
                             ? "Add the public key on the git host, then try again. It can be copied on the key's page in this app."
                             : "A server that asks for a password, or that ssh has not connected to before, needs an answer in Terminal.")
                            .font(.callout).fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button("Open in Terminal") { try? Program.openInTerminal(out.commands) }
                        Button("Try Again", action: retry).buttonStyle(.borderedProminent)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                }
                // With many servers the list scrolls, so the buttons stay in sight. Those that
                // still need the person come first.
                let rows = failed + servers.filter { $0.problem(in: out.text) == nil }
                ScrollView {
                    VStack(alignment: .leading, spacing: 5) {
                        ForEach(rows) { s in
                            let why = s.problem(in: out.text)
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Image(systemName: why == nil ? "checkmark.circle.fill" : "xmark.circle.fill")
                                    .foregroundStyle(why == nil ? Color.green : .orange)
                                    .accessibilityLabel(why == nil ? "Done" : "Not done")
                                Text(s.name).fontWeight(.medium)
                                Text(why ?? "accepts key \(s.key)").foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: CGFloat(rows.count) * 24)
                Text("Command output").font(.caption).foregroundStyle(.secondary).padding(.top, 4)
            } else {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(servers.allSatisfy(\.git) ? "Waiting for the git host to accept the key" : "Adding the keys to the servers").font(.headline)
                }
            }
            if let out {
                ScrollView {
                    Text(out.text).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(minHeight: 90)
                .padding(8)
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 6))
            }
            Spacer(minLength: 0)
        }
    }
}
