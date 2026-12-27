// The pages for what a key is for when that is not servers: git hosts, cloud accounts, files to
// sign. One card each, the same card on every one of these pages: what it is, who can use it
// now, and what to do about it. And Unlock…, which asks for an unlock for every program, the
// only kind this app can ask for: it will not use the key itself.

import SwiftUI

extension Store {
    var gitKeys: [AgentKey] { keys.filter(\.isGit) }
    var cloudKeys: [AgentKey] { keys.filter(\.isCloud) }
    var signKeys: [AgentKey] { keys.filter(\.isSign) }
    // The keys for servers one logs in to: what the Servers page and Connect are about.
    var serverKeys: [AgentKey] { keys.filter { !$0.isGit && !$0.noServers } }

    // The list a key's page belongs to, for the way back and for which row of the sidebar
    // stays lit: the list it was opened from, or else the page of its kind.
    func home(of key: AgentKey) -> String {
        if let from = keyFrom, Pane.lists.contains(from) { return from }
        return Pane.kind(of: key)
    }
}

extension Pane {
    static let lists: Set<String> = [keys, servers, git, cloud, signing, map]

    static func kind(of key: AgentKey) -> String {
        if key.isGit { return git }
        if key.isCloud { return cloud }
        if key.isSign { return signing }
        return keys
    }

    static func title(_ pane: String) -> String {
        switch pane {
        case git: return "Git"
        case cloud: return "Cloud"
        case signing: return "Signing"
        case servers: return "Servers"
        case map: return "Map"
        default: return "Keys"
        }
    }
}

// What a person calls the git host at an address.
func gitSiteName(_ address: String?) -> String {
    switch (address ?? "").lowercased() {
    case "github.com", "ssh.github.com": return "GitHub"
    case "gitlab.com", "altssh.gitlab.com": return "GitLab"
    default: return address ?? ""
    }
}

// A time left for a list: "7 h 40 min", "12 min", "under a minute". No seconds: a list is not
// a countdown.
func roughLeft(_ seconds: Int) -> String {
    let s = max(seconds, 0)
    if s < 60 { return "under a minute" }
    if s < 3600 { return "\(s / 60) min" }
    if s >= Day.seconds { return s / 3600 % 24 == 0 ? "\(s / Day.seconds) d" : "\(s / Day.seconds) d \(s / 3600 % 24) h" }
    return s / 60 % 60 == 0 ? "\(s / 3600) h" : "\(s / 3600) h \(s / 60 % 60) min"
}

// A page with nothing on it yet: what would be here, and the one way to add it.
struct EmptyKind: View {
    let text: String
    let add: String
    let action: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(text).foregroundStyle(.secondary)
            Button(action: action) { Label(add, systemImage: "plus") }.buttonStyle(.borderedProminent)
        }
    }
}

struct GitPane: View {
    @EnvironmentObject var store: Store

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Git", about: "Keys for git push and pull. When an app first needs a key, it requests an unlock for that app only.") {
                if !store.gitKeys.isEmpty {
                    Button { store.addGitHost() } label: { Label("Add…", systemImage: "plus") }
                }
            }
            if store.gitKeys.isEmpty && store.loaded {
                EmptyKind(text: "No keys for git hosts.", add: "Add GitHub or GitLab…") { store.addGitHost() }
            } else {
                ForEach(store.gitKeys) { k in
                    let host = k.hosts?.first
                    AccessCard(key: k, icon: "arrow.triangle.branch", title: gitSiteName(host?.address), subtitle: gitSubtitle(k),
                               locked: "Locked") { EmptyView() }
                }
                // Rule 11.
                Footnote("An unlock covers every repository the account can reach. "
                         + "A key used before keeps working until it is removed from the account at the git host.")
            }
        }
    }

    // "github.com · account octocat · key github"
    private func gitSubtitle(_ key: AgentKey) -> String {
        var parts: [String] = []
        if let h = key.hosts?.first {
            if gitSiteName(h.address) != h.address { parts.append(serverAddress(h.address, h.port)) }
            if let a = key.accounts?[h.name] { parts.append("account \(a)") }
        }
        parts.append("key \(key.name)")
        return parts.joined(separator: " · ")
    }
}

// What a person calls a cloud, from the name a key's record gives it. An older local agent
// names none, and knew only AWS.
func cloudName(_ cloud: String?) -> String {
    if (cloud ?? "").isEmpty { return CloudKind.aws.name }
    return CloudKind.named(cloud)?.name ?? cloud ?? ""
}

// The Cloud page: the accounts at each cloud, one card each, under the cloud's name. AWS,
// Azure and DigitalOcean can be added today; another cloud gets its group here, not a page of its own. Nothing
// logs in to an account, so there is no Connect and no server: the cloud's own command asks
// SecondKey for credentials.
struct CloudPane: View {
    @EnvironmentObject var store: Store

    // The clouds there are accounts for, by name, each with its keys.
    private var clouds: [(name: String, keys: [AgentKey])] {
        let by = Dictionary(grouping: store.cloudKeys) { cloudName($0.cloud?.cloud) }
        return by.keys.sorted().map { ($0, by[$0]!) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Cloud", about: "Keys for cloud accounts. A command that needs one requests an unlock.") {
                if !store.cloudKeys.isEmpty { addMenu.fixedSize() }
            }
            if store.cloudKeys.isEmpty && store.loaded {
                VStack(alignment: .leading, spacing: 10) {
                    Text("No cloud accounts.").foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        Button { store.addAWS() } label: { Label("Add AWS Account…", systemImage: "plus") }.buttonStyle(.borderedProminent)
                        Button { store.addAzure() } label: { Label("Add Azure Sign-In…", systemImage: "plus") }
                        Button { store.addDigitalOcean() } label: { Label("Add DigitalOcean Token…", systemImage: "plus") }
                    }
                }
            } else {
                ForEach(clouds, id: \.name) { c in
                    VStack(alignment: .leading, spacing: 8) {
                        SectionTitle(c.name)
                        ForEach(c.keys) { k in
                            AccessCard(key: k, icon: "cloud", title: CloudPane.title(k), subtitle: subtitle(k),
                                       locked: k.cloud?.isStored == true ? "Locked" : "No \(k.cloudKind?.kept ?? "access key") stored") { EmptyView() }
                        }
                        // Rule 13: what an unlock gives away, said on the page, for each cloud there.
                        Footnote(CloudPane.notProtected(c.keys.first?.cloudKind))
                    }
                }
            }
        }
    }

    // One way in for every cloud that can be added.
    private var addMenu: some View {
        Menu {
            Button("AWS Account…") { store.addAWS() }
            Button("Azure Sign-In…") { store.addAzure() }
            Button("DigitalOcean Token…") { store.addDigitalOcean() }
        } label: { Label("Add", systemImage: "plus") }
    }

    // "Account 111122223333", "Tenant 1111…", "Team 1111…": the cloud's own word for it.
    static func title(_ key: AgentKey) -> String {
        let word = key.cloudKind?.word.split(separator: " ").last.map(String.init) ?? "account"
        return word.prefix(1).uppercased() + word.dropFirst() + " " + (key.cloud?.account ?? "")
    }

    static func notProtected(_ kind: CloudKind?) -> String {
        let covers = kind == .digitalOcean ? "An unlock covers everything the API token can do in the team."
            : kind == .azure ? "An unlock covers everything the signed-in person can do in the tenant with az."
            : "An unlock covers everything the access key can do in the account."
        return covers + " " + Caveat.of(kind)
    }

    // "profile aws-prod · eu-central-1 · role Admin", or for Azure who signed in.
    private func subtitle(_ key: AgentKey) -> String {
        if key.isAzure || key.isDigitalOcean {
            var parts = ["key \(key.name)"]
            if let who = key.cloud?.identity, !who.isEmpty { parts.insert(who, at: 0) }
            return parts.joined(separator: " · ")
        }
        var parts = ["profile \(key.name)"]
        if let r = key.cloud?.region, !r.isEmpty { parts.append(r) }
        if let r = key.cloud?.role, !r.isEmpty { parts.append("role \(r)") }
        return parts.joined(separator: " · ")
    }
}

// The Signing page: one card for each key that signs files. Such a key logs in nowhere.
struct SigningPane: View {
    @EnvironmentObject var store: Store

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Signing", about: "Keys that sign files, like ssh-keygen. Signing files requests an unlock that only that command can use.") {
                if !store.signKeys.isEmpty {
                    Button { store.addSign() } label: { Label("Add…", systemImage: "plus") }
                }
            }
            if store.signKeys.isEmpty && store.loaded {
                EmptyKind(text: "No signing keys.", add: "Add Signing Key…") { store.addSign() }
            } else {
                ForEach(store.signKeys) { k in
                    AccessCard(key: k, icon: "signature", title: k.name, subtitle: "signs as " + k.signNamespaces.joined(separator: ", "),
                               locked: "Locked") {
                        if k.status == "ready" { SignFilesButton(key: k) }
                    }
                }
                // Rule 14.
                Footnote("An unlock is for a time, not for a file, and the approver does not see the files. "
                    + "A signature cannot be taken back, and the key cannot be backed up.")
            }
        }
    }
}

// One key on a page of its kind: what it is for, who can use it now, and what to do about it.
struct AccessCard<Extra: View>: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let icon: String
    let title: String
    let subtitle: String
    // The state of a key that is ready and locked, in a word or a few.
    let locked: String
    // Buttons of this kind alone, before Details.
    @ViewBuilder var extra: Extra

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 14) {
                IconTile(systemName: icon, tint: key.isUnlocked ? .orange : .accentColor, size: 44).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.title3.weight(.semibold)).lineLimit(1)
                    Text(subtitle).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 12)
                extra
                Button("Details") { store.selection = key.name }
                    .help("Fingerprint, settings, and replacing or removing the key")
            }
            Divider()
            if key.allUnlocks.isEmpty && key.allWaiting.isEmpty {
                HStack(spacing: 8) {
                    KeyIcon(key: key)
                    Text(lockedText).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 8)
                    Group {
                        if key.status == "unconfirmed" {
                            // The key's page leads through confirming it with a passkey in Safari.
                            Button { store.selection = key.name } label: { Text("Confirm…").frame(maxWidth: .infinity) }
                                .help("Open the key's page to confirm it with a passkey")
                        } else if key.status == "missing" {
                            Button { Task { await store.createKey(key.name) } } label: { Text("Create Key").frame(maxWidth: .infinity) }
                                .help("Creates the key in this Mac's Secure Enclave")
                        } else {
                            UnlockButton(key: key)
                        }
                    }
                    .frame(width: KeyRow.actionWidth)
                }
            }
            ForEach(key.allUnlocks) { u in
                let left = store.secondsLeft(u)
                HStack(spacing: 8) {
                    Image(systemName: "lock.open.fill").foregroundStyle(.orange).frame(width: 18).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Unlocked for \(programParts(u.who).name)").fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                        Text(key.staysUntilLocked(left) ? "\(Words.stays) · \(staysUntil(store.now, left))"
                                                        : "\(roughLeft(left)) left · locks at \(locksAt(store.now, left))")
                            .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                    }
                    .help(u.who)
                    Spacer(minLength: 8)
                    Button { Task { await store.lock(key: key.name, id: u.grant, wasPending: false) } } label: {
                        Label("Lock", systemImage: "lock.fill").frame(maxWidth: .infinity)
                    }
                    .frame(width: KeyRow.actionWidth)
                    .tint(.orange)
                    .help("Ends this unlock. The program has to request another")
                }
            }
            ForEach(key.allWaiting) { w in
                HStack(spacing: 8) {
                    Image(systemName: "lock.badge.clock").foregroundStyle(.blue).frame(width: 18).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(Words.waiting).fontWeight(.medium)
                        Text("Requested by \(programParts(w.who).name)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    Button { Task { await store.lock(key: key.name, id: w.id, wasPending: true) } } label: {
                        Text("Withdraw").frame(maxWidth: .infinity)
                    }
                    .frame(width: KeyRow.actionWidth)
                }
            }
            KeyNote(key: key.name, problemsOnly: true)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .card(tint: key.isUnlocked ? .orange : nil)
        .disabled(store.busy.contains(key.name))
    }

    private var lockedText: String {
        switch key.status {
        case "missing": return "Not created yet"
        case "unconfirmed": return "Not confirmed yet"
        case "mismatch": return "The key on this Mac does not match the one on record. Open Details to fix it."
        default: return locked
        }
    }
}

// Unlock…, for a key that is ready and locked. The sheet asks how long and says who can use
// the key then.
struct UnlockButton: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    var prominent = false
    // What else a click does, where the button is in something that should close.
    var then: () -> Void = {}

    var body: some View {
        if key.status != "ready" {
            EmptyView()
        } else if let c = key.cloud, !c.isStored {
            // Nothing stored yet: an unlock would give nothing, so what stores it comes first.
            sized(Button { store.adds(to: key)(); then() } label: {
                Label(UnlockButton.addWords(key), systemImage: "plus").frame(maxWidth: prominent ? nil : .infinity)
            }
            .disabled(store.signingIn.contains(key.name)))
        } else if key.openOnly == true {
            // Nothing on this Mac may request this key: the one place that unlocks it is a click away.
            if !key.isUnlocked {
                sized(Button { store.openSite(); then() } label: {
                    Label(prominent ? "Open Approval Site" : "Open Site", systemImage: "safari").frame(maxWidth: prominent ? nil : .infinity)
                }
                .help("This key can be unlocked only on the approval site"))
            }
        } else if !key.openForAll {
            // Unlocked for some programs: the others can still be given the key from here.
            sized(Button { store.unlockAsk = key.name; then() } label: {
                Label(key.isUnlocked ? "Unlock for Every Program…" : "Unlock…", systemImage: "lock.open")
                    .frame(maxWidth: prominent ? nil : .infinity)
            }
            .help("Request an unlock that every program you run on this Mac can use"))
        }
    }

    @ViewBuilder private func sized(_ b: some View) -> some View {
        // Never cut short beside the key's name: the name and its state give way instead.
        if prominent { b.controlSize(.large).fixedSize() } else { b }
    }

    // What a cloud key with nothing stored is given first, by its cloud.
    static func addWords(_ key: AgentKey) -> String {
        key.isAzure ? "Sign In…" : key.isDigitalOcean ? "Add API Token…" : "Add Access Key…"
    }
}

extension Store {
    // The sheet or sign-in that stores what a cloud key keeps.
    func adds(to key: AgentKey) -> () -> Void {
        if key.isAzure { return { self.startSignInAgain(key) } }
        if key.isDigitalOcean { return { self.addDigitalOcean(to: key.name) } }
        return { self.addAWS(to: key.name) }
    }
}

// The time chosen in the sheet. An object, not @State (see LoginItemState).
final class UnlockState: ObservableObject {
    @Published var seconds: Int
    init(_ seconds: Int = 0) { self.seconds = seconds }
}

// The times an unlock for every program may be asked for: up to the key's own limit, which is
// always among them, and never more than a day. A key that stays unlocked until it is locked
// has that as its last choice, 7 days: there to pick, and never picked already.
func unlockTimes(limit: Int?, stays: Bool = false, usual: Int? = nil) -> [Int] {
    if stays { return Prefs.unlockChoices.filter { $0 <= Day.seconds } + [Day.untilLocked] }
    let cap = max(min(limit ?? Day.seconds, Day.seconds), 60)
    // The key's own usual time too, when it is none of the others: a key that is usually
    // unlocked for 5 minutes is not offered 15 as the least.
    let own = (usual ?? 0) >= 60 && (usual ?? 0) < cap ? [usual ?? 0] : []
    return Array(Set(Prefs.unlockChoices.filter { $0 < cap } + own + [cap])).sorted()
}

// The time an unlock asked from the app starts at, for Connect and for Unlock… alike: the key's
// own default unlock, else the one in General.
func startSeconds(usual: Int?, preferred: Int) -> Int { max(usual ?? preferred, 60) }

// Where the sheet starts among its times, by that rule. Never past a day by itself, and for a
// key that stays unlocked the time in General: this unlock is for every program, and "until
// locked" is there to pick, never picked already.
func unlockDefault(_ times: [Int], usual: Int?, preferred: Int, stays: Bool = false) -> Int {
    let want = min(startSeconds(usual: stays ? nil : usual, preferred: preferred), Day.seconds)
    return times.last { $0 <= want } ?? times[0]
}

struct UnlockSheet: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var s: UnlockState

    // seconds: the time picked as the sheet opens, for a drawing; none, the usual one.
    init(key: AgentKey, seconds: Int = 0) {
        self.key = key
        _s = StateObject(wrappedValue: UnlockState(seconds))
    }

    private var stays: Bool { key.untilLocked == true }
    private var times: [Int] {
        unlockTimes(limit: parseGoDuration(key.maxTtl), stays: stays, usual: stays ? nil : parseGoDuration(key.defaultTtl))
    }
    private var seconds: Int {
        if times.contains(s.seconds) { return s.seconds }
        return unlockDefault(times, usual: parseGoDuration(key.defaultTtl), preferred: Prefs.connectSeconds, stays: stays)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Unlock \(key.name)").font(.title3.weight(.semibold))
            VStack(alignment: .leading, spacing: 10) {
                FormRow(title: "Unlock time") {
                    Picker("Unlock time", selection: Binding(get: { seconds }, set: { s.seconds = $0 })) {
                        ForEach(times, id: \.self) {
                            Text(stays && $0 == Day.untilLocked ? "Until locked, up to 7 days" : formatDuration($0)).tag($0)
                        }
                    }
                    .labelsHidden()
                }
                Divider()
                FormRow(title: "For") { Text("Every program on this Mac").foregroundStyle(.secondary) }
            }
            .padding(.horizontal, Look.inset).padding(.vertical, 12)
            .card()
            // Rule 11: this is the widest unlock there is, and the sheet says so before it asks.
            Label {
                Text(wide).fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange).accessibilityLabel("Warning")
            }
            .font(.callout)
            HStack {
                Spacer()
                Button("Cancel") { store.unlockAsk = nil }.keyboardShortcut(.cancelAction)
                Button("Request Unlock") {
                    let (name, t) = (key.name, seconds)
                    store.unlockAsk = nil
                    Task { await store.requestUnlock(key: name, seconds: t) }
                }
                .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 440)
    }

    private var wide: String {
        let all = stays && seconds == Day.untilLocked
            ? "Any program you run on this Mac can use the key until it is locked, for up to 7 days."
            : "Any program you run on this Mac can use the key until it locks."
        if key.isGit { return all + " It covers every repository the account can reach." }
        if key.isAzure { return all + " It covers everything the signed-in person can do in the tenant with az. " + Caveat.azure }
        if key.isDigitalOcean { return all + " It covers everything the API token can do in the team. " + Caveat.digitalOcean }
        if key.isCloud { return all + " It covers everything the access key can do in the account. " + Caveat.aws }
        if key.isSign { return all + " Any of them can sign any file as \(key.signNamespaces.joined(separator: ", ")). " + Caveat.sign }
        return all + " It covers all of the key's servers."
    }
}

extension Store {
    // Asks for an unlock every program can use, as `secondkey unlock NAME --scope any` does,
    // and returns once it is asked: the request then shows as waiting, like any other.
    func requestUnlock(key: String, seconds: Int) async {
        busy.insert(key)
        let c = client
        let r = await offPool {
            Result { try c.call(AgentRequest(op: "unlock", key: key, duration: "\(seconds)s", scope: "any")) }
        }
        busy.remove(key)
        switch r {
        case .failure(let err):
            note(key, err.localizedDescription, .problem)
        case .success(let rep):
            if let e = rep.error, !e.isEmpty {
                note(key, e, .problem)
            } else if rep.status == "pending", let id = rep.id {
                Task { await collectUnlock(id) }
            }
        }
        await refresh()
    }

    // The local agent keeps a request until whoever asked hears how it ended, as the command
    // does. A request lasts minutes; this gives up long after that.
    private func collectUnlock(_ id: String) async {
        let c = client
        for _ in 0..<30 {
            let r = await offPool { Result { try c.call(AgentRequest(op: "wait", id: id, wait: 50), timeout: 70) } }
            guard case .success(let rep) = r, rep.status == "pending" else { break }
        }
        await refresh()
    }
}
