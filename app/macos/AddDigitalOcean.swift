// Adding a key for a DigitalOcean team, as `secondkey digitalocean add` does it: DigitalOcean is
// asked which team the API token is for, the key goes into the policy through the administrator
// dialog, the local agent makes it and stores the token encrypted to the chip, and a passkey
// confirms the key.
//
// The token is typed here, so the app has it for as long as that takes: from the field to the
// local agent's socket, twice (whose is it, then keep it), never in a command's arguments, a
// file or a log. It is cleared from the field as soon as the agent has stored it, and when the
// sheet closes. Only the key's name and the team's id, each checked, reach the command that
// runs as root.
//
// Unlike the other clouds, no program is handed anything afterwards: the local agent makes each
// call to DigitalOcean itself while the key is unlocked. What a program does get is the answers.

import SwiftUI

// One key for one team, in the form `secondkey admin key import` reads.
private struct DigitalOceanPlan: Encodable {
    struct Server: Encodable { let name: String; let address: String; let port: Int }
    struct Key: Encodable { let name: String; let users: [String]; let max_ttl: String; let servers: [Server] }
    let keys: [Key]
}

enum DigitalOcean {
    // How doctl and other tools are run with a key, for a person to copy.
    static let commands = ["secondkey doctl account get", "secondkey digitalocean run -- terraform plan"]

    // Rule 11, said where the key is added and where it is used.
    static let covers = "An unlock covers everything the token can do in the team."
    static let scopes = "A token with custom scopes needs account:read."
    static let record = "Calls are not recorded one by one."

    static let older = "The installed SecondKey is older than this app and cannot store DigitalOcean tokens. Update SecondKey."

    // A token as far as the app can tell: one line of letters, digits and underscores. The
    // local agent checks it again, and DigitalOcean has the last word.
    static func validToken(_ s: String) -> Bool { Check.whole(s, "^[A-Za-z0-9_]{32,200}$") }

    // Whose a token is, as it is shown and put in a sentence: one line, not too long.
    static func shown(_ identity: String?, team: String) -> String {
        guard let who = identity, !who.isEmpty, who.count <= 200,
              !who.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || CharacterSet.newlines.contains($0) })
        else { return "team " + team }
        return who
    }
}

extension Store {
    // Asks the local agent, off the main thread: DigitalOcean may take a while to answer.
    func askCloud(_ req: AgentRequest) async -> Result<AgentReply, Error> {
        let c = client
        return await offPool { Result { try c.call(req, timeout: 45) } }
    }
}

@MainActor
final class AddDigitalOceanState: ObservableObject {
    enum Phase { case form, confirm, done }
    @Published var phase = Phase.form
    // The token, as typed. Another token is another question to DigitalOcean.
    @Published var token = "" { didSet { if token != oldValue { checked = false } } }
    @Published var name = "digitalocean"
    @Published var error: String?
    // What is being done, while it is.
    @Published var doing: String?
    // What DigitalOcean said the token is, once asked, and whether that is of the token in the field.
    @Published var team = ""
    @Published var identity = ""
    @Published var checked = false
    // The key was there already: only its token changes.
    var presetKey: String?

    // Where the plan is written for the administrator's step. A test puts it elsewhere.
    var planPath: String = {
        let home = ProcessInfo.processInfo.environment["SECONDKEY_HOME"]
            ?? (NSHomeDirectory() as NSString).appendingPathComponent(".secondkey")
        return (home as NSString).appendingPathComponent("digitalocean-plan.json")
    }()

    private var typed: String { token.trimmingCharacters(in: .whitespacesAndNewlines) }

    // The fields, as far as the app can tell before DigitalOcean is asked.
    func problem() -> String? {
        if !DigitalOcean.validToken(typed) {
            return "Enter a DigitalOcean API token. It is one line of letters and digits, and a new one begins with dop_v1_."
        }
        if !Check.name(name) { return "A key name can contain letters, digits, dots, dashes and underscores." }
        return nil
    }

    // The token on its way to the local agent's socket, and nowhere else.
    private func request(_ op: String, key: String? = nil) -> AgentRequest {
        var r = AgentRequest(op: op, key: key)
        r.secret = Data(typed.utf8)
        if op == "cloud.who" { r.cloud = CloudKind.digitalOcean.id }
        return r
    }

    private func failed(_ r: Result<AgentReply, Error>) -> String? {
        switch r {
        case .failure(let e): return e.localizedDescription
        case .success(let rep):
            guard let e = rep.error, !e.isEmpty else { return nil }
            // A local agent from before DigitalOcean reads the request as one for AWS.
            return e == "unknown operation" || e.contains("access key") ? DigitalOcean.older : e
        }
    }

    func forget() { token = "" }

    // Check Token: DigitalOcean says which team the token is for and whose it is. Nothing is stored.
    func check(_ store: Store) async {
        error = problem()
        guard error == nil else { return }
        doing = "Checking the token with DigitalOcean…"
        defer { doing = nil }
        let who = await store.askCloud(request("cloud.who"))
        if let e = failed(who) { error = e; return }
        guard case .success(let rep) = who, let c = rep.cloud, CloudKind.named(c.cloud) == .digitalOcean,
              CloudKind.digitalOcean.validAccount(c.account)
        else {
            error = DigitalOcean.older
            return
        }
        if let k = presetKey, let has = store.keys.first(where: { $0.name == k })?.cloud?.account, has != c.account {
            error = "This token is for DigitalOcean team \(c.account), and \(k) is for team \(has). Nothing was stored."
            return
        }
        (team, identity) = (c.account, DigitalOcean.shown(c.identity, team: c.account))
        checked = true
    }

    // Add Key… and Store Token: the key into the settings as an administrator, made by the
    // local agent, and the token stored under it.
    func add(_ store: Store) async {
        error = problem()
        guard error == nil, doing == nil, checked, CloudKind.digitalOcean.validAccount(team) else { return }
        // Busy from here on, the read after the administrator dialog included: Cancel and a
        // second Add Key… would else work in the middle of an add.
        doing = "Adding the key…"
        defer { doing = nil }
        func key() -> AgentKey? { store.keys.first { $0.name == name } }

        if presetKey == nil {
            let server = CloudKind.digitalOcean.server(team)
            if let k = key(), !(k.isDigitalOcean && k.cloud?.account == team) {
                error = "A key named \(name) already exists and is not for DigitalOcean team \(team). Choose another name."
                return
            }
            if key() == nil, let other = store.keys.first(where: { $0.hostNames.contains(server) }) {
                error = "Key \(other.name) is already for DigitalOcean team \(team). To store this token there, "
                      + "open that key and choose Replace."
                return
            }
            do {
                // The plan names the key and the team, and nothing of the token.
                let plan = DigitalOceanPlan(keys: [.init(name: name, users: [CloudKind.digitalOcean.user], max_ttl: "1h",
                                                         servers: [.init(name: server, address: CloudKind.digitalOcean.address, port: 443)])])
                if key() == nil {
                    // Into the policy, as an administrator: the one step that changes what can be asked for.
                    try store.importPlan(plan, path: planPath,
                                         prompt: "SecondKey wants to add the key \(name) for DigitalOcean team \(team).")
                    await store.refresh()
                } else {
                    try store.writePlan(plan, path: planPath)
                }
            } catch {
                self.error = error.localizedDescription
                return
            }
            if key()?.status == nil || key()?.status == "missing" {
                doing = "Creating the key in the Secure Enclave…"
                store.makingKeys([name])
                let r = await Program.run(["import", "--plan", planPath, "--keys"], socket: store.client.path, timeout: 120)
                if !r.ok { error = r.output; return }
            }
        }

        doing = "Storing the token…"
        var stored = await store.askCloud(request("cloud.add", key: name))
        if case .success(let rep) = stored, rep.needsAdmin == true {
            // It keeps another token, which goes only for an administrator.
            do { try store.agentAdmin("forget-access-key", name) } catch {
                self.error = error.localizedDescription
                return
            }
            stored = await store.askCloud(request("cloud.add", key: name))
        }
        if let e = failed(stored) { error = e; return }
        forget()
        await store.refresh()
        phase = key()?.status == "ready" ? .done : .confirm
    }
}

struct AddDigitalOceanSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @StateObject private var s: AddDigitalOceanState

    // A state is given only to draw a later step (.claude/skills/app-ui).
    init(state: AddDigitalOceanState? = nil) {
        _s = StateObject(wrappedValue: state ?? AddDigitalOceanState())
    }

    private var key: AgentKey? { store.keys.first { $0.name == s.name } }
    private var replacing: Bool { s.presetKey != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(replacing ? "API token for \(s.name)" : "Add a DigitalOcean token").font(.title2.weight(.semibold))
            switch s.phase {
            case .form: form
            case .confirm: confirm
            case .done: done
            }
            HStack {
                if let e = s.error {
                    Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.callout)
                        .fixedSize(horizontal: false, vertical: true).lineLimit(5).textSelection(.enabled)
                } else if let d = s.doing {
                    ProgressView().controlSize(.small)
                    Text(d).font(.caption).foregroundStyle(.secondary)
                }
                // A new key goes into SecondKey's settings as an administrator; so does removing
                // the token a key in use already keeps.
                else if s.phase == .form && s.checked && (replacing ? key?.needsAdmin == true : key == nil) { AdminNote() }
                Spacer()
                // Not while a step runs: it would go on without the sheet, with the fields emptied.
                Button(s.phase == .form ? "Cancel" : "Close") { dismiss() }.keyboardShortcut(.cancelAction)
                    .disabled(s.doing != nil)
                if s.phase == .form {
                    if !s.checked {
                        Button("Check Token") { Task { await s.check(store) } }
                            .keyboardShortcut(.defaultAction).disabled(s.doing != nil)
                    } else {
                        Button(replacing ? "Store Token" : "Add Key…") { Task { await s.add(store) } }
                            .keyboardShortcut(.defaultAction).disabled(s.doing != nil)
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 640)
        .fixedSize(horizontal: false, vertical: true)  // as tall as what it holds
        .onAppear {
            if let k = store.addDigitalOceanKey {
                s.presetKey = k
                s.name = k
            }
        }
        .onDisappear { s.forget() }
        .onChange(of: key?.status) { _, status in
            if s.phase == .confirm && status == "ready" { s.phase = .done }
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text((replacing
                  ? "This replaces the API token stored under \(s.name). It must be for the same DigitalOcean team."
                  : "Store a DigitalOcean API token under a key in this Mac's Secure Enclave."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("API token").foregroundStyle(.secondary)
                    SecureField("Hidden while typing", text: $s.token).textFieldStyle(.roundedBorder).frame(width: 380)
                        .accessibilityLabel("API token").disabled(s.doing != nil)
                }
                if s.checked {
                    GridRow {
                        Text("Token of").foregroundStyle(.secondary)
                        Label(s.identity, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                            .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                    }
                    GridRow {
                        Text("Team").foregroundStyle(.secondary)
                        Text(s.team).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    }
                }
                if !replacing {
                    GridRow {
                        Text("Key name").foregroundStyle(.secondary)
                        TextField("digitalocean", text: $s.name).textFieldStyle(.roundedBorder).frame(width: 180).autocorrectionDisabled()
                            .accessibilityLabel("Key name").disabled(s.doing != nil)
                    }
                }
            }
            Callout(systemImage: "exclamationmark.triangle", tint: .orange, text: Caveat.digitalOcean + " " + DigitalOcean.covers + " " + DigitalOcean.scopes)
                .font(.callout)
            Spacer()
        }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Stored: the API token of \(s.identity), DigitalOcean team \(s.team).", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            ConfirmGuide(name: s.name)
            HStack {
                Spacer()
                Button("Confirm Later") { s.phase = .done }
            }
            Spacer()
        }
    }

    private var done: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Key \(s.name) stores the API token of \(s.identity.isEmpty ? "DigitalOcean team \(s.team)" : s.identity).", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            if key?.status != "ready" {
                Label("Confirm the key with a passkey before unlocking it.", systemImage: "circle.dotted")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text("Run doctl through SecondKey").font(.headline)
            CommandLines(lines: DigitalOcean.commands)
            Text("If the key is locked, an unlock is requested, and the command waits up to two minutes.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            Text("Next steps").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("• Remove this token from doctl (doctl auth remove --context default), shell files and anywhere else it is saved. "
                    + "While it is there, any program can use DigitalOcean without SecondKey.")
                Text("• Better: create a new token in the control panel with only the scopes the work needs, store it here, "
                    + "and delete the old one. A copy of the old token works until it is deleted.")
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }
}

// On a key's page: the team the key is for, and how doctl is run with it.
struct DigitalOceanTeamPanel: View {
    let key: AgentKey

    var body: some View {
        let c = key.cloud
        Panel(title: "DigitalOcean team") {
            ServerLine(name: c?.account ?? "", address: c?.isStored == true ? (c?.identity ?? "") : "No API token stored") { EmptyView() }
            Text(c?.isStored == true
                 ? "Run doctl as secondkey doctl. A lock ends the token's use at once."
                 : key.status == "ready" ? "No API token stored yet."
                 : "No API token stored yet. In Terminal: secondkey digitalocean add \(key.name)")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Divider()
            KeySettingsLines(key: key)
        }
    }
}

// On a key's page: the token it keeps, with Replace… and Forget, and the lines to run.
struct DigitalOceanTokenPanel: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var ask = ForgetState()

    private var stored: Bool { key.cloud?.isStored == true }

    var body: some View {
        Panel(title: "API token", footer: Caveat.digitalOcean + " " + DigitalOcean.covers + " " + DigitalOcean.record) {
            HStack {
                Text(stored
                     ? (key.cloud?.identity ?? "")
                     : "No API token stored. Add one so doctl can work through this key.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                Spacer()
                if !stored {
                    Button { store.addDigitalOcean(to: key.name) } label: { Label("Add API Token…", systemImage: "plus") }
                }
            }
            if stored {
                CommandLines(lines: DigitalOcean.commands)
                HStack {
                    Spacer()
                    Button("Replace…") { store.addDigitalOcean(to: key.name) }
                        .help("Replace it with a new API token for the same DigitalOcean team")
                    Button("Forget", role: .destructive) { ask.forget = true }
                        .help("Removes the API token from this Mac. It still works at DigitalOcean.")
                        .disabled(store.busy.contains(key.name))
                }
                .confirmationDialog("Forget the API token for \(key.name)?", isPresented: $ask.forget, titleVisibility: .visible) {
                    Button("Forget", role: .destructive) { Task { await store.forgetAccessKey(key.name) } }
                } message: {
                    Text("The API token is removed from this Mac, and doctl no longer works through this key. The key itself stays. "
                        + "The token still works at DigitalOcean until it is deleted in the control panel, under API."
                        + (key.needsAdmin == true ? " Requires an administrator password." : ""))
                }
            }
        }
    }
}
