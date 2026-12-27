// Adding a key for an Azure tenant, as `secondkey azure add` does it: a person signs in to
// Microsoft in the browser, Microsoft says which tenant the sign-in is in, the key goes into the
// policy through the administrator dialog, the local agent makes it and keeps the sign-in
// encrypted to the chip, and a passkey confirms the key.
//
// The app never has the sign-in. It runs the installed `secondkey azure signin --json`, which
// opens the browser and carries the code that comes back to the local agent; the agent trades it
// for the sign-in and keeps that in its own memory. What the command prints, and all the app
// holds, is the name the agent gave that sign-in (state), which is of use only on the agent's
// socket, with the tenant and who signed in. Only the key's name and the tenant's id, each
// checked, reach the command that runs as root.

import SwiftUI

// One key for one tenant, in the form `secondkey admin key import` reads.
private struct AzurePlan: Encodable {
    struct Server: Encodable { let name: String; let address: String; let port: Int }
    struct Key: Encodable { let name: String; let users: [String]; let max_ttl: String; let servers: [Server] }
    let keys: [Key]
}

// What `secondkey azure signin --json` prints once a person has signed in.
struct AzureSignedIn: Decodable, Equatable {
    let state: String
    let tenant: String
    let identity: String
    var subject: String?
}

enum Azure {
    // The command waits five minutes for the browser to come back; this is a little longer.
    static let signInTimeout: TimeInterval = 330

    // How az is run with a key, for a person to copy.
    static let commands = ["secondkey az account list", "secondkey azure run -- terraform plan"]

    // Rule 13, said where the key is added and where it is used.
    static let covers = "An unlock covers everything the signed-in person can do in the tenant with az."
    static let ends = "Microsoft can end the sign-in. Sign In Again then replaces it."

    // A tenant to sign in to, when one is named: its id or one of its domains. Empty is any.
    static func validTenant(_ s: String) -> Bool {
        s.isEmpty || Check.whole(s, "^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
    }

    // The words after `secondkey`; nil for a tenant that is not one.
    static func signInArgs(tenant: String) -> [String]? {
        let t = tenant.trimmingCharacters(in: .whitespaces)
        guard validTenant(t) else { return nil }
        return ["azure", "signin", "--json"] + (t.isEmpty ? [] : ["--tenant", t])
    }

    // What the command printed, each part checked for its shape before anything is done with it.
    static func read(_ out: String) -> AzureSignedIn? {
        guard let line = out.split(whereSeparator: \.isNewline).last(where: { $0.hasPrefix("{") }),
              let got = try? JSONDecoder().decode(AzureSignedIn.self, from: Data(line.utf8)),
              Check.whole(got.state, "^[A-Za-z0-9_-]{20,64}$"), CloudKind.azure.validAccount(got.tenant),
              !got.identity.isEmpty, got.identity.count <= 200,
              !got.identity.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) || CharacterSet.newlines.contains($0) })
        else { return nil }
        return got
    }

    // Why the command did not sign in, from what it wrote: its last line, which is its error.
    static func failure(_ err: String) -> String {
        if err.contains("unknown command") || err.contains("usage: secondkey azure") {
            return "The installed SecondKey is older than this app and cannot store a sign-in. Update SecondKey."
        }
        let last = err.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.last { !$0.isEmpty } ?? ""
        let said = last.hasPrefix("secondkey: ") ? String(last.dropFirst(11)) : last
        return said.isEmpty ? "The sign-in did not finish. Try again." : said.prefix(1).uppercased() + said.dropFirst()
    }

    // Has the installed command sign a person in, in their browser. The answer names the
    // sign-in; the sign-in itself stays in the local agent.
    static func signIn(tenant: String, socket: String) async -> Result<AzureSignedIn, ProvisionError> {
        guard let args = signInArgs(tenant: tenant) else {
            return .failure(.badInput("Enter the tenant's ID, or a domain such as contoso.onmicrosoft.com."))
        }
        let r = await Program.runSplit(args, socket: socket, timeout: signInTimeout, endAtQuit: true) { _ in }
        guard r.ok else { return .failure(.failed(failure(r.err))) }
        guard let got = read(r.out) else {
            return .failure(.failed("SecondKey did not report which Azure tenant the sign-in is in. Try again."))
        }
        return .success(got)
    }
}

extension Store {
    // Has the local agent keep a finished sign-in under a key, as `cloud.add` with its name.
    // Another person's sign-in over the one kept goes only for an administrator. nil when it
    // is stored, else what went wrong.
    func storeSignIn(_ key: String, state: String) async -> String? {
        let c = client
        func store() async -> Result<AgentReply, Error> {
            var req = AgentRequest(op: "cloud.add", key: key)
            req.state = state
            let r = req
            return await offPool { Result { try c.call(r, timeout: 45) } }
        }
        var stored = await store()
        if case .success(let rep) = stored, rep.needsAdmin == true {
            do { try agentAdmin("forget-access-key", key) } catch { return error.localizedDescription }
            stored = await store()
        }
        switch stored {
        case .failure(let e): return e.localizedDescription
        case .success(let rep):
            guard let e = rep.error, !e.isEmpty else { return nil }
            return e == "unknown operation" ? "The installed SecondKey is older than this app and cannot store a sign-in. Update SecondKey." : e
        }
    }

    // Sign In… and Sign In Again… on a key's page: a new sign-in to the key's own tenant, kept
    // in place of the one there, as `secondkey azure signin NAME`.
    func signInAgain(_ key: AgentKey) async {
        guard let tenant = key.cloud?.account, key.isAzure, CloudKind.azure.validAccount(tenant) else { return }
        signingIn.insert(key.name)
        defer { signingIn.remove(key.name) }
        notes[key.name] = nil
        let signed = await Azure.signIn(tenant: tenant, socket: client.path)
        // Given up with Cancel: nothing to say.
        if Task.isCancelled { return }
        switch signed {
        case .failure(let e):
            note(key.name, e.localizedDescription, .problem)
        case .success(let got):
            if got.tenant != tenant {
                note(key.name, "That sign-in is in Azure tenant \(got.tenant), and \(key.name) is for tenant \(tenant). Nothing was stored.", .problem)
            } else if let failed = await storeSignIn(key.name, state: got.state) {
                note(key.name, failed, .problem)
            } else {
                note(key.name, "The sign-in of \(got.identity) is stored.", .done)
            }
        }
        await refresh()
    }

    // Sign In… and Sign In Again… on a key's page, as a task Cancel can end.
    func startSignInAgain(_ key: AgentKey) {
        signInTasks[key.name]?.cancel()
        signInTasks[key.name] = Task {
            await signInAgain(key)
            signInTasks[key.name] = nil
        }
    }

    func stopSignIn(_ key: String) {
        signInTasks[key]?.cancel()
        signInTasks[key] = nil
    }
}

@MainActor
final class AddAzureState: ObservableObject {
    enum Phase { case form, confirm, done }
    @Published var phase = Phase.form
    @Published var name = "azure"
    // A tenant to sign in to; empty for the one the account belongs to.
    @Published var tenant = ""
    @Published var error: String?
    // What is being done, while it is.
    @Published var doing: String?
    // Who signed in and where, once Microsoft has said.
    @Published var signedIn: AzureSignedIn?

    // Where the plan is written for the administrator's step. A test puts it elsewhere.
    var planPath: String = {
        let home = ProcessInfo.processInfo.environment["SECONDKEY_HOME"]
            ?? (NSHomeDirectory() as NSString).appendingPathComponent(".secondkey")
        return (home as NSString).appendingPathComponent("azure-plan.json")
    }()

    // The fields, as far as the app can tell. The local agent checks them again.
    func problem() -> String? {
        if !Check.name(name) { return "A key name can contain letters, digits, dots, dashes and underscores." }
        if !Azure.validTenant(tenant.trimmingCharacters(in: .whitespaces)) {
            return "Enter the tenant's ID, or a domain such as contoso.onmicrosoft.com."
        }
        return nil
    }

    // Sign In… and Change…: who signs in and where, from Microsoft through the installed command.
    func signIn(_ store: Store) async {
        error = problem()
        guard error == nil else { return }
        doing = "Waiting for the sign-in in the browser…"
        defer { doing = nil }
        let got = await Azure.signIn(tenant: tenant, socket: store.client.path)
        // Given up: nothing to say.
        if Task.isCancelled { return }
        switch got {
        case .failure(let e): error = e.localizedDescription
        case .success(let got): signedIn = got
        }
    }

    // The sign-in that waits for the browser. Cancel ends it, and the command it runs with it.
    private var waiting: Task<Void, Never>?
    var waitsForBrowser: Bool { waiting != nil }

    func startSignIn(_ store: Store) {
        waiting?.cancel()
        waiting = Task {
            await signIn(store)
            waiting = nil
        }
    }

    func stopSignIn() {
        waiting?.cancel()
        waiting = nil
    }

    // Add Key…: the key into the settings as an administrator, made by the local agent, and the
    // sign-in stored under it. The sign-in is stored before a passkey confirms the key: the
    // local agent keeps an unfinished sign-in for half an hour only, and a key cannot be
    // unlocked before it is confirmed.
    func add(_ store: Store) async {
        error = problem()
        guard error == nil, doing == nil, let who = signedIn else { return }
        // Busy from here on, the read after the administrator dialog included.
        doing = "Adding the key…"
        defer { doing = nil }
        func key() -> AgentKey? { store.keys.first { $0.name == name } }
        let server = CloudKind.azure.server(who.tenant)
        if let k = key(), !(k.isAzure && k.cloud?.account == who.tenant) {
            error = "A key named \(name) already exists and is not for Azure tenant \(who.tenant). Choose another name."
            return
        }
        if key() == nil, let other = store.keys.first(where: { $0.hostNames.contains(server) }) {
            error = "Key \(other.name) is already for Azure tenant \(who.tenant). To store this sign-in there, "
                  + "open that key and choose Sign In Again."
            return
        }
        do {
            // The plan names the key and the tenant, and nothing of the sign-in.
            let plan = AzurePlan(keys: [.init(name: name, users: [CloudKind.azure.user], max_ttl: "1h",
                                              servers: [.init(name: server, address: CloudKind.azure.address, port: 443)])])
            if key() == nil {
                // Into the policy, as an administrator: the one step that changes what can be asked for.
                try store.importPlan(plan, path: planPath,
                                     prompt: "SecondKey wants to add the key \(name) for Azure tenant \(who.tenant).")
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
        doing = "Storing the sign-in…"
        if let failed = await store.storeSignIn(name, state: who.state) { error = failed; return }
        await store.refresh()
        phase = key()?.status == "ready" ? .done : .confirm
    }
}

struct AddAzureSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @StateObject private var s: AddAzureState

    // A state is given only to draw a later step (.claude/skills/app-ui).
    init(state: AddAzureState? = nil) {
        _s = StateObject(wrappedValue: state ?? AddAzureState())
    }

    private var key: AgentKey? { store.keys.first { $0.name == s.name } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add an Azure sign-in").font(.title2.weight(.semibold))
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
                // A new key goes into SecondKey's settings as an administrator.
                else if s.phase == .form && s.signedIn != nil && key == nil { AdminNote() }
                Spacer()
                // While the browser is waited for, Cancel ends the wait. Not while the key is
                // added: those steps would go on without the sheet.
                Button(s.phase == .form ? "Cancel" : "Close") { s.stopSignIn(); dismiss() }.keyboardShortcut(.cancelAction)
                    .disabled(s.doing != nil && !s.waitsForBrowser)
                if s.phase == .form {
                    if s.signedIn == nil {
                        Button("Sign In…") { s.startSignIn(store) }
                            .keyboardShortcut(.defaultAction).disabled(s.doing != nil)
                    } else {
                        Button("Add Key…") { Task { await s.add(store) } }
                            .keyboardShortcut(.defaultAction).disabled(s.doing != nil)
                    }
                }
            }
        }
        .padding(20)
        .frame(width: 640)
        .fixedSize(horizontal: false, vertical: true)  // as tall as what it holds
        .onChange(of: key?.status) { _, status in
            if s.phase == .confirm && status == "ready" { s.phase = .done }
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Store a sign-in to Microsoft under a key in this Mac's Secure Enclave. "
                + "az, Terraform and the Azure SDKs get tokens only while the key is unlocked.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Key name").foregroundStyle(.secondary)
                    TextField("azure", text: $s.name).textFieldStyle(.roundedBorder).frame(width: 180).autocorrectionDisabled()
                        .accessibilityLabel("Key name").disabled(s.doing != nil)
                }
                if let who = s.signedIn {
                    GridRow {
                        Text("Signed in as").foregroundStyle(.secondary)
                        HStack(spacing: 8) {
                            Label(who.identity, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                                .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                            Button("Change…") { s.startSignIn(store) }.buttonStyle(.link).disabled(s.doing != nil)
                                .help("Sign in again, as another account or to another tenant")
                        }
                    }
                    GridRow {
                        Text("Tenant").foregroundStyle(.secondary)
                        Text(who.tenant).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    }
                } else {
                    GridRow {
                        Text("Tenant").foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 4) {
                            TextField("Optional", text: $s.tenant).textFieldStyle(.roundedBorder).frame(width: 380)
                                .autocorrectionDisabled().accessibilityLabel("Tenant, optional")
                            Text("Only for a tenant joined as a guest: its ID, or a domain such as contoso.onmicrosoft.com. "
                                + "Otherwise Microsoft reports the tenant of the account that signs in.")
                                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                .frame(width: 480, alignment: .leading)
                        }
                    }
                }
            }
            Callout(systemImage: "exclamationmark.triangle", tint: .orange, text: Caveat.azure + " " + Azure.covers)
                .font(.callout)
            Spacer()
        }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Stored: the sign-in of \(s.signedIn?.identity ?? ""), Azure tenant \(s.signedIn?.tenant ?? "").", systemImage: "checkmark.circle.fill")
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
            Label("Key \(s.name) stores the sign-in of \(s.signedIn?.identity ?? "the account").", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            if key?.status != "ready" {
                Label("Confirm the key with a passkey before unlocking it.", systemImage: "circle.dotted")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text("Run az through SecondKey").font(.headline)
            CommandLines(lines: Azure.commands)
            Text("If the key is locked, an unlock is requested, and the command waits up to two minutes.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            Text("Next steps").font(.headline)
            Text("• Sign az itself out with az logout. While az keeps a sign-in of its own, any program can use Azure without SecondKey.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }
}

// Lines to run in a terminal, each with its Copy: how a cloud's command is run with a key.
struct CommandLines: View {
    let lines: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(lines, id: \.self) { c in
                HStack(spacing: 6) { CommandText(c) }
            }
        }
    }
}

// On a key's page: the tenant the key is for, and how az is run with it.
struct AzureTenantPanel: View {
    let key: AgentKey

    var body: some View {
        let c = key.cloud
        Panel(title: "Azure tenant") {
            ServerLine(name: c?.account ?? "", address: c?.isStored == true ? (c?.identity ?? "") : "No sign-in stored") { EmptyView() }
            Text(c?.isStored == true
                 ? "Run az as secondkey az. While the key is unlocked, az gets tokens from it."
                 : key.status == "ready" ? "No sign-in stored yet."
                 : "No sign-in stored yet. In Terminal: secondkey azure signin \(key.name)")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Divider()
            KeySettingsLines(key: key)
        }
    }
}

// On a key's page: the sign-in it keeps, with Sign In Again… and Forget, and the lines to run.
struct AzureSignInPanel: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var ask = ForgetState()

    private var stored: Bool { key.cloud?.isStored == true }
    private var working: Bool { store.signingIn.contains(key.name) }

    var body: some View {
        Panel(title: "Sign-in", footer: Caveat.azure + " " + Azure.covers + " " + Azure.ends) {
            HStack {
                Text(stored
                     ? (key.cloud?.identity ?? "")
                     : "No sign-in stored. Sign in so az can get tokens from this key.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                Spacer()
                if !stored {
                    Button { store.startSignInAgain(key) } label: { Label("Sign In…", systemImage: "person.badge.key") }
                        .disabled(working)
                        .help("Opens Microsoft's sign-in page in the browser")
                }
            }
            if working {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Waiting for the sign-in in the browser…").font(.callout).foregroundStyle(.secondary)
                    Button("Cancel") { store.stopSignIn(key.name) }.controlSize(.small)
                }
            }
            if stored {
                CommandLines(lines: Azure.commands)
                HStack {
                    Spacer()
                    Button("Sign In Again…") { store.startSignInAgain(key) }
                        .help("Replaces the stored sign-in with a new one to the same tenant")
                        .disabled(working)
                    Button("Forget", role: .destructive) { ask.forget = true }
                        .help("Removes the sign-in from this Mac. Microsoft accepts it until it ends.")
                        .disabled(working || store.busy.contains(key.name))
                }
                .confirmationDialog("Forget the sign-in for \(key.name)?", isPresented: $ask.forget, titleVisibility: .visible) {
                    Button("Forget", role: .destructive) { Task { await store.forgetAccessKey(key.name) } }
                } message: {
                    Text("The sign-in is removed from this Mac, and az gets no tokens from this key. The key itself stays. "
                        + "Microsoft accepts the sign-in until it ends or is signed out at mysignins.microsoft.com."
                        + (key.needsAdmin == true ? " Requires an administrator password." : ""))
                }
            }
        }
    }
}
