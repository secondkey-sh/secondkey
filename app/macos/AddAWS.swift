// Adding an AWS account, as `secondkey aws add` does it: AWS is asked which account the access
// key is for, the key goes into the policy through the administrator dialog, the local agent
// makes it and stores the access key encrypted to the chip, and you confirm the key with your passkey.
//
// The access key is typed here, so the app has it for as long as that takes: from the field to
// the local agent's socket, twice (who is it, then keep it), never in a command's arguments, a
// file or a log. It is cleared from the fields as soon as the agent has stored it, before the
// phone is asked. Only the key's name and the account number, each checked, reach the command
// that runs as root.

import SwiftUI

// One key for one account, in the form `secondkey admin key import` reads.
private struct AWSPlan: Encodable {
    struct Server: Encodable { let name: String; let address: String; let port: Int }
    struct Key: Encodable { let name: String; let users: [String]; let max_ttl: String; let servers: [Server] }
    let keys: [Key]
}

@MainActor
final class AddAWSState: ObservableObject {
    enum Phase { case form, confirm, done }
    @Published var phase = Phase.form
    @Published var keyID = ""
    @Published var secret = ""
    @Published var name = "aws"
    @Published var region = "us-east-1"
    @Published var role = ""
    @Published var error: String?
    // What is being done, while it is.
    @Published var doing: String?
    // What AWS said the access key is, once asked.
    @Published var account = ""
    @Published var identity = ""
    // The key was there already: only its access key changes.
    var presetKey: String?

    var planPath: String {
        let home = ProcessInfo.processInfo.environment["SECONDKEY_HOME"]
            ?? (NSHomeDirectory() as NSString).appendingPathComponent(".secondkey")
        return (home as NSString).appendingPathComponent("aws-plan.json")
    }

    // The fields, as far as the app can tell before AWS is asked. The local agent checks them
    // again, and it is its check that counts.
    func problem() -> String? {
        let id = keyID.trimmingCharacters(in: .whitespaces)
        if !Check.whole(id, "^[A-Z0-9]{16,128}$") {
            return "Enter a valid access key ID. It has 20 capital letters and digits and begins with AKIA."
        }
        if id.hasPrefix("ASIA") {
            return "This access key (ASIA…) is temporary. Enter the long-term access key of an IAM user (AKIA…)."
        }
        let sec = secret.trimmingCharacters(in: .whitespaces)
        if sec.isEmpty || sec.contains(" ") { return "Enter the secret access key, on one line with no spaces." }
        if !Check.name(name) { return "A key name can contain letters, digits, dots, dashes and underscores." }
        if !Check.whole(region, "^[a-z]{2}-[a-z]+-[0-9]$") {
            return "Enter a region such as eu-central-1."
        }
        if !role.isEmpty && !Check.whole(role, "^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}$") {
            return "Enter a role ARN such as arn:aws:iam::123456789012:role/NAME."
        }
        return nil
    }

    func request(_ op: String, key: String? = nil) -> AgentRequest {
        var r = AgentRequest(op: op, key: key)
        r.accessKey = keyID.trimmingCharacters(in: .whitespaces)
        r.secret = Data(secret.trimmingCharacters(in: .whitespaces).utf8)
        r.region = region
        if op == "cloud.add" && !role.isEmpty { r.role = role }
        return r
    }

    func forget() {
        secret = ""
        keyID = ""
    }
}

struct AddAWSSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @StateObject private var s: AddAWSState

    // A state is given only to draw a later step (.claude/skills/app-ui).
    init(state: AddAWSState? = nil) {
        _s = StateObject(wrappedValue: state ?? AddAWSState())
    }

    private var key: AgentKey? { store.keys.first { $0.name == s.name } }
    private var replacing: Bool { s.presetKey != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(replacing ? "Access key for \(s.name)" : "Add an AWS account").font(.title2.weight(.semibold))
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
                // the access key a key in use already keeps.
                else if s.phase == .form && (replacing ? key?.needsAdmin == true : key == nil) { AdminNote() }
                Spacer()
                // Not while a step runs: it would go on without the sheet, with the fields emptied.
                Button(s.phase == .form ? "Cancel" : "Close") { dismiss() }.keyboardShortcut(.cancelAction)
                    .disabled(s.doing != nil)
                if s.phase == .form {
                    Button(replacing ? "Store Access Key" : "Add Key…") { Task { await add() } }
                        .keyboardShortcut(.defaultAction).disabled(s.doing != nil)
                }
            }
        }
        .padding(20)
        .frame(width: 640)
        .fixedSize(horizontal: false, vertical: true)  // as tall as what it holds
        .onAppear {
            if let k = store.addAWSKey {
                s.presetKey = k
                s.name = k
                if let r = store.keys.first(where: { $0.name == k })?.cloud?.region, !r.isEmpty { s.region = r }
                if let r = store.keys.first(where: { $0.name == k })?.cloud?.role { s.role = r }
            }
        }
        .onDisappear { s.forget() }
        .onChange(of: key?.status) { _, status in
            if s.phase == .confirm && status == "ready" { s.phase = .done }
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(replacing
                 ? "This replaces the access key stored under \(s.name). It must be for the same AWS account."
                 : "Store an IAM user's access key under a key in this Mac's Secure Enclave. "
                   + "aws, Terraform and the AWS SDKs get credentials only while the key is unlocked.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Access key ID").foregroundStyle(.secondary)
                    TextField("AKIA…", text: $s.keyID).textFieldStyle(.roundedBorder).frame(width: 280).accessibilityLabel("Access key ID")
                        .font(.system(.body, design: .monospaced)).autocorrectionDisabled()
                }
                GridRow {
                    Text("Secret access key").foregroundStyle(.secondary)
                    SecureField("Hidden while typing", text: $s.secret).textFieldStyle(.roundedBorder).frame(width: 380).accessibilityLabel("Secret access key")
                }
                GridRow {
                    Text("Region").foregroundStyle(.secondary)
                    TextField("us-east-1", text: $s.region).textFieldStyle(.roundedBorder).frame(width: 180).autocorrectionDisabled().accessibilityLabel("Region")
                }
                GridRow {
                    Text("Role").foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 4) {
                        TextField("Optional", text: $s.role).textFieldStyle(.roundedBorder).frame(width: 380).accessibilityLabel("Role, optional")
                            .autocorrectionDisabled()
                        Text("The ARN of a role in the same account. aws then acts as the role, for an hour at a time. "
                            + "Without a role, the credentials cannot change IAM.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                if !replacing {
                    GridRow {
                        Text("Key name").foregroundStyle(.secondary)
                        TextField("aws", text: $s.name).textFieldStyle(.roundedBorder).frame(width: 180).autocorrectionDisabled().accessibilityLabel("Key name")
                    }
                }
            }
            Callout(systemImage: "exclamationmark.triangle", tint: .orange,
                    text: Caveat.aws + " An unlock covers everything this IAM user or role can do in the account.")
                .font(.callout)
            Spacer()
        }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Stored: \(s.identity), AWS account \(s.account).", systemImage: "checkmark.circle.fill")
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
        let profile = awsProfile(s.name, region: s.region)
        return VStack(alignment: .leading, spacing: 12) {
            Label("Key \(s.name) stores the access key of \(s.identity.isEmpty ? "AWS account \(s.account)" : s.identity).", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            if key?.status != "ready" {
                Label("Confirm the key with a passkey before unlocking it.", systemImage: "circle.dotted")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text("Add to ~/.aws/config").font(.headline)
            VStack(alignment: .leading, spacing: 8) {
                Text(profile.trimmingCharacters(in: .newlines)).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button { copyToPasteboard(profile) } label: { Label("Copy", systemImage: "doc.on.doc") }
            }
            .padding(10)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
            Text("Then run aws --profile \(s.name) …  If the key is locked, an unlock is requested, and aws waits up to two minutes.")
                .font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Text("Next steps").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("• Remove this access key from ~/.aws/credentials and anywhere else it is saved. While it is there, "
                    + "any program can use AWS without SecondKey.")
                Text("• Better: create a new access key in the IAM console, store it here, and delete the old one. "
                    + "A copy of the old key works until it is deleted.")
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    // Ask the local agent, off the main thread: AWS may take a while to answer.
    private func call(_ req: AgentRequest) async -> Result<AgentReply, Error> {
        let c = store.client
        return await offPool { Result { try c.call(req, timeout: 45) } }
    }

    private func failed(_ r: Result<AgentReply, Error>) -> String? {
        switch r {
        case .failure(let e): return e.localizedDescription
        case .success(let rep):
            if let e = rep.error, !e.isEmpty {
                return e == "unknown operation" ? "The installed SecondKey is older than this app and cannot store access keys. Update SecondKey." : e
            }
            return nil
        }
    }

    private func add() async {
        s.error = s.problem()
        guard s.error == nil else { return }
        defer { s.doing = nil }

        if !replacing {
            s.doing = "Checking the account with AWS…"
            let who = await call(s.request("cloud.who"))
            if let e = failed(who) { s.error = e; return }
            guard case .success(let rep) = who, let c = rep.cloud, isAWSAccount("aws-" + c.account) else {
                s.error = "SecondKey could not find the AWS account for this access key. Try again."
                return
            }
            (s.account, s.identity) = (c.account, c.identity ?? "")
            let server = "aws-" + c.account
            if let k = key, k.cloud?.account != c.account {
                s.error = "A key named \(s.name) already exists and is not for AWS account \(c.account). Choose another name."
                return
            }
            if key == nil, let other = store.keys.first(where: { $0.hostNames.contains(server) }) {
                s.error = "Key \(other.name) is already for AWS account \(c.account). To store this access key there, "
                        + "open that key and choose Replace."
                return
            }
            do {
                // The plan names the key and the account, and nothing of the access key.
                let plan = AWSPlan(keys: [.init(name: s.name, users: ["aws"], max_ttl: "1h",
                                                servers: [.init(name: server, address: "sts.amazonaws.com", port: 443)])])
                if key == nil {
                    // Into the policy, as an administrator: the one step that changes what can be asked for.
                    try store.importPlan(plan, path: s.planPath,
                                         prompt: "SecondKey wants to add the key \(s.name) for AWS account \(c.account).")
                    await store.refresh()
                } else {
                    try store.writePlan(plan, path: s.planPath)
                }
            } catch {
                s.error = error.localizedDescription
                return
            }
            if key?.status == nil || key?.status == "missing" {
                s.doing = "Creating the key in the Secure Enclave…"
                store.makingKeys([s.name])
                let r = await Program.run(["import", "--plan", s.planPath, "--keys"], socket: store.client.path, timeout: 120)
                if !r.ok { s.error = r.output; return }
            }
        }

        s.doing = "Storing the access key…"
        var stored = await call(s.request("cloud.add", key: s.name))
        if case .success(let rep) = stored, rep.needsAdmin == true {
            // It keeps another access key, which goes only for an administrator.
            do { try store.agentAdmin("forget-access-key", s.name) } catch {
                s.error = error.localizedDescription
                return
            }
            stored = await call(s.request("cloud.add", key: s.name))
        }
        if let e = failed(stored) { s.error = e; return }
        if case .success(let rep) = stored, let c = rep.cloud {
            (s.account, s.identity) = (c.account, c.identity ?? s.identity)
        }
        s.forget()
        await store.refresh()
        s.phase = key?.status == "ready" ? .done : .confirm
    }
}
