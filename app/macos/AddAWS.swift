// Adding an AWS account, as `secondkey aws add` does it: AWS is asked which account the access
// key is for, the key goes into the policy through the administrator dialog, the local agent
// makes it and stores the access key encrypted to the chip, and the phone confirms the key.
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
        if id.range(of: "^[A-Z0-9]{16,128}$", options: .regularExpression) == nil {
            return "That is not an access key id. It is 20 capital letters and digits, and begins with AKIA."
        }
        if id.hasPrefix("ASIA") {
            return "That access key (ASIA…) is a temporary one, which ends by itself. Give the lasting access key of an IAM user (AKIA…)."
        }
        let sec = secret.trimmingCharacters(in: .whitespaces)
        if sec.isEmpty || sec.contains(" ") { return "Give the secret access key: one line with no spaces." }
        if !Check.name(name) { return "A key's name is letters, digits, dot, dash and underscore." }
        if region.range(of: "^[a-z]{2}-[a-z]+-[0-9]$", options: .regularExpression) == nil {
            return "Write the region like eu-central-1."
        }
        if !role.isEmpty && role.range(of: "^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}$", options: .regularExpression) == nil {
            return "A role's ARN looks like arn:aws:iam::123456789012:role/NAME."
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
                Spacer()
                Button(s.phase == .form ? "Cancel" : "Close") { dismiss() }.keyboardShortcut(.cancelAction)
                if s.phase == .form {
                    Button(replacing ? "Store the access key" : "Add the key…") { Task { await add() } }
                        .keyboardShortcut(.defaultAction).disabled(s.doing != nil)
                }
            }
        }
        .padding(20)
        .frame(width: 640, height: 560)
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
                 ? "The access key kept under \(s.name) is replaced by this one. It must be for the same AWS account."
                 : "A key in this Mac's chip that keeps an access key of an IAM user. The aws command, Terraform and the AWS SDKs get "
                   + "credentials from it only while it is unlocked, with Touch ID or your phone. AWS is asked which account the "
                   + "access key is for, so there is no account number to type.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Access key id").foregroundStyle(.secondary)
                    TextField("AKIA…", text: $s.keyID).textFieldStyle(.roundedBorder).frame(width: 280)
                        .font(.system(.body, design: .monospaced)).autocorrectionDisabled()
                }
                GridRow {
                    Text("Secret access key").foregroundStyle(.secondary)
                    SecureField("not shown", text: $s.secret).textFieldStyle(.roundedBorder).frame(width: 380)
                }
                GridRow {
                    Text("Region").foregroundStyle(.secondary)
                    TextField("us-east-1", text: $s.region).textFieldStyle(.roundedBorder).frame(width: 180).autocorrectionDisabled()
                }
                GridRow {
                    Text("Role").foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 4) {
                        TextField("none: act as the user", text: $s.role).textFieldStyle(.roundedBorder).frame(width: 380)
                            .autocorrectionDisabled()
                        Text("A role's ARN, in the same account. With one, aws acts as the role, for an hour at a time. "
                            + "Without one, AWS does not let these credentials change IAM.")
                            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
                if !replacing {
                    GridRow {
                        Text("Key").foregroundStyle(.secondary)
                        TextField("aws", text: $s.name).textFieldStyle(.roundedBorder).frame(width: 180).autocorrectionDisabled()
                    }
                }
            }
            Callout(systemImage: "exclamationmark.triangle", tint: .orange,
                    text: "Not like a key for servers: the program is handed credentials and can copy them. A copy works until the "
                        + "unlock's end, and never less than 15 minutes, also after you lock. One unlock covers everything this "
                        + "IAM user, or the role, may do in the account.")
                .font(.callout)
            Text("The access key goes from here to the local agent on this Mac, which encrypts it to the chip. "
                + "The broker never sees it, and the app keeps no copy.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Stored: \(s.identity), AWS account \(s.account).", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            Text("Confirm the new key on your phone").font(.headline)
            Text("Open the approval pages, check that the key shows the code below, and tap Confirm. Until then it cannot be unlocked.")
                .fixedSize(horizontal: false, vertical: true)
            HStack(alignment: .top, spacing: 20) {
                HStack {
                    Image(systemName: "circle.dotted").foregroundStyle(.secondary)
                    Text(s.name).fontWeight(.medium)
                    Spacer()
                    Text(keyCode(key?.fingerprint) ?? "…").font(.system(.body, design: .monospaced))
                }
                .frame(maxWidth: 320)
                Spacer()
                if let site = store.site { QRCode(text: site + "/") }
            }
            HStack {
                if store.site != nil { Button("Open the approval pages on this Mac") { store.openSite() } }
                Spacer()
                Button("Go on without waiting") { s.phase = .done }
            }
            Spacer()
        }
    }

    private var done: some View {
        let profile = awsProfile(s.name, region: s.region)
        return VStack(alignment: .leading, spacing: 12) {
            Label("Key \(s.name) keeps the access key of \(s.identity.isEmpty ? "AWS account \(s.account)" : s.identity). "
                + "It is encrypted to this Mac's chip and opens only while the key is unlocked.", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            if key?.status != "ready" {
                Label("The key is not confirmed on your phone yet. Until it is, it cannot be unlocked.", systemImage: "circle.dotted")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text("Put this in ~/.aws/config").font(.headline)
            VStack(alignment: .leading, spacing: 8) {
                Text(profile.trimmingCharacters(in: .newlines)).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button { copyToPasteboard(profile) } label: { Label("Copy these lines", systemImage: "doc.on.doc") }
            }
            .padding(10)
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
            Text("Then: aws --profile \(s.name) …  A locked key asks you to approve an unlock by itself, and aws waits up to two minutes. "
                + "The key's page has these lines again.")
                .font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Text("What to do now, yourself").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("• Take this access key out of ~/.aws/credentials and anywhere else it is written. While it is there, "
                    + "any program can use AWS without SecondKey.")
                Text("• Better still, make a new access key in the IAM console, store that one here, and delete the old one: "
                    + "whatever copied the old one from a file keeps working until it is deleted.")
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    // Ask the local agent, off the main thread: AWS may take a while to answer.
    private func call(_ req: AgentRequest) async -> Result<AgentReply, Error> {
        let c = store.client
        return await Task.detached { Result { try c.call(req, timeout: 45) } }.value
    }

    private func failed(_ r: Result<AgentReply, Error>) -> String? {
        switch r {
        case .failure(let e): return e.localizedDescription
        case .success(let rep):
            if let e = rep.error, !e.isEmpty {
                return e == "unknown operation" ? "The local agent is older than this app and keeps no access keys. Update SecondKey." : e
            }
            return nil
        }
    }

    private func add() async {
        s.error = s.problem()
        guard s.error == nil else { return }
        defer { s.doing = nil }

        if !replacing {
            s.doing = "Asking AWS which account the access key is for…"
            let who = await call(s.request("cloud.who"))
            if let e = failed(who) { s.error = e; return }
            guard case .success(let rep) = who, let c = rep.cloud, isAWSAccount("aws-" + c.account) else {
                s.error = "The local agent did not say which AWS account the access key is for."
                return
            }
            (s.account, s.identity) = (c.account, c.identity ?? "")
            let server = "aws-" + c.account
            if let k = key, k.cloud?.account != c.account {
                s.error = "There is a key called \(s.name) already, and it is not for AWS account \(c.account). Give this one another name."
                return
            }
            if key == nil, let other = store.keys.first(where: { $0.hostNames.contains(server) }) {
                s.error = "Key \(other.name) is for AWS account \(c.account) already. To give it this access key instead, "
                    + "open that key and choose Replace."
                return
            }
            do {
                // The plan names the key and the account, and nothing of the access key.
                let plan = AWSPlan(keys: [.init(name: s.name, users: ["aws"], max_ttl: "1h",
                                                servers: [.init(name: server, address: "sts.amazonaws.com", port: 443)])])
                let dir = (s.planPath as NSString).deletingLastPathComponent
                try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                let enc = JSONEncoder()
                enc.outputFormatting = [.prettyPrinted, .sortedKeys]
                try enc.encode(plan).write(to: URL(fileURLWithPath: s.planPath), options: .atomic)
                if key == nil {
                    // Into the policy, as an administrator: the one step that changes what can be asked for.
                    try store.runAsAdmin(store.forThisAgent(["admin", "key", "import", s.planPath]),
                                         prompt: "SecondKey wants to add a key for AWS account \(c.account) to its policy, called \(s.name).")
                    await store.refresh()
                }
            } catch {
                s.error = error.localizedDescription
                return
            }
            if key?.status == nil || key?.status == "missing" {
                s.doing = "Making the key in this Mac's chip…"
                let r = await Program.run(["import", "--plan", s.planPath, "--keys"], socket: store.client.path, timeout: 120)
                if !r.ok { s.error = r.output; return }
            }
        }

        s.doing = "Storing the access key…"
        let stored = await call(s.request("cloud.add", key: s.name))
        if let e = failed(stored) { s.error = e; return }
        if case .success(let rep) = stored, let c = rep.cloud {
            (s.account, s.identity) = (c.account, c.identity ?? s.identity)
        }
        s.forget()
        await store.refresh()
        s.phase = key?.status == "ready" ? .done : .confirm
    }
}
