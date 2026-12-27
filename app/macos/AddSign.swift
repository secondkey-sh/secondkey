// Keys that sign files: adding one, as `secondkey sign add` does it, and what a key's page
// shows of one. Such a key logs in nowhere: its one user is sign and its servers are named
// sign- and what it signs as (internal/wire/signing.go), so nothing here connects, installs or
// checks anything on a server.
//
// The app signs nothing and is handed no secret. Adding puts the key in the policy through the
// administrator dialog, with the name and the namespace each checked first, and has the local
// agent make the key. Signing opens a terminal that runs the installed `secondkey sign file`,
// which asks for an unlock only that command can use.

import AppKit
import SwiftUI

extension AgentKey {
    // What one unlock of the key signs as: all its namespaces, or the ones the unlock is for.
    func signWords(_ only: [String]?) -> String {
        let some = (only ?? []).map(Sign.namespace).filter { !$0.isEmpty }
        return "signs files as " + (some.isEmpty ? signNamespaces : some).joined(separator: ", ")
    }
}

extension Store {
    // Why a key called name cannot be added to sign as namespace; nil when it can. The policy
    // checks both again.
    func signProblem(name: String, namespace: String) -> String? {
        if !Check.name(name) { return "A key name can contain letters, digits, dots, dashes and underscores." }
        if !Sign.validNamespace(namespace) {
            return "Enter what the key signs as, up to 59 letters, digits, dots, dashes and underscores. For example: file, or my-app-release."
        }
        if let k = keys.first(where: { $0.name == name }), k.signNamespaces != [namespace] {
            return "A key named \(name) already exists and does not sign as \(namespace). Choose another name."
        }
        if let other = keys.first(where: { $0.name != name && $0.signNamespaces.contains(namespace) }) {
            return "Key \(other.name) already signs as \(namespace). Only one key on this Mac can sign as it."
        }
        return nil
    }

    // `secondkey admin key add NAME --sign NAMESPACE`, as an administrator: the one step that
    // changes what can be asked for. Both values are checked here, whoever calls.
    func addSignToPolicy(name: String, namespace: String) throws {
        guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
        guard Sign.validNamespace(namespace) else { throw ProvisionError.badInput("\(namespace) is not a valid name to sign as.") }
        try runAsAdmin(forThisAgent(["admin", "key", "add", name, "--sign", namespace]),
                       prompt: "SecondKey wants to add the key \(name) to sign files as \(namespace).")
    }

    // Sign files…: asks which files, and as what where the key signs as several things, then
    // opens the terminal that signs them.
    func chooseFilesToSign(_ key: AgentKey) {
        let namespaces = key.signNamespaces
        guard let first = namespaces.first else { return }
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.prompt = "Sign"
        let pick = NSPopUpButton(frame: .zero, pullsDown: false)
        if namespaces.count > 1 {
            panel.message = "Each signature is saved next to its file as FILE.sig, signed with key \(key.name)."
            pick.addItems(withTitles: namespaces)
            let row = NSStackView(views: [NSTextField(labelWithString: "Sign as"), pick])
            row.edgeInsets = NSEdgeInsets(top: 8, left: 12, bottom: 8, right: 12)
            panel.accessoryView = row
            panel.isAccessoryViewDisclosed = true
        } else {
            panel.message = "Each signature is saved next to its file as FILE.sig, signed as \(first) with key \(key.name)."
        }
        guard panel.runModal() == .OK, !panel.urls.isEmpty else { return }
        signFiles(key, as: namespaces.count > 1 ? pick.titleOfSelectedItem ?? first : first, panel.urls.map(\.path))
    }

    // Only as something the key signs as: the command checks it again, and the local agent
    // decides from what a passkey signed.
    func signFiles(_ key: AgentKey, as namespace: String, _ files: [String]) {
        guard key.signNamespaces.contains(namespace) else {
            note(key.name, "Key \(key.name) does not sign as \(namespace).", .problem)
            return
        }
        do { try Program.signFiles(key: key.name, namespace: namespace, files: files) } catch {
            note(key.name, error.localizedDescription, .problem)
        }
    }
}

// Sign files…, where a key for servers has Connect.
struct SignFilesButton: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    var prominent = false
    // fill: as wide as the place it is given, for a column of buttons.
    var fill = false

    var body: some View {
        let button = Button { store.chooseFilesToSign(key) } label: {
            Label(fill ? "Sign…" : "Sign Files…", systemImage: "signature").frame(maxWidth: fill ? .infinity : nil)
        }
        .help("Choose files to sign in \(TerminalApp.chosen.title). "
                + "An unlock is requested that only that command can use")
        if prominent { button.buttonStyle(.borderedProminent).controlSize(.large) } else { button }
    }
}

// What is not protected with a key that signs files, in one box (rule 11).
struct SignCaution: View {
    let namespaces: [String]

    var body: some View {
        Callout(systemImage: "exclamationmark.triangle", tint: .orange,
                text: "An unlock is for a time, not for a file. While the key is unlocked, the program that requested it can sign "
                    + "any file as \(namespaces.joined(separator: ", ")). " + Caveat.sign)
    }
}

// On a key's page, in the place of its servers: what it signs as, and how long it unlocks.
struct SignPanel: View {
    let key: AgentKey

    var body: some View {
        Panel(title: "Signing") {
            ForEach(key.signNamespaces, id: \.self) { ns in
                HStack(spacing: 10) {
                    Image(systemName: "signature").foregroundStyle(.secondary).frame(width: 18).accessibilityHidden(true)
                    Text("as " + ns).fontWeight(.medium).textSelection(.enabled)
                    Spacer()
                }
            }
            Text("Signs files as \(key.signNamespaces.joined(separator: ", ")) and cannot log in to a server. "
                    + "A signature is saved next to the file as FILE.sig, in the format of ssh-keygen -Y sign.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            SignCaution(namespaces: key.signNamespaces).font(.callout)
            Divider()
            KeySettingsLines(key: key)
        }
    }
}

// The line whoever checks the signatures needs, with Copy, and how they check.
struct SignersBox: View {
    let line: String
    let namespace: String

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(line).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                .lineLimit(3).truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Button { copyToPasteboard(line + "\n") } label: { Label("Copy Signers Line", systemImage: "doc.on.doc") }
                    .controlSize(.small)
                Spacer()
            }
            Text("To verify a signature, save the line to a file and run: " + Sign.verifyCommand(namespace))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }
    }
}

// On a key's page, lower down: the line for those who check, and that the key lives only here.
struct SignCheckPanel: View {
    let key: AgentKey

    var body: some View {
        if let line = key.signersLine {
            Panel(title: "Verification") {
                SignersBox(line: line, namespace: key.signNamespaces.first ?? "")
                Text("The key cannot be copied or backed up. It works only on this Mac, "
                    + "so keep a second signer for anything that must outlive it.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

@MainActor
final class AddSignState: ObservableObject {
    enum Phase { case form, confirm, done }
    @Published var phase = Phase.form
    @Published var name = ""
    @Published var namespace = ""
    @Published var error: String?
    // What is being done, while it is.
    @Published var doing: String?
}

struct AddSignSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @StateObject private var s: AddSignState

    // A state is given only to draw a later step (.claude/skills/app-ui).
    init(state: AddSignState? = nil) {
        _s = StateObject(wrappedValue: state ?? AddSignState())
    }

    private var name: String { s.name.trimmingCharacters(in: .whitespaces) }
    private var namespace: String { s.namespace.trimmingCharacters(in: .whitespaces) }
    private var key: AgentKey? { store.keys.first { $0.name == name } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add a signing key").font(.title2.weight(.semibold))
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
                else if s.phase == .form { AdminNote() }
                Spacer()
                Button(s.phase == .form ? "Cancel" : "Close") { dismiss() }.keyboardShortcut(.cancelAction)
                if s.phase == .form {
                    Button("Add Key…") { Task { await add() } }
                        .keyboardShortcut(.defaultAction).disabled(s.doing != nil)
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
            Text("A key in this Mac's Secure Enclave that signs files, such as releases, and cannot log in anywhere. "
                + "Anyone can verify a signature with ssh-keygen -Y verify, without SecondKey.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Key").foregroundStyle(.secondary)
                    TextField("release", text: $s.name).textFieldStyle(.roundedBorder).frame(width: 220).autocorrectionDisabled().accessibilityLabel("Key name")
                }
                GridRow {
                    Text("Signs as").foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 4) {
                        TextField("my-app-release", text: $s.namespace).textFieldStyle(.roundedBorder).frame(width: 280).accessibilityLabel("Signs as")
                            .font(.system(.body, design: .monospaced)).autocorrectionDisabled()
                        Text("The purpose of the signatures, as in ssh-keygen -Y sign -n: my-app-release, or file for files in general. "
                            + "A signature is valid only for the purpose it was made for.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            .frame(width: 460, alignment: .leading)
                    }
                }
            }
            SignCaution(namespaces: [namespace.isEmpty ? "the name above" : namespace]).font(.callout)
            Text("The key is then confirmed with a passkey. It cannot be copied or backed up.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Key \(name) created. It signs files as \(namespace).", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            ConfirmGuide(name: name)
            HStack {
                Spacer()
                Button("Confirm Later") { s.phase = .done }
            }
            Spacer()
        }
    }

    private var done: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Key \(name) signs files as \(namespace).", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            if key?.status != "ready" {
                Label("Confirm the key with a passkey before unlocking it.", systemImage: "circle.dotted")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text("To sign, click Sign Files… on the key's page, or run secondkey sign file \(name) FILE in a terminal. "
                + "Once the unlock is approved, the signature is saved as FILE.sig.")
                .font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Text("Line for verifying signatures").font(.headline)
            if let line = key?.signersLine {
                SignersBox(line: line, namespace: namespace)
                    .padding(10)
                    .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
            } else {
                Text("Available on the key's page once the key is created.").font(.callout).foregroundStyle(.secondary)
            }
            Text("Limitations").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("• An unlock is for a time, not for a file. Unlock for a few minutes, and lock when done.")
                Text("• " + Caveat.sign + " Signatures stay valid while the line above is in a signers file.")
                Text("• The key cannot be copied or backed up. Keep a second signer for anything that must outlive this Mac.")
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    private func add() async {
        s.name = name
        s.namespace = namespace
        s.error = store.signProblem(name: name, namespace: namespace)
        guard s.error == nil, s.doing == nil else { return }
        // Busy from here on, the read after the administrator dialog included.
        s.doing = "Adding the key…"
        defer { s.doing = nil }
        if key == nil {
            do {
                try store.addSignToPolicy(name: name, namespace: namespace)
            } catch ProvisionError.cancelled {
                return
            } catch {
                let why = error.localizedDescription
                s.error = why.contains("flag provided but not defined")
                    ? "The installed SecondKey is older than this app and cannot create signing keys. Update SecondKey." : why
                return
            }
            await store.refresh()
        }
        if key?.status == nil || key?.status == "missing" {
            s.doing = "Creating the key in the Secure Enclave…"
            store.makingKeys([name])
            let r = await Program.run(["key", "create", name], socket: store.client.path, timeout: 60)
            if !r.ok { s.error = r.output; return }
            await store.refresh()
        }
        s.phase = key?.status == "ready" ? .done : .confirm
    }
}
