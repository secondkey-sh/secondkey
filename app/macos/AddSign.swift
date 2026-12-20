// Keys that sign files: adding one, as `secondkey sign add` does it, and what a key's page
// shows of one. Such a key logs in nowhere: its one user is sign and its servers are named
// sign- and what it signs as (internal/wire/signing.go), so nothing here connects, installs or
// checks anything on a server.
//
// The app signs nothing and is handed no secret. Adding puts the key in the policy through the
// administrator dialog, with the name and the namespace each checked first, and has the local
// agent make the key. Signing opens a terminal that runs the installed `secondkey sign file`,
// which asks for an unlock only that command can use.
//
// A key that signs as git is the one git signs commits and tags with, once git is told to run
// the installed secondkey as its ssh-keygen (cmd/secondkey/gitsign.go). The app shows the lines
// `secondkey sign git NAME` prints and copies them: it runs no git command and changes nothing
// in git's settings.

import AppKit
import SwiftUI

extension AgentKey {
    // What one unlock of the key signs as: all its namespaces, or the ones the unlock is for.
    func signWords(_ only: [String]?) -> String {
        let some = (only ?? []).map(Sign.namespace).filter { !$0.isEmpty }
        return Sign.words(some.isEmpty ? signNamespaces : some)
    }

    // The key as git and a git host's settings take it; nil until the key is made.
    var gitKey: String? { signsGit ? Sign.gitKey(publicKey ?? "") : nil }
}

// What `secondkey sign git NAME` prints (gitSetup in cmd/secondkey/gitsign.go), for the app to
// show and copy. The two must change together.
extension Sign {
    // The longest unlock a new key gets from the installed program: as a key for a git host
    // for git, minutes for anything else (signTTL in cmd/secondkey/signcmd.go).
    static func longest(_ namespace: String) -> String { namespace == git ? "8 hours" : "30 minutes" }

    // A chip key's type and the key itself, with nothing after them; nil for anything else. It
    // goes inside quotes in a command the person pastes into a shell, so its shape is checked.
    static func gitKey(_ publicKey: String) -> String? {
        let parts = publicKey.split(whereSeparator: \.isWhitespace).map(String.init)
        guard parts.count >= 2, parts[0] == "ecdsa-sha2-nistp256",
              parts[1].range(of: "^[A-Za-z0-9+/]{16,}={0,2}$", options: .regularExpression) != nil
        else { return nil }
        return parts[0] + " " + parts[1]
    }

    // The three settings with which git signs with the key.
    static func gitConfig(publicKey: String, program: String = Program.installed) -> [String]? {
        guard let key = gitKey(publicKey) else { return nil }
        return [
            "git config --global gpg.format ssh",
            "git config --global gpg.ssh.program \(program)",
            "git config --global user.signingkey 'key::\(key)'",
        ]
    }

    // The two with which every commit and tag is signed, without -S.
    static let gitAlways = ["git config --global commit.gpgsign true", "git config --global tag.gpgsign true"]

    // The two with which git on this Mac checks signatures; nil for what is no key name.
    static func gitCheck(name: String) -> [String]? {
        guard Check.name(name) else { return nil }
        return [
            "secondkey sign signers \(name) --principal \"$(git config user.email)\" >> ~/.ssh/allowed_signers",
            "git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers",
        ]
    }

    static let gitSite = "For GitHub or GitLab to show the commits as verified, add this in the site's settings as a signing key "
        + "(GitHub: Settings, SSH and GPG keys, New SSH key, Key type: Signing Key)."
    static let gitAsks = "When git signs and the key is locked, this Mac asks by itself to unlock it for the app git runs in, "
        + "and git waits up to two minutes."
    // What is not protected with a key git signs with (rules 11 and 14), as the command says it.
    static let gitNot = [
        "It does not show you the commits. While the key is unlocked, any program in the app it is unlocked for "
            + "can sign any commit or tag as you, an AI agent in that app too.",
        "A signature cannot be taken back. If one was made that should not have been, take the key off the site.",
        "A signed commit says this key signed it. It does not say anybody read the change.",
        "The key cannot be copied or backed up. On another Mac you make another key and add it to the site too.",
    ]
}

extension Store {
    // Why a key called name cannot be added to sign as namespace; nil when it can. The policy
    // checks both again.
    func signProblem(name: String, namespace: String) -> String? {
        if !Check.name(name) { return "A key's name is letters, digits, dot, dash and underscore." }
        if !Sign.validNamespace(namespace) {
            return "Write what it signs as in letters, digits, dots, dashes and underscores, at most 59: for example file, or the name of what you release."
        }
        if let k = keys.first(where: { $0.name == name }), k.signNamespaces != [namespace] {
            return "There is a key called \(name) already, and it does not sign as \(namespace). Give this one another name."
        }
        if let other = keys.first(where: { $0.name != name && $0.signNamespaces.contains(namespace) }) {
            return "Key \(other.name) signs as \(namespace) already. A namespace has one key on this Mac."
        }
        return nil
    }

    // `secondkey admin key add NAME --sign NAMESPACE`, as an administrator: the one step that
    // changes what can be asked for. Both values are checked here, whoever calls.
    func addSignToPolicy(name: String, namespace: String) throws {
        guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
        guard Sign.validNamespace(namespace) else { throw ProvisionError.badInput("\(namespace) is not something a key can sign as.") }
        try runAsAdmin(forThisAgent(["admin", "key", "add", name, "--sign", namespace]),
                       prompt: "SecondKey wants to add a key that signs files as \(namespace) to its policy, called \(name).")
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
            panel.message = "Each file gets a FILE.sig beside it, signed with key \(key.name)."
            pick.addItems(withTitles: namespaces)
            let row = NSStackView(views: [NSTextField(labelWithString: "Sign as"), pick])
            row.edgeInsets = NSEdgeInsets(top: 8, left: 12, bottom: 8, right: 12)
            panel.accessoryView = row
            panel.isAccessoryViewDisclosed = true
        } else {
            panel.message = "Each file gets a FILE.sig beside it, signed as \(first) with key \(key.name)."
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
            Label(fill ? "Sign…" : "Sign files…", systemImage: "signature").frame(maxWidth: fill ? .infinity : nil)
        }
        .help("Choose files; \(TerminalApp.chosen.title) opens and signs them with secondkey sign file. "
            + "The window asks for an unlock only that command can use, which ends with it.")
        if prominent { button.buttonStyle(.borderedProminent).controlSize(.large) } else { button }
    }
}

// What is not protected with a key that signs files, in one box (rule 11).
struct SignCaution: View {
    let namespaces: [String]

    var body: some View {
        Callout(systemImage: "exclamationmark.triangle", tint: .orange, text: namespaces == [Sign.git] ? Self.gitText
                : "Not like a key for servers: an unlock does not choose what is signed. While the key is unlocked, the program "
                    + "it is unlocked for can sign any file as \(namespaces.joined(separator: ", ")), and you are not shown the files. "
                    + "A signature cannot be taken back: locking only stops new ones."
                    + (namespaces.contains(Sign.git) ? " As git, that is any commit or tag as you. " + Self.gitMeans : ""))
    }

    // For a key that signs as git and nothing else.
    static let gitText = "Not like a key for servers: an unlock does not choose what is signed. While the key is unlocked, any program "
        + "in the app it is unlocked for can sign any commit or tag as you, an AI agent in that app too, and you are not shown them. "
        + "A signature cannot be taken back: locking only stops new ones. " + gitMeans
    static let gitMeans = "If one was made that should not have been, take the key off the site. "
        + "A signed commit says this key signed it, not that anybody read the change."
}

// Lines for a terminal, with one button that copies them all.
struct CopyLines: View {
    let lines: [String]
    let button: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(lines, id: \.self) { line in
                    Text(line).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        .lineLimit(1).truncationMode(.middle)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Button { copyToPasteboard(lines.joined(separator: "\n") + "\n") } label: { Label(button, systemImage: "doc.on.doc") }
                .controlSize(.small)
        }
    }
}

// What `secondkey sign git NAME` prints: the settings with which git signs with the key, and
// the key for the git host's settings. Everything here is copied, nothing is run.
struct GitSetupBox: View {
    let publicKey: String

    var body: some View {
        if let config = Sign.gitConfig(publicKey: publicKey), let key = Sign.gitKey(publicKey) {
            VStack(alignment: .leading, spacing: 10) {
                Text("To have git sign with this key, run these three in a terminal. The app copies them and runs nothing.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                CopyLines(lines: config, button: "Copy the three commands")
                Text("Then git commit -S and git tag -s sign. To sign every commit and tag without -S:")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                CopyLines(lines: Sign.gitAlways, button: "Copy these two")
                Text(Sign.gitSite).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                CopyLines(lines: [key], button: "Copy the key")
            }
        } else {
            Text("The key is not made yet. Its page has the commands for git once it is.").font(.callout).foregroundStyle(.secondary)
        }
    }
}

// On a key's page, in the place of its servers: what it signs as, and how long it unlocks.
struct SignPanel: View {
    let key: AgentKey

    var body: some View {
        Panel(title: Sign.title(key.signNamespaces)) {
            ForEach(key.signNamespaces, id: \.self) { ns in
                HStack(spacing: 10) {
                    Image(systemName: "signature").foregroundStyle(.secondary).frame(width: 18)
                    Text("as " + ns).fontWeight(.medium).textSelection(.enabled)
                    Spacer()
                }
            }
            Text(key.signNamespaces == [Sign.git]
                 ? "Signs commits and tags, which git signs as git. It is on no server and logs in nowhere. "
                   + "git signs with it once it is set up to, below."
                 : "Signs files as \(key.signNamespaces.joined(separator: ", ")). It is on no server and logs in nowhere. "
                   + "A signature is a FILE.sig beside the file, as ssh-keygen -Y sign writes it."
                   + (key.signsGit ? " As git it signs commits and tags, once git is set up to, below." : ""))
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            SignCaution(namespaces: key.signNamespaces).font(.callout)
            KeySettingsLines(key: key).font(.caption).foregroundStyle(.secondary)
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
                Button { copyToPasteboard(line + "\n") } label: { Label("Copy the line for a signers file", systemImage: "doc.on.doc") }
                    .controlSize(.small)
                Spacer()
            }
            Text("They put it in a file and check with: " + Sign.verifyCommand(namespace))
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }
    }
}

// On a key's page, lower down: the line for those who check, and that the key lives only here.
struct SignCheckPanel: View {
    let key: AgentKey

    var body: some View {
        if key.signsGit, let p = key.publicKey {
            Panel(title: "Set up git") {
                GitSetupBox(publicKey: p)
                if let check = Sign.gitCheck(name: key.name) {
                    Text("For git on this Mac to check signatures (git log --show-signature), give it a file of signers:")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    CopyLines(lines: check, button: "Copy these two")
                }
                Text("The key cannot be copied or backed up: it works only in this Mac's chip. "
                    + "On another Mac you make another key and add it to the site too.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        // A key that signs only as git is checked by git and by the site, not with a line of its own.
        if key.signNamespaces != [Sign.git], let line = key.signersLine {
            Panel(title: "For whoever checks the signatures") {
                SignersBox(line: line, namespace: key.signNamespaces.first ?? "")
                Text("The key cannot be copied or backed up: it works only in this Mac's chip. If this Mac is lost, so is the key. "
                    + "Keep a second signer for anything that must outlive this Mac.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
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
    // Git commits and tags: what it signs as is git, and nothing is typed.
    @Published var git = false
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
    private var namespace: String { s.git ? Sign.git : s.namespace.trimmingCharacters(in: .whitespaces) }
    // Typed or chosen, git is git.
    private var forGit: Bool { namespace == Sign.git }
    private var key: AgentKey? { store.keys.first { $0.name == name } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Not while a name that starts with git is being typed: the title would jump.
            Text(s.git || (forGit && s.phase != .form) ? "Add a key that signs commits and tags" : "Add a key that signs files")
                .font(.title2.weight(.semibold))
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
                    Button("Add the key…") { Task { await add() } }
                        .keyboardShortcut(.defaultAction).disabled(s.doing != nil)
                }
            }
        }
        .padding(20)
        .frame(width: 640, height: forGit && s.phase == .done ? 660 : 500)
        .onChange(of: key?.status) { _, status in
            if s.phase == .confirm && status == "ready" { s.phase = .done }
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(s.git
                 ? "A key in this Mac's chip that signs your commits and tags and logs in nowhere. It signs only while it is "
                   + "unlocked, with Touch ID or your phone. GitHub and GitLab show what it signs as verified, once the key is "
                   + "on your account there as a signing key."
                 : "A key in this Mac's chip that signs files and logs in nowhere: releases, backups, anything a file is. "
                   + "It signs only while it is unlocked, with Touch ID or your phone. A signature checks anywhere with "
                   + "ssh-keygen -Y verify, with no SecondKey.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("It signs").foregroundStyle(.secondary)
                    Picker("", selection: $s.git) {
                        Text("Files").tag(false)
                        Text("Git commits and tags").tag(true)
                    }
                    .pickerStyle(.segmented).labelsHidden().frame(width: 300)
                }
                GridRow {
                    Text("Key").foregroundStyle(.secondary)
                    TextField(s.git ? "commits" : "release", text: $s.name).textFieldStyle(.roundedBorder).frame(width: 220).autocorrectionDisabled()
                }
                GridRow {
                    Text("Signs as").foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 4) {
                        if s.git {
                            Text(Sign.git).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                            Text("What git signs commits and tags as. It is not yours to choose: git checks for nothing else.")
                                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                .frame(width: 460, alignment: .leading)
                        } else {
                            TextField("my-app-release", text: $s.namespace).textFieldStyle(.roundedBorder).frame(width: 280)
                                .font(.system(.body, design: .monospaced)).autocorrectionDisabled()
                            Text("What the signatures are for, as in ssh-keygen -Y sign -n. A signature made as one thing does not "
                                + "check as another, so name what you sign: my-app-release, or file for files in general.")
                                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                .frame(width: 460, alignment: .leading)
                        }
                    }
                }
            }
            SignCaution(namespaces: [namespace.isEmpty ? "what you name above" : namespace]).font(.callout)
            Text("Adding it asks for an administrator, once, to put the key in the policy, unlocked for at most \(Sign.longest(namespace)) "
                + "at a time. Then the local agent makes the key in the chip, and your phone confirms it. "
                + (forGit ? "After that you set git up to use it, with three commands the app gives you. " : "")
                + "The key cannot be copied or backed up.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    private var confirm: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Made in this Mac's chip: key \(name), to sign \(forGit ? "commits and tags, as git" : "files as " + namespace).",
                  systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            Text("Confirm the new key on your phone").font(.headline)
            Text("Open the approval pages, check that the key shows the code below, and tap Confirm. Until then it cannot be unlocked.")
                .fixedSize(horizontal: false, vertical: true)
            HStack(alignment: .top, spacing: 20) {
                HStack {
                    Image(systemName: "circle.dotted").foregroundStyle(.secondary)
                    Text(name).fontWeight(.medium)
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

    // For git: the settings with which git signs with the key, in the place of the signers line.
    private var doneGit: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Key \(name) signs commits and tags, as git.", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            if key?.status != "ready" {
                Label("The key is not confirmed on your phone yet. Until it is, it cannot be unlocked.", systemImage: "circle.dotted")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text("Set up git").font(.headline)
            GitSetupBox(publicKey: key?.publicKey ?? "")
                .padding(10)
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
            Text(Sign.gitAsks + " The key's page keeps these commands.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            Text("What this does not do").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Sign.gitNot, id: \.self) { Text("• " + $0) }
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    @ViewBuilder private var done: some View {
        if forGit { doneGit } else { doneFiles }
    }

    private var doneFiles: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Key \(name) signs files as \(namespace).", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green).fixedSize(horizontal: false, vertical: true)
            if key?.status != "ready" {
                Label("The key is not confirmed on your phone yet. Until it is, it cannot be unlocked.", systemImage: "circle.dotted")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text("To sign: Sign files… on the key's page, or in a terminal: secondkey sign file \(name) FILE. "
                + "It writes FILE.sig beside the file, after you approve an unlock.")
                .font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            Text("Whoever checks the signatures needs this line").font(.headline)
            if let line = key?.signersLine {
                SignersBox(line: line, namespace: namespace)
                    .padding(10)
                    .background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
            } else {
                Text("The key's page has it once the key is made.").font(.callout).foregroundStyle(.secondary)
            }
            Text("What this does not do").font(.headline)
            VStack(alignment: .leading, spacing: 6) {
                Text("• It does not choose what is signed. While the key is unlocked, the program it is unlocked for can sign "
                    + "any file as \(namespace). Unlock it for minutes, and lock it when the signing is done.")
                Text("• A signature cannot be taken back. Locking the key stops new ones; those made stay good for as long "
                    + "as the line above is in a signers file.")
                Text("• The key cannot be copied or backed up: it works only in this Mac's chip. If this Mac is lost, so is "
                    + "the key. Keep a second signer for anything that must outlive this Mac.")
            }
            .font(.callout).fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
    }

    private func add() async {
        s.name = name
        s.namespace = namespace
        s.error = store.signProblem(name: name, namespace: namespace)
        guard s.error == nil else { return }
        defer { s.doing = nil }
        if key == nil {
            do {
                try store.addSignToPolicy(name: name, namespace: namespace)
            } catch ProvisionError.cancelled {
                return
            } catch {
                let why = error.localizedDescription
                s.error = why.contains("flag provided but not defined")
                    ? "The SecondKey installed is older than this app and makes no keys that sign files. Update SecondKey." : why
                return
            }
            await store.refresh()
        }
        if key?.status == nil || key?.status == "missing" {
            s.doing = "Making the key in this Mac's chip…"
            let r = await Program.run(["key", "create", name], socket: store.client.path, timeout: 60)
            if !r.ok { s.error = r.output; return }
            await store.refresh()
        }
        s.phase = key?.status == "ready" ? .done : .confirm
    }
}
