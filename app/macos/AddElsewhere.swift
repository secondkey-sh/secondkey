// Adding a key on another Mac, from this one: a terminal window that logs in to that Mac with
// your own ssh and runs the installed `secondkey` there, as you. That Mac's local agent makes
// the key in its own chip (a key works only where it was made), its sudo asks for its password
// in that window, and your phone confirms the key, as when you add one at that Mac. Nothing new
// is trusted: this Mac only types the command. An access key typed in that window goes inside
// ssh to the command on that Mac; no broker sees it.

import AppKit
import SwiftUI

enum AddElsewhere: String, CaseIterable, Identifiable {
    case aws, azure, digitalocean, github, gitlab, sign, servers

    var id: String { rawValue }

    var menuTitle: String {
        switch self {
        case .aws: return "AWS Account…"
        case .azure: return "Azure Sign-In…"
        case .digitalocean: return "DigitalOcean Token…"
        case .github: return "GitHub…"
        case .gitlab: return "GitLab…"
        case .sign: return "Signing Key…"
        case .servers: return "Servers from ssh Config…"
        }
    }

    func title(_ mac: String) -> String {
        switch self {
        case .aws: return "Add an AWS account on \(mac)"
        case .azure: return "Add an Azure sign-in on \(mac)"
        case .digitalocean: return "Add a DigitalOcean token on \(mac)"
        case .github: return "Add a GitHub key on \(mac)"
        case .gitlab: return "Add a GitLab key on \(mac)"
        case .sign: return "Add a signing key on \(mac)"
        case .servers: return "Add servers on \(mac)"
        }
    }

    // What runs there, after the installed program's path. A key that signs files is given
    // its name and what it signs as (signArgs).
    var args: [String] {
        switch self {
        case .aws: return ["aws", "add"]
        case .azure: return ["azure", "add"]
        case .digitalocean: return ["digitalocean", "add"]
        case .github: return ["git", "add", "github"]
        case .gitlab: return ["git", "add", "gitlab"]
        case .sign: return ["sign", "add"]
        case .servers: return ["import"]
        }
    }

    // `sign add NAME --as NAMESPACE`, each checked; nil if one is not what the policy takes.
    static func signArgs(name: String, namespace: String) -> [String]? {
        guard Check.name(name), Sign.validNamespace(namespace) else { return nil }
        return ["sign", "add", name, "--as", namespace]
    }

    func steps(_ mac: String) -> [String] {
        let command = self == .sign ? "sign add NAME --as WHAT" : args.joined(separator: " ")
        var s = ["A terminal window logs in to \(mac) with your ssh and runs `secondkey \(command)` there."]
        switch self {
        case .sign:
            s.append("The key signs files on \(mac) and cannot log in anywhere. While it is unlocked, the program that requested it can sign any file, and a signature cannot be taken back.")
            s.append("When it finishes, the window shows the line needed to verify signatures.")
        case .aws:
            s.append("Type the access key in that window. It goes over ssh only to SecondKey on \(mac), and the secret is not shown on screen.")
        case .digitalocean:
            s.append("Type the API token in that window. It goes over ssh only to SecondKey on \(mac), and is not shown on screen.")
        case .azure:
            s.append("Microsoft's sign-in page opens in a browser on \(mac), and the sign-in is finished there: at its screen, or through Screen Sharing. The window also shows the link.")
        case .github, .gitlab:
            s.append("When it finishes, the window shows the public key to paste into the git host.")
        case .servers:
            s.append("It reads your ssh config on \(mac) and installs each new key on its servers with your ssh from there.")
        }
        s.append("sudo asks once for the administrator password on \(mac).")
        s.append("The key is created on \(mac) and must be confirmed with a passkey.")
        return s
    }
}

extension Program {
    // `ssh -t TARGET secondkey ARGS` in a new terminal window. ssh joins the words into one
    // command for the shell on that Mac, so each must be plain: openInTerminal checks them.
    static func openOnOtherMac(_ target: String, _ args: [String]) throws {
        guard SSHTarget.valid(target) else { throw ProvisionError.badInput("\(target) is not a valid user@address or address.") }
        try openInTerminal([args], pause: true, holdOnFailure: true, via: target)
    }
}

// How this Mac reaches another over ssh: user@address, remembered for each Mac.
enum SSHTarget {
    static func valid(_ s: String) -> Bool {
        let parts = s.split(separator: "@", omittingEmptySubsequences: false)
        switch parts.count {
        case 1: return Check.address(s)
        case 2: return Check.user(String(parts[0])) && Check.address(String(parts[1]))
        default: return false
        }
    }

    static func saved(for mac: AgentMac) -> String {
        if let s = UserDefaults.standard.string(forKey: key(mac)), valid(s) { return s }
        // A first guess: you, at the address of its approval pages. Often the same Mac.
        if let site = mac.site, let host = URL(string: site)?.host, Check.address(host) {
#if PROBE
            if probeMadeUp != nil { return "ann@\(host)" }
#endif
            return "\(NSUserName())@\(host)"
        }
        return ""
    }

    static func save(_ s: String, for mac: AgentMac) { UserDefaults.standard.set(s, forKey: key(mac)) }

    private static func key(_ mac: AgentMac) -> String { "sshTarget." + mac.name }
}

// The sheet's form, and which sheet the page has open. Objects, not @State (see LoginItemState).
@MainActor
final class AddElsewhereState: ObservableObject {
    @Published var target = ""
    @Published var problem: String?
    // For a key that signs files: its name, and what it signs as.
    @Published var name = ""
    @Published var namespace = ""
}

@MainActor
final class AddElsewhereChoice: ObservableObject {
    @Published var kind: AddElsewhere?
}

struct AddElsewhereSheet: View {
    @Environment(\.dismiss) private var dismiss
    let mac: AgentMac
    let kind: AddElsewhere
    @StateObject private var s = AddElsewhereState()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(kind.title(mac.name)).font(.title2.weight(.semibold))
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Array(kind.steps(mac.name).enumerated()), id: \.offset) { i, step in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text("\(i + 1).").foregroundStyle(.secondary).monospacedDigit()
                        Text(.init(step)).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if kind == .sign {
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 12, verticalSpacing: 8) {
                    GridRow {
                        Text("Key name").foregroundStyle(.secondary)
                        TextField("release", text: $s.name).textFieldStyle(.roundedBorder).frame(width: 200).autocorrectionDisabled()
                            .accessibilityLabel("Key name")
                    }
                    GridRow {
                        Text("Signs as").foregroundStyle(.secondary)
                        TextField("my-app-release", text: $s.namespace).textFieldStyle(.roundedBorder).frame(width: 260)
                            .font(.body.monospaced()).autocorrectionDisabled()
                            .accessibilityLabel("Signs as")
                    }
                }
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("Log in to \(mac.name) as").font(.headline)
                TextField("you@\(mac.name).local", text: $s.target)
                    .textFieldStyle(.roundedBorder).font(.body.monospaced())
                    .onSubmit(open)
                    .accessibilityLabel("Log in to \(mac.name) as")
                Text("Use user@address or a name from your ~/.ssh/config. Remote Login must be on for \(mac.name) (System Settings > General > Sharing).")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            HStack {
                if let problem = s.problem {
                    Label(problem, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Open \(TerminalApp.chosen.title)", action: open)
                    .keyboardShortcut(.defaultAction).disabled(s.target.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 520, height: kind == .sign ? 500 : 390)
        .onAppear { if s.target.isEmpty { s.target = SSHTarget.saved(for: mac) } }
    }

    private func open() {
        let t = s.target.trimmingCharacters(in: .whitespaces)
        guard SSHTarget.valid(t) else {
            s.problem = "Enter user@address or a name from your ssh config, with no spaces."
            return
        }
        var args = kind.args
        if kind == .sign {
            guard let a = AddElsewhere.signArgs(name: s.name.trimmingCharacters(in: .whitespaces),
                                                namespace: s.namespace.trimmingCharacters(in: .whitespaces)) else {
                s.problem = "Enter a key name and what it signs as, using letters, digits, dots, dashes and underscores."
                return
            }
            args = a
        }
        do {
            try Program.openOnOtherMac(t, args)
            SSHTarget.save(t, for: mac)
            dismiss()
        } catch {
            s.problem = error.localizedDescription
        }
    }
}
