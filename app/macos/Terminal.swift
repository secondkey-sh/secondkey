// Opening a command in the person's terminal app: for connecting with ssh, and for commands
// that may need them to type something (a password, a host key answer).

import AppKit
import SwiftUI

enum TerminalApp: String, CaseIterable, Identifiable {
    case terminal = "com.apple.Terminal"
    case iterm = "com.googlecode.iterm2"
    case ghostty = "com.mitchellh.ghostty"
    case wezterm = "com.github.wez.wezterm"
    case alacritty = "org.alacritty"
    case kitty = "net.kovidgoyal.kitty"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .terminal: return "Terminal"
        case .iterm: return "iTerm2"
        case .ghostty: return "Ghostty"
        case .wezterm: return "WezTerm"
        case .alacritty: return "Alacritty"
        case .kitty: return "kitty"
        }
    }

    var url: URL? { NSWorkspace.shared.urlForApplication(withBundleIdentifier: rawValue) }

    static var installed: [TerminalApp] { allCases.filter { $0.url != nil } }

    // The one chosen in the window, if it is still installed; else Terminal.
    static var chosen: TerminalApp {
        if let raw = UserDefaults.standard.string(forKey: "terminal"), let t = TerminalApp(rawValue: raw), t.url != nil {
            return t
        }
        return .terminal
    }

    // iTerm2 asks before it runs a file another app opens in it. Asked through its scripting
    // instead, it opens a window and types the script's path, with no such question. The script
    // takes the place of the window's shell (exec), so the window ends with it: an unlock the
    // script asks for is then for that window's connection, not for the shell left behind; macOS asks
    // once whether SecondKey may control iTerm2 (again after each rebuild, as the app is signed
    // ad hoc). If that is refused, opening the file is the way left.
    //
    // The words for iTerm2, or none for a path that is not plain: nothing else goes in them.
    static func iTermSource(_ bundle: String, _ script: String) -> String? {
        guard Check.whole(script, "^[A-Za-z0-9/._-]+$"), Check.whole(bundle, "^[A-Za-z0-9.-]+$") else { return nil }
        return """
            tell application id "\(bundle)"
                activate
                set w to (create window with default profile)
                tell current session of w to write text "exec '\(script)'"
            end tell
            """
    }

    // Has iTerm2 run the script, and when that did not work, says so on the main thread. The
    // words go to /usr/bin/osascript, a program of its own: macOS's question, or an iTerm2
    // that does not answer, then holds that program and not this app's window and menu, which
    // an AppleScript run in the app itself did. macOS asks for this app all the same, since
    // it started the program.
    static func runScript(_ source: String, with program: String = "/usr/bin/osascript", failed: @escaping @MainActor () -> Void) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: program)
        p.arguments = ["-e", source]
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        p.terminationHandler = { done in
            if done.terminationStatus != 0 { Task { @MainActor in failed() } }
        }
        do { try p.run() } catch { Task { @MainActor in failed() } }
    }

    // Runs an executable script in a new window. Terminal and iTerm2 run a .command file they
    // are asked to open; the others take the program to run as an argument. None of these
    // needs permission to control another app.
    func run(_ script: URL) throws {
        guard let app = url else { throw ProvisionError.failed("\(title) is not installed.") }
        let extra: [String]
        switch self {
        case .iterm:
            // Refused, or a path that is not plain: opening the file is the way left.
            let open: @MainActor () -> Void = {
                NSWorkspace.shared.open([script], withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
            }
            if let source = Self.iTermSource(rawValue, script.path) {
                Self.runScript(source, failed: open)
            } else {
                Task { @MainActor in open() }
            }
            return
        case .terminal:
            NSWorkspace.shared.open([script], withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
            return
        case .ghostty, .alacritty: extra = ["-e", script.path]
        case .kitty: extra = [script.path]
        case .wezterm: extra = ["start", "--", script.path]
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        p.arguments = ["-na", app.path, "--args"] + extra
        try p.run()
    }
}

extension Program {
    // Writes `secondkey ARGS` lines into a script that removes itself, and runs it in the chosen
    // terminal. Every value is checked to be plain text first, so nothing in it is read by the
    // shell as anything but a word.
    // holdOnFailure: when the last command fails, the window stays open to show why.
    // sudo: the commands run as root, and sudo asks for the password in that window.
    // via: the commands run on another Mac, through `ssh -t via`, with the program installed there.
    // then: commands that follow as you, never as root, and only if the ones before went well.
    static func openInTerminal(_ commands: [[String]], pause: Bool = true, holdOnFailure: Bool = false, sudo: Bool = false, via: String? = nil, then: [[String]] = []) throws {
        try runInTerminal(terminalScript(commands, pause: pause, holdOnFailure: holdOnFailure, sudo: sudo, via: via, then: then))
    }

    // Runs a script the app wrote in the chosen terminal.
    private static func runInTerminal(_ script: String) throws {
#if TESTS
        // The tests open no window: they read the script that would have run.
        TestRecord.terminalScripts.append(script)
#else
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("secondkey-app", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let file = dir.appendingPathComponent("secondkey-\(UUID().uuidString.prefix(8)).command")
        try script.write(to: file, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
        try TerminalApp.chosen.run(file)
#endif
    }

    // The script openInTerminal runs.
    static func terminalScript(_ commands: [[String]], pause: Bool = true, holdOnFailure: Bool = false, sudo: Bool = false, via: String? = nil, then: [[String]] = []) throws -> String {
        guard ((commands + then).joined() + (via.map { [$0] } ?? [])).allSatisfy({ Check.whole($0, "^[A-Za-z0-9._=:,@ -]+$") }) else {
            throw ProvisionError.badInput("A name contains characters that SecondKey cannot use in a command.")
        }
        let ssh = via.map { ["/usr/bin/ssh", "-t", "--", $0] } ?? []
        let line = { (words: [String], root: Bool) in (root ? "/usr/bin/sudo " : "") + (ssh + [installed] + words).map { "'\($0)'" }.joined(separator: " ") }
        var body = commands.map { line($0, sudo) }.joined(separator: "\n")
        for c in then { body += " && " + line(c, false) }
        // On the last command, before the pause's lines: else a failure would say Done.
        if holdOnFailure {
            body += " || { s=$?; echo; echo \"It ended with status $s. Press Return to close this window.\"; read _; exit $s; }"
        }
        var script = "#!/bin/sh\nrm -f \"$0\"\n" + body + "\n"
        if pause { script += "echo\necho 'Done. You can close this window.'\n" }
        return script
    }

    // `secondkey sign file KEY --as NAMESPACE -- FILE...` in a new terminal window, for a key that signs files.
    // The command asks for an unlock that only it can use (--scope process), waits there for
    // the phone or Touch ID, writes FILE.sig beside each file, and the unlock ends with it. The
    // app is given no secret and signs nothing itself.
    static func signFiles(key: String, namespace: String, files: [String]) throws {
        try runInTerminal(signFilesScript(key: key, namespace: namespace, files: files))
    }

    // The script signFiles runs. A file's path is whatever the person picked, so it cannot be
    // held to plain characters as the other scripts' words are: each goes in single quotes,
    // inside which the shell reads nothing, with a quote of its own written as '\''. A path
    // that is not absolute, or holds a line break or another control character, is refused.
    static func signFilesScript(key: String, namespace: String, files: [String]) throws -> String {
        guard Check.name(key) else { throw ProvisionError.badInput("\(key) is not a key name.") }
        guard Sign.validNamespace(namespace) else { throw ProvisionError.badInput("\(namespace) is not a valid name to sign as.") }
        guard !files.isEmpty else { throw ProvisionError.badInput("Choose at least one file to sign.") }
        for f in files where !f.hasPrefix("/") || f.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7f }) {
            throw ProvisionError.badInput("The path \(String(reflecting: f)) contains characters that SecondKey cannot use.")
        }
        // What the approver is shown is the agent's claim: the files' names where they are
        // plain, else how many there are.
        let names = files.map { ($0 as NSString).lastPathComponent }
        let plain = names.allSatisfy { Check.whole($0, "^[A-Za-z0-9._ -]+$") }
        var reason = "sign \(names.joined(separator: ", ")), from the SecondKey app"
        if !plain || reason.count > 160 {
            reason = "sign \(files.count == 1 ? "1 file" : "\(files.count) files"), from the SecondKey app"
        }
        let words = [installed, "sign", "file", key, "--as", namespace, "--scope", "process", "--reason", reason, "--"] + files
        let line = words.map(shellQuote).joined(separator: " ")
            + " || { s=$?; echo; echo \"It ended with status $s. Press Return to close this window.\"; read _; exit $s; }"
        return "#!/bin/sh\nrm -f \"$0\"\n" + line + "\necho\necho 'Done. You can close this window.'\n"
    }

    // One word for sh, whatever is in it.
    static func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // `secondkey ssh` to one of a key's servers, in a new terminal window. Unless an unlock
    // already covers that window (one for any program), it asks for an unlock of that server
    // only and waits there for the phone. The unlock is tied to that one ssh, so no other program
    // can use it, and it ends when the connection does.
    static func connect(key: String, server: String, user: String?, limit: Int?, usual: Int? = nil) throws {
        try openInTerminal([connectArgs(key: key, server: server, user: user, limit: limit, usual: usual)], pause: false, holdOnFailure: true)
    }

    static func connectArgs(key: String, server: String, user: String?, limit: Int?, usual: Int? = nil) -> [String] {
        // The key's default unlock, else the app's, as for Unlock… (startSeconds). `secondkey ssh
        // --for` is not cut to the key's limit, so the app cuts it here.
        let seconds = min(startSeconds(usual: usual, preferred: Prefs.connectSeconds), limit ?? .max)
        // A user goes in as user@server, which ssh prefers to the User line of SecondKey's entry.
        // --scope process: the unlock is for this one command, which becomes ssh, so it ends with
        // the connection even while the window stays open to show why ssh failed.
        var args = ["ssh", "--key", key, "--scope", "process", "--for", "\(max(seconds / 60, 1))m",
                    "--reason", "ssh \(server), from the SecondKey app"]
        args.append(user.map { "\($0)@\(server)" } ?? server)
        return args
    }
}

extension AgentKey {
    // The servers Connect can go to: all of the key's. A window asks for its own unlock.
    var connectable: [String] { hostNames }
}

// Connect to a server of a key: one button for one server and one user, else a menu.
struct ConnectButton: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    var servers: [String]? = nil
    var prominent = false
    // fill: as wide as the place it is given, button and menu alike, for a column of them.
    var fill = false

    var body: some View {
        // A git host is for git, not a login: nothing to connect to.
        // Nor is an AWS account, nor what a key signs files as.
        if !key.isGit && !key.noServers { button }
    }

    // A key only the approval site unlocks: Connect would open a window whose request is
    // refused. Unlocked there, it is for every program, and Connect works.
    private var siteFirst: Bool { key.openOnly == true && !key.isUnlocked }

    private var button: some View {
        let list = servers ?? key.connectable
        return Group {
            if list.count == 1 && key.usersOn(list[0]).count <= 1 {
                Button { go(list[0], key.usersOn(list[0]).first) } label: {
                    Label("Connect", systemImage: "terminal").frame(maxWidth: fill ? .infinity : nil)
                }
            } else if fill {
                // In a column: the same button as the rows above and below, and the choice of
                // server and user opens under it.
                ConnectChoices(choices: list.flatMap { s -> [ConnectChoice] in
                    let users = key.usersOn(s)
                    if users.count <= 1 { return [ConnectChoice(title: s) { go(s, users.first) }] }
                    return users.map { u in ConnectChoice(title: "\(u)@\(s)") { go(s, u) } }
                })
            } else {
                Menu {
                    ForEach(list, id: \.self) { s in
                        // Who the key logs in as on this server; another of its servers may differ.
                        let users = key.usersOn(s)
                        if users.count <= 1 {
                            // The key's one user, named: another key to this server may log in
                            // as someone else, and then SecondKey's ssh_config names no user.
                            Button(s) { go(s, users.first) }
                        } else {
                            ForEach(users, id: \.self) { u in Button("\(u)@\(s)") { go(s, u) } }
                        }
                    }
                } label: { Label("Connect", systemImage: "terminal") }
                .fixedSize()
            }
        }
        .help(siteFirst ? "Unlock this key on the approval site first. It can be unlocked only there."
              : "Opens ssh in \(TerminalApp.chosen.title) and requests an unlock that only this window can use. "
                + "It locks on disconnect.")
        .disabled(list.isEmpty || siteFirst)
        .modifier(Prominent(on: prominent))
    }

    private func go(_ server: String, _ user: String?) {
        do { try Program.connect(key: key.name, server: server, user: user, limit: parseGoDuration(key.maxTtl), usual: parseGoDuration(key.defaultTtl)) } catch {
            store.note(key.name, error.localizedDescription, .problem)
        }
    }
}

// Connect to one server with whichever key opens it: one button when there is one key and one
// user, else a menu of user and key. Only confirmed keys are offered.
struct ServerConnectButton: View {
    @EnvironmentObject var store: Store
    let server: String
    let keyNames: [String]
    // fill: as wide as the place it is given, for a column of them.
    var fill = false

    private struct Way: Hashable {
        let key: String
        let user: String?
        let limit: Int?
        let usual: Int?
    }

    private var ways: [Way] {
        store.keys.filter { keyNames.contains($0.name) && $0.status == "ready" && !$0.isGit && !$0.noServers }.flatMap { k -> [Way] in
            let limit = parseGoDuration(k.maxTtl), usual = parseGoDuration(k.defaultTtl)
            let users = k.usersOn(server)
            return users.isEmpty ? [Way(key: k.name, user: nil, limit: limit, usual: usual)]
                : users.map { Way(key: k.name, user: $0, limit: limit, usual: usual) }
        }
    }

    var body: some View {
        let ways = ways
        Group {
            if ways.count <= 1 {
                Button { if let w = ways.first { go(w) } } label: {
                    Label("Connect", systemImage: "terminal").frame(maxWidth: fill ? .infinity : nil)
                }
            } else if fill {
                ConnectChoices(choices: ways.map { w in
                    ConnectChoice(title: "\(w.user.map { $0 + "@" } ?? "")\(server) with key \(w.key)") { go(w) }
                })
            } else {
                Menu {
                    ForEach(ways, id: \.self) { w in
                        Button("\(w.user.map { $0 + "@" } ?? "")\(server) with key \(w.key)") { go(w) }
                    }
                } label: { Label("Connect", systemImage: "terminal") }
                .fixedSize()
            }
        }
        .help(ways.isEmpty ? "No confirmed key can connect to this server yet."
              : "Opens ssh in \(TerminalApp.chosen.title) and requests an unlock that only this window can use. "
                + "It locks on disconnect.")
        .disabled(ways.isEmpty)
    }

    private func go(_ w: Way) {
        do { try Program.connect(key: w.key, server: server, user: w.user, limit: w.limit, usual: w.usual) } catch {
            store.note(w.key, error.localizedDescription, .problem)
        }
    }
}

// One way to connect, where a key or a server has several.
struct ConnectChoice: Identifiable {
    let id = UUID()
    let title: String
    let go: () -> Void
}

// Connect as a plain button that fills its place, with the choices in a list under it. A menu
// button draws differently from a button and will not take a width, so a column of the two
// never lined up.
struct ConnectChoices: View {
    let choices: [ConnectChoice]
    // Not @State: see LoginItemState in App.swift.
    @StateObject private var shown = Shown()

    var body: some View {
        Button { shown.value = true } label: { Label("Connect", systemImage: "terminal").frame(maxWidth: .infinity) }
            .popover(isPresented: $shown.value, arrowEdge: .bottom) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Connect to").font(.caption).foregroundStyle(.secondary).padding(.horizontal, 6)
                    ForEach(choices) { c in
                        Button { shown.value = false; c.go() } label: {
                            Label(c.title, systemImage: "terminal").frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 6).padding(.vertical, 3).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(8).frame(minWidth: 220, alignment: .leading)
            }
    }
}

private struct Prominent: ViewModifier {
    let on: Bool
    func body(content: Content) -> some View {
        if on { content.buttonStyle(.borderedProminent).controlSize(.large) } else { content }
    }
}
