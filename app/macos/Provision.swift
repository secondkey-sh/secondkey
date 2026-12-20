// Making keys and putting them on servers from the app. Everything here runs the installed
// `secondkey` program, as the commands in Terminal do, so ~/.secondkey stays in step and there is
// one implementation. Only adding a key to the policy needs root; it goes through the system's
// admin dialog, every time, and runs nothing but the root-owned program with checked names.

import AppKit
import CoreImage
import CryptoKit
import Foundation
import SwiftUI

// The rules the policy applies (wire.NameRE, wire.AddressRE, policy's userRE). Checked here too,
// so nothing else can reach the command run as root.
enum Check {
    static func name(_ s: String) -> Bool { whole(s, "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$") }
    static func address(_ s: String) -> Bool { whole(s, "^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$") }
    static func user(_ s: String) -> Bool { whole(s, "^[a-z_][a-z0-9_.-]{0,31}$") }
    static func ipv4(_ s: String) -> Bool {
        let p = s.split(separator: ".", omittingEmptySubsequences: false)
        return p.count == 4 && p.allSatisfy { $0.count <= 3 && UInt8($0) != nil }
    }

    // Whether re covers all of s. In a pattern "$" may also stand before a line break at the end,
    // so a value that ends in one could pass it: what matched must be the whole text.
    static func whole(_ s: String, _ re: String) -> Bool {
        s.range(of: re, options: .regularExpression) == s.startIndex..<s.endIndex
    }
}

enum Program {
    // The installed program, owned by root. The app never runs a copy it or you could change.
#if TESTS
    // The tests in test/app put a script of their own here; by default nothing runs.
    nonisolated(unsafe) static var installed = "/nonexistent/secondkey"
#else
    static let installed = "/Library/SecondKey/bin/secondkey"
#endif

    // For the admin step the program and every folder above it must belong to root and be
    // writable by no one else; otherwise running it as root would run whatever was put there.
    static func checkRootOwned(_ program: String = installed) throws {
        var path = program
        while true {
            var st = stat()
            guard lstat(path, &st) == 0 else { throw ProvisionError.notInstalled }
            if st.st_uid != 0 || st.st_mode & 0o022 != 0 || (st.st_mode & S_IFMT) == S_IFLNK {
                throw ProvisionError.unsafeProgram(path)
            }
            if path == "/" { return }
            path = (path as NSString).deletingLastPathComponent
            if path.isEmpty { path = "/" }
        }
    }

    // Runs `secondkey ARGS` as you, with no terminal: ssh cannot ask for a password or about an
    // unknown host key, so such a server fails and is left to Terminal.
    // A secret the command needs goes in input, to its standard input, never in args.
    static func run(_ args: [String], socket: String, timeout: TimeInterval = 180, input: String? = nil) async -> (ok: Bool, output: String) {
        guard FileManager.default.isExecutableFile(atPath: installed) else {
            return (false, ProvisionError.notInstalled.localizedDescription)
        }
        return await withCheckedContinuation { cont in
            DispatchQueue.global().async {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: installed)
                p.arguments = args
                var env = ProcessInfo.processInfo.environment
                env["SSH_ASKPASS_REQUIRE"] = "never"
                if socket != AgentClient.systemSocket { env["SECONDKEY_AGENT_SOCK"] = socket }
                p.environment = env
                let pipe = Pipe()
                p.standardOutput = pipe
                p.standardError = pipe
                let stdin = input.map { _ in Pipe() }
                p.standardInput = stdin ?? FileHandle.nullDevice
                var data = Data()
                let lock = NSLock()
                pipe.fileHandleForReading.readabilityHandler = { h in
                    let d = h.availableData
                    lock.lock(); data.append(d); lock.unlock()
                }
                do { try p.run() } catch {
                    cont.resume(returning: (false, error.localizedDescription))
                    return
                }
                if let stdin, let input {
                    try? stdin.fileHandleForWriting.write(contentsOf: Data(input.utf8))
                    try? stdin.fileHandleForWriting.close()
                }
                let timer = DispatchWorkItem { if p.isRunning { p.terminate() } }
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
                p.waitUntilExit()
                timer.cancel()
                pipe.fileHandleForReading.readabilityHandler = nil
                let rest = pipe.fileHandleForReading.readDataToEndOfFile()
                lock.lock(); data.append(rest); lock.unlock()
                var out = String(decoding: data, as: UTF8.self)
                if p.terminationReason == .uncaughtSignal { out += "\nStopped after \(Int(timeout)) seconds." }
                cont.resume(returning: (p.terminationStatus == 0, out.trimmingCharacters(in: .whitespacesAndNewlines)))
            }
        }
    }

    // Runs `secondkey ARGS` as you with its output and its errors apart: the output whole at the
    // end (JSON), the errors line by line as they come (progress).
    static func runSplit(_ args: [String], socket: String, timeout: TimeInterval,
                         onErrLine: @escaping @Sendable (String) -> Void) async -> (ok: Bool, out: String, err: String) {
        guard FileManager.default.isExecutableFile(atPath: installed) else {
            return (false, "", ProvisionError.notInstalled.localizedDescription)
        }
        return await withCheckedContinuation { cont in
            DispatchQueue.global().async {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: installed)
                p.arguments = args
                var env = ProcessInfo.processInfo.environment
                env["SSH_ASKPASS_REQUIRE"] = "never"
                if socket != AgentClient.systemSocket { env["SECONDKEY_AGENT_SOCK"] = socket }
                p.environment = env
                let outPipe = Pipe(), errPipe = Pipe()
                p.standardOutput = outPipe
                p.standardError = errPipe
                p.standardInput = FileHandle.nullDevice
                let lock = NSLock()
                var out = Data(), err = Data(), partial = Data()
                outPipe.fileHandleForReading.readabilityHandler = { h in
                    let d = h.availableData
                    lock.lock(); out.append(d); lock.unlock()
                }
                errPipe.fileHandleForReading.readabilityHandler = { h in
                    let d = h.availableData
                    lock.lock()
                    err.append(d)
                    partial.append(d)
                    var lines: [String] = []
                    while let nl = partial.firstIndex(of: 10) {
                        lines.append(String(decoding: partial[partial.startIndex..<nl], as: UTF8.self))
                        partial.removeSubrange(partial.startIndex...nl)
                    }
                    lock.unlock()
                    lines.forEach(onErrLine)
                }
                do { try p.run() } catch {
                    cont.resume(returning: (false, "", error.localizedDescription))
                    return
                }
                let timer = DispatchWorkItem { if p.isRunning { p.terminate() } }
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
                p.waitUntilExit()
                timer.cancel()
                outPipe.fileHandleForReading.readabilityHandler = nil
                errPipe.fileHandleForReading.readabilityHandler = nil
                lock.lock()
                out.append(outPipe.fileHandleForReading.readDataToEndOfFile())
                err.append(errPipe.fileHandleForReading.readDataToEndOfFile())
                let o = String(decoding: out, as: UTF8.self), e = String(decoding: err, as: UTF8.self)
                lock.unlock()
                // Progress lines are for the bar, not for an error message.
                let errText = e.split(separator: "\n").filter { !$0.hasPrefix("progress ") }.joined(separator: "\n")
                cont.resume(returning: (p.terminationStatus == 0, o, errText))
            }
        }
    }

    // Whether the installed program takes a line off the servers before deleting a key. An
    // older one deletes at once, with no check that you keep a way in, so the app will not use
    // it for that. Asked once, off the main thread: waiting there would let the window draw
    // again in the middle.
    static func guardsRemoval(socket: String) async -> Bool {
        let r = await run(["key", "--help"], socket: socket, timeout: 10)
        return r.output.contains("uninstall") && r.output.contains("delete NAME [--force]")
    }
}

enum ProvisionError: LocalizedError {
    case notInstalled
    case unsafeProgram(String)
    case badInput(String)
    case cancelled
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .notInstalled:
            return "SecondKey is not installed in /Library/SecondKey. Run packaging/macos/setup.sh first."
        case .unsafeProgram(let p):
            return "\(p) is not owned by root alone, so the app will not run it as root. Reinstall SecondKey."
        case .badInput(let s): return s
        case .cancelled: return "Cancelled. Nothing was changed."
        case .failed(let s): return s
        }
    }
}

extension Store {
    var knownServers: [HostAddr] {
        var seen = Set<String>()
        return keys.flatMap { $0.hosts ?? [] }.filter { seen.insert($0.name).inserted }.sorted { $0.name < $1.name }
    }

    // Runs the root-owned program as root through the system's administrator dialog. Every
    // value has passed its own check before this, so none holds a quote or a backslash; the
    // character check and the quoting here are a second guard, not the first.
    @discardableResult
    // A key added to the policy is for this Mac's agent. A policy with one agent needs no
    // name; one with several refuses a key that names none.
    func forThisAgent(_ args: [String]) -> [String] {
        guard let a = agentName, Check.name(a) else { return args }
        return args + ["--agent", a]
    }

    @discardableResult
    func runAsAdmin(_ args: [String], prompt: String, program: String = Program.installed) throws -> String {
        try asRoot(program, Program.adminScript(args, prompt: prompt, program: program))
    }

    // Writes an import plan to path and has `secondkey admin key import` add it to the policy, as an
    // administrator. The file is the person's, and any program of theirs can write another in its
    // place while the password is typed, so the command carries the hash of what was written here,
    // and root adds that or nothing.
    func importPlan<P: Encodable>(_ plan: P, path: String, prompt: String) throws {
        let sum = try writePlan(plan, path: path)
        do {
            try runAsAdmin(forThisAgent(["admin", "key", "import", path, "--sha256", sum]), prompt: prompt)
        } catch ProvisionError.failed(let said) where said.contains("not defined: -sha256") {
            throw ProvisionError.failed("The SecondKey installed in /Library/SecondKey is older than this app, and nothing was changed. Install the new version first.")
        }
    }

    @discardableResult
    func writePlan<P: Encodable>(_ plan: P, path: String) throws -> String {
        let dir = (path as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try enc.encode(plan)
        try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

extension Program {
    // The AppleScript that runs the program as root, once every word has passed the check.
    static func adminScript(_ args: [String], prompt: String, program: String = installed) throws -> String {
        let all = [program] + args
        for a in all where !Check.whole(a, "^[A-Za-z0-9._=:,/ -]+$") {
            throw ProvisionError.badInput("The app will not run a command with \"\(a)\" in it.")
        }
        guard Check.whole(prompt, "^[A-Za-z0-9._=:,/ '-]+$") else {
            throw ProvisionError.badInput("The app will not show that text in the administrator dialog.")
        }
        let shell = all.map { "'\($0)'" }.joined(separator: " ") + " 2>&1"
        return "do shell script \"\(shell)\" with prompt \"\(prompt)\" with administrator privileges"
    }

    // Shows the system's administrator dialog and runs the script, if the program and every
    // folder above it are root's alone.
    static func runAsRoot(_ program: String, _ source: String) throws -> String {
#if TESTS
        throw ProvisionError.failed("The tests never run anything as root.")
#else
        try checkRootOwned(program)
        var err: NSDictionary?
        let out = NSAppleScript(source: source)?.executeAndReturnError(&err)
        if let err {
            if (err[NSAppleScript.errorNumber] as? Int) == -128 { throw ProvisionError.cancelled }
            throw ProvisionError.failed(err[NSAppleScript.errorMessage] as? String ?? "Nothing was changed.")
        }
        return out?.stringValue ?? ""
#endif
    }
}

extension Store {
    // Step two, as you: the local agent makes the key in the chip.
    func createKey(_ name: String) async {
        makingKeys([name])
        busy.insert(name)
        defer { busy.remove(name) }
        let r = await Program.run(["key", "create", name], socket: client.path, timeout: 60)
        if r.ok {
            note(name, "Made in this Mac's Secure Enclave. Now confirm it with your passkey.", .done)
        } else {
            note(name, r.output, .problem)
        }
        await refresh()
    }

    // Step four, as you: `secondkey key install` or `key check`, output kept for the pane.
    // Install goes one server at a time, through the name you reach it by in ~/.ssh/config if
    // there is one (`--via`): that is how your own key, user and jump host are used.
    func runOnServers(_ name: String, install: Bool, only: String? = nil) async {
        busy.insert(name)
        defer { busy.remove(name) }
        outputs[name] = Output(text: install ? "Putting the key on its servers…" : "Asking its servers…", ok: true, running: true, commands: [])
        var commands: [[String]] = []
        if install, let k = keys.first(where: { $0.name == name }) {
            for h in k.hosts ?? [] where only == nil || h.name == only {
                var args = ["key", "install", name, h.name]
                if let a = h.address, let via = SSHConfig.alias(address: a, port: h.port ?? 22, not: h.name) {
                    args += ["--via", via]
                }
                commands.append(args)
            }
        } else {
            commands = [["key", "check", name]]
        }
        var text: [String] = []
        var ok = true
        for c in commands {
            let r = await Program.run(c, socket: client.path)
            text.append(r.output.isEmpty ? (r.ok ? "Done." : "Failed.") : r.output)
            ok = ok && r.ok
        }
        let all = text.joined(separator: "\n\n")
        outputs[name] = Output(text: all, ok: ok, running: false, commands: commands)
        await refresh()
    }

    // The last step of deleting or replacing a key in use, and of forgetting an access key, as an
    // administrator: the installed `secondkey agent-admin`, which asks the local agent for that
    // one thing. step is one of three words of this app's own.
    func agentAdmin(_ step: String, _ name: String) throws {
        let prompts = ["delete": "SecondKey wants to delete the key \(name) from this Mac. It cannot be undone.",
                       "rotate": "SecondKey wants to replace the key \(name) with a new one. The old one is gone for good.",
                       "forget-access-key": "SecondKey wants to forget the access key that \(name) keeps on this Mac."]
        guard let prompt = prompts[step] else { throw ProvisionError.badInput("\(step) is not an administrator's step.") }
        guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
        try runAsAdmin(["agent-admin", step, name], prompt: prompt)
    }

    // Asks the local agent for something that cannot be undone, and has an administrator do it
    // when the agent says it is for one. nil when it is done, else what went wrong.
    func orAsAdmin(_ request: AgentRequest, _ step: String) async -> String? {
        let c = client
        switch await Task.detached(operation: { Result { try c.call(request) } }).value {
        case .failure(let e): return e.localizedDescription
        case .success(let rep):
            guard let said = rep.error, !said.isEmpty else { return nil }
            guard rep.needsAdmin == true, let name = request.key else { return said }
            do { try agentAdmin(step, name) } catch { return error.localizedDescription }
            return nil
        }
    }

    // Delete, rotate and take off run the same commands as in Terminal; each takes the key's
    // line off, or checks access, with your own ssh first, and refuses when that ssh cannot
    // log in to a server, since SecondKey may be your only way in. For a key in use the command
    // stops before its last step (--prepare), which the administrator dialog then does.
    func removeAction(_ name: String, _ args: [String], doing: String, forceLabel: String?, then: (() async -> Void)? = nil) async {
        if args.starts(with: ["key", "rotate"]) { makingKeys([name]) }
        busy.insert(name)
        defer { busy.remove(name) }
        outputs[name] = Output(text: doing, ok: true, running: true, commands: [], kind: .remove)
        let key = keys.first { $0.name == name }
        let step = key?.needsAdmin == true && args.first == "key" && ["delete", "rotate"].contains(args.dropFirst().first ?? "") ? args[1] : nil
        let r = await Program.run(step == nil ? args : args + ["--prepare"], socket: client.path)
        let refusedForAccess = !r.ok && r.output.contains("--force") && !args.contains("--force")
        outputs[name] = Output(text: r.output.isEmpty ? (r.ok ? "Done." : "Failed.") : r.output, ok: r.ok, running: false,
                               commands: [args], kind: .remove,
                               force: refusedForAccess ? args + ["--force"] : nil,
                               forceLabel: refusedForAccess ? forceLabel : nil)
        if r.ok, let step {
            do {
                try agentAdmin(step, name)
                outputs[name]?.text = (r.output.isEmpty ? "" : r.output + "\n\n") + (step == "delete" ? "Deleted from this Mac and the broker." : "Replaced with a new key.")
            } catch {
                outputs[name] = Output(text: (r.output.isEmpty ? "" : r.output + "\n\n") + Store.notFinished(key, step, error), ok: false, running: false, commands: [], kind: .remove)
                await refresh()
                return
            }
        }
        if r.ok, let then { await then() }
        await refresh()
    }

    // What to say when the administrator's step was not done: the key is as it was, or off its
    // servers and still here, and the person has to know which.
    static func notFinished(_ key: AgentKey?, _ step: String, _ error: Error) -> String {
        var said = error.localizedDescription
        if case ProvisionError.cancelled = error { said = "Cancelled." }
        guard let key else { return said }
        if step == "delete" && key.status != "unconfirmed" && !key.noServers && !key.isGit {
            return said + " The key \(key.name) is not deleted, but its line is already off its servers, so it opens nothing there. "
                + "Delete it again to finish, or put it back with Put the key on its servers."
        }
        return said + " The key \(key.name) is as it was."
    }

    // `secondkey admin key remove NAME`, as an administrator: the key leaves the policy.
    func removeFromPolicy(_ name: String) {
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            try runAsAdmin(["admin", "key", "remove", name],
                           prompt: "SecondKey wants to remove the key \(name) from its policy.")
        } catch {
            note(name, error.localizedDescription, .problem)
            return
        }
        outputs[name] = nil
        selection = keys.first { $0.name != name }?.name ?? Pane.passkeys
        Task { await refresh() }
    }

}

// The Host entries of ~/.ssh/config, to find the name you reach a server by. Only plain names
// (no wildcards), and only HostName and Port; good enough to pick an alias, and `key install`
// asks the server itself which key it then sees.
enum SSHConfig {
    static func alias(address: String, port: Int, not skip: String) -> String? {
        let path = (NSHomeDirectory() as NSString).appendingPathComponent(".ssh/config")
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
        return alias(address: address, port: port, not: skip, in: text)
    }

    static func alias(address: String, port: Int, not skip: String, in text: String) -> String? {
        var found: String?
        var names: [String] = []
        var host: String?
        var hostPort = 22
        func close() {
            if found == nil, host == address, hostPort == port, let n = names.first(where: { $0 != skip }) {
                found = n
            }
        }
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let parts = line.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" || $0 == "=" })
            guard parts.count == 2 else { continue }
            let key = parts[0].lowercased()
            let value = parts[1].trimmingCharacters(in: CharacterSet(charactersIn: " \t=\""))
            switch key {
            case "host", "match":
                close()
                names = key == "host"
                    ? value.split(separator: " ").map(String.init).filter { Check.name($0) }
                    : []
                host = nil
                hostPort = 22
            case "hostname": host = value
            case "port": hostPort = Int(value) ?? 22
            default: break
            }
        }
        close()
        return found
    }
}

struct Output: Equatable {
    enum Kind { case servers, remove }
    var text: String
    var ok: Bool
    var running: Bool
    var commands: [[String]]
    var kind: Kind = .servers
    // A delete or rotate the command refused because your own ssh could not log in to a
    // server: the same command with --force, and what the button says.
    var force: [String]?
    var forceLabel: String?
    // A server whose line could not be taken off before taking it out of the key: going on
    // takes it out of the policy all the same.
    var forceServer: String?
    // And the key it was moving to, when the server was being moved rather than taken out.
    var forceMoveTo: String?
}

// The approval site's address as a QR code, to open it on the phone for confirming a key.
struct QRCode: View {
    let text: String
    var side: CGFloat = 132

    var body: some View {
        if let img = make() {
            Image(nsImage: img).interpolation(.none).resizable().frame(width: side, height: side)
                .padding(6).background(.white, in: RoundedRectangle(cornerRadius: 6))
        }
    }

    private func make() -> NSImage? {
        guard let f = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        f.setValue(Data(text.utf8), forKey: "inputMessage")
        f.setValue("M", forKey: "inputCorrectionLevel")
        guard let out = f.outputImage?.transformed(by: CGAffineTransform(scaleX: 6, y: 6)) else { return nil }
        let rep = NSCIImageRep(ciImage: out)
        let img = NSImage(size: rep.size)
        img.addRepresentation(rep)
        return img
    }
}

// What `key install` or `key check` said, with Terminal for a server that needs you.
struct OutputBox: View {
    @EnvironmentObject var store: Store
    let key: String
    let out: Output

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                if out.running { ProgressView().controlSize(.small) }
                ScrollView {
                    Text(out.text).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 160)
            }
            .padding(8)
            .background(.background, in: RoundedRectangle(cornerRadius: 6))
            if !out.running, out.force != nil || out.forceServer != nil {
                VStack(alignment: .leading, spacing: 8) {
                    Label("Your own ssh could not log in to a server. If SecondKey is your only way into it, going on locks you out. "
                        + "Add a key of your own there first, or use Terminal if the server needs a password.",
                        systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        Button("Open in Terminal") {
                            do { try Program.openInTerminal(out.commands) } catch {
                                store.note(key, error.localizedDescription, .problem)
                            }
                        }
                        Button(out.forceLabel ?? "Go on anyway", role: .destructive) {
                            if let server = out.forceServer, let to = out.forceMoveTo, let k = store.keys.first(where: { $0.name == key }) {
                                Task { await store.moveServer(k, server, to: to, force: true) }
                            } else if let server = out.forceServer, let k = store.keys.first(where: { $0.name == key }) {
                                Task { await store.removeServer(k, server, force: true) }
                            } else if let f = out.force {
                                Task { await store.removeAction(key, f, doing: "Going on…", forceLabel: nil) }
                            }
                        }
                    }
                }
            } else if !out.running && !out.ok && !out.commands.isEmpty {
                HStack {
                    Text("A server that needs a password, or that ssh has not seen before, has to be answered in Terminal.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button("Open in Terminal") {
                        do { try Program.openInTerminal(out.commands) } catch {
                            store.note(key, error.localizedDescription, .problem)
                        }
                    }
                }
            }
        }
    }
}

// Taking a key off its servers, replacing it, or deleting it. For a key the Mac never made, only
// taking it out of the policy.
struct KeyActions: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var ask = AskState()

    var body: some View {
        Panel(title: key.status == "missing" ? "Remove" : "Replace or remove") {
            if key.status == "missing" {
                Text("The key is only in the policy: nothing of it is in the chip or on a server. Removing it asks for an administrator.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Remove from the policy…", role: .destructive) { ask.what = .policy }
                }
            } else if store.removalGuarded == nil {
                ProgressView().controlSize(.small)
            } else if store.removalGuarded == false {
                UpdateOffer(reason: "The SecondKey installed in /Library/SecondKey is older than this app: its delete does not take "
                    + "the key off the servers or check that you keep a way in. Install the new version first.")
            } else {
                Text(key.isCloud
                     ? "Nothing of this key is on a server. Deleting or rotating it removes the access key it keeps from this Mac. "
                       + "The access key still works at AWS until you delete it in the IAM console."
                     : key.isSign
                     ? "Nothing of this key is on a server. Deleting or rotating it ends the key: nothing new can be signed with it. "
                       + "What it signed still checks wherever its line is kept, until that line is taken out. After Rotate, "
                       + "whoever checks the signatures needs the new key's line."
                     : key.isGit
                     ? "SecondKey cannot take the key off your account at the git host: it says where to do it yourself. "
                       + "Until you do, the site still accepts the key, though only this Mac's chip can use it."
                     : "Each of these logs in to the key's servers with your own ssh first. If it cannot, it stops, "
                       + "so that you do not lock yourself out of a server only SecondKey opens.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    if key.status == "ready" && key.isGit {
                        Button("Where to remove it") {
                            Task {
                                await store.removeAction(key.name, ["key", "uninstall", key.name],
                                                         doing: "Finding where the key is on your account…", forceLabel: nil)
                            }
                        }
                        .help("Says where to take the key off your account, and whether the site still accepts it")
                    } else if key.status == "ready" && !key.noServers {
                        Button("Take it off the servers") {
                            Task {
                                await store.removeAction(key.name, ["key", "uninstall", key.name],
                                                         doing: "Taking this Mac's line off its servers…", forceLabel: nil)
                            }
                        }
                        .help("Removes this Mac's line for the key; other people's lines stay")
                    }
                    Spacer()
                    Button("Rotate…") { ask.what = .rotate }
                    Button("Delete…", role: .destructive) { ask.what = .delete }
                }
            }
            if let out = store.outputs[key.name], out.kind == .remove {
                OutputBox(key: key.name, out: out)
            }
        }
        .confirmationDialog(title, isPresented: Binding(get: { ask.what != nil }, set: { if !$0 { ask.what = nil } }),
                            titleVisibility: .visible) {
            switch ask.what {
            case .delete:
                Button("Delete, and remove it from the policy", role: .destructive) { delete(fromPolicy: true) }
                Button("Delete the key only", role: .destructive) { delete(fromPolicy: false) }
            case .rotate:
                Button("Rotate") {
                    Task {
                        await store.removeAction(key.name, ["key", "rotate", key.name], doing: "Checking your own access, then making a new key…",
                                                 forceLabel: "Rotate anyway")
                    }
                }
            case .policy:
                Button("Remove from the policy", role: .destructive) { store.removeFromPolicy(key.name) }
            case nil: EmptyView()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(message)
        }
    }

    private var servers: String { key.hostNames.joined(separator: ", ") }

    // A key in use is deleted or replaced only for an administrator; one not confirmed yet is not.
    private var adminFor: String { key.needsAdmin == true ? " This asks for an administrator." : "" }
    private var policyToo: String {
        key.needsAdmin == true ? "This asks for an administrator, and so does removing it from the policy as well."
            : "Removing it from the policy as well asks for an administrator."
    }

    private var title: String {
        switch ask.what {
        case .delete: return "Delete the key \(key.name)?"
        case .rotate: return "Replace the key \(key.name) with a new one?"
        case .policy: return "Remove \(key.name) from the policy?"
        case nil: return ""
        }
    }

    private var message: String {
        switch ask.what {
        case .delete where key.isSign:
            return "The key is deleted from the chip and the broker; it cannot be undone. What it signed still checks wherever its line is kept. " + policyToo
        case .rotate where key.isSign:
            return "The old key stops working at once, and nothing new can be signed with it. You confirm the new one with your passkey, "
                + "then give its line to whoever checks the signatures." + adminFor
        case .delete:
            return "Its line comes off \(servers) first, with your own ssh. Then the key is deleted from the chip and the broker; it cannot be undone. " + policyToo
        case .rotate:
            return "The old key stops working at once. You confirm the new one with your passkey, then put it on \(servers) with your own ssh, "
                + "which is checked first." + adminFor
        case .policy:
            return "Nothing of the key is in the chip or on a server. This asks for an administrator."
        case nil: return ""
        }
    }

    private func delete(fromPolicy: Bool) {
        let name = key.name
        Task {
            await store.removeAction(name, ["key", "delete", name], doing: "Taking the key's line off its servers, then deleting it…",
                                     forceLabel: "Delete anyway") {
                if fromPolicy { await MainActor.run { store.removeFromPolicy(name) } }
            }
        }
    }
}

final class AskState: ObservableObject {
    enum What { case delete, rotate, policy }
    @Published var what: What?
}
