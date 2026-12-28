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

#if PROBE
    // With made-up keys the installed command is not run: the drawing tool's answer for these
    // arguments, or that there is none.
    static func madeUp(_ args: [String]) -> (ok: Bool, out: String)? {
        guard let answers = probeMadeUp else { return nil }
        if let out = answers[args.joined(separator: " ")] { return (true, out) }
        return (false, "Not asked: the keys in this picture are made up.")
    }
#endif

    // Runs `secondkey ARGS` as you, with no terminal: ssh cannot ask for a password or about an
    // unknown host key, so such a server fails and is left to Terminal.
    // A secret the command needs goes in input, to its standard input, never in args.
    static func run(_ args: [String], socket: String, timeout: TimeInterval = 180, input: String? = nil) async -> (ok: Bool, output: String) {
#if PROBE
        if let said = madeUp(args) { return (said.ok, said.out) }
#endif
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
                    // Nothing will be read: without this the handler, and what it holds, stays.
                    pipe.fileHandleForReading.readabilityHandler = nil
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
    // endAtQuit: the command waits for a person (a sign-in in the browser) and is ended when
    // the app quits, since nothing would hear its answer.
    static func runSplit(_ args: [String], socket: String, timeout: TimeInterval, endAtQuit: Bool = false,
                         onErrLine: @escaping @Sendable (String) -> Void) async -> (ok: Bool, out: String, err: String) {
#if PROBE
        if let said = madeUp(args) { return (said.ok, said.ok ? said.out : "", said.ok ? "" : said.out) }
#endif
        guard FileManager.default.isExecutableFile(atPath: installed) else {
            return (false, "", ProvisionError.notInstalled.localizedDescription)
        }
        // When the task that waits is cancelled the command is ended: a sign-in that waits for
        // the browser would else run on for minutes after its sheet closed.
        let running = RunningCommand()
        return await withTaskCancellationHandler {
          await withCheckedContinuation { cont in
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
                    outPipe.fileHandleForReading.readabilityHandler = nil
                    errPipe.fileHandleForReading.readabilityHandler = nil
                    cont.resume(returning: (false, "", error.localizedDescription))
                    return
                }
                running.started(p)
                if endAtQuit { RunningCommand.endAtQuit(running) }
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
        } onCancel: {
            running.stop()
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
            return "SecondKey is not installed in /Library/SecondKey. Install it first."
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

    // Two steps of one action behind one dialog, so that a person is asked once: the second
    // runs only if the first worked.
    @discardableResult
    func runAsAdmin(steps: [[String]], prompt: String, program: String = Program.installed) throws -> String {
        try asRoot(program, Program.adminScript(steps: steps, prompt: prompt, program: program))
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
            throw ProvisionError.failed("The installed SecondKey is older than this app. Nothing was changed. Install the new version first.")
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
        try adminScript(steps: [args], prompt: prompt, program: program)
    }

    // The same for several runs of the one program, each after the one before it worked. The
    // words between them are this app's own; every word of a step passes the same check.
    static func adminScript(steps: [[String]], prompt: String, program: String = installed) throws -> String {
        guard !steps.isEmpty, steps.allSatisfy({ !$0.isEmpty }) else {
            throw ProvisionError.badInput("The app will not run an empty command.")
        }
        for a in [program] + steps.flatMap({ $0 }) where !Check.whole(a, "^[A-Za-z0-9._=:,/ -]+$") {
            throw ProvisionError.badInput("The app will not run a command with \"\(a)\" in it.")
        }
        guard Check.whole(prompt, "^[A-Za-z0-9._=:,/ '-]+$") else {
            throw ProvisionError.badInput("The app will not show that text in the administrator dialog.")
        }
        let shell = steps.map { ([program] + $0).map { "'\($0)'" }.joined(separator: " ") + " 2>&1" }.joined(separator: " && ")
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
            note(name, "Made in this Mac's Secure Enclave. Now confirm it with a passkey.", .done)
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
        outputs[name] = Output(text: install ? "Adding the key to its servers…" : "Checking its servers…", ok: true, running: true, commands: [])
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
        // What the key keeps, in the dialog's words: an access key, or a sign-in.
        let kept = keys.first { $0.name == name }?.cloudKind?.kept ?? CloudKind.aws.kept
        let prompts = ["delete": "SecondKey wants to delete the key \(name) from this Mac. It cannot be undone.",
                       "rotate": "SecondKey wants to replace the key \(name) with a new one. The old one is gone for good.",
                       "forget-access-key": "SecondKey wants to forget the \(kept) that \(name) keeps on this Mac."]
        guard let prompt = prompts[step] else { throw ProvisionError.badInput("\(step) is not an administrator's step.") }
        guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
        try runAsAdmin(["agent-admin", step, name], prompt: prompt)
    }

    // Asks the local agent for something that cannot be undone, and has an administrator do it
    // when the agent says it is for one. nil when it is done, else what went wrong.
    func orAsAdmin(_ request: AgentRequest, _ step: String) async -> String? {
        let c = client
        switch await offPool({ Result { try c.call(request) } }) {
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
    // alsoSettings, for a delete: the key leaves SecondKey's settings too, behind the same
    // administrator dialog when the delete itself needs one.
    func removeAction(_ name: String, _ args: [String], doing: String, forceLabel: String?, alsoSettings: Bool = false,
                      then: (() async -> Void)? = nil) async {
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
        if r.ok, step == "delete", alsoSettings {
            do {
                guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
                try runAsAdmin(steps: [["agent-admin", "delete", name], ["admin", "key", "remove", name]],
                               prompt: "SecondKey wants to delete the key \(name) from this Mac and remove its settings. It cannot be undone.")
            } catch {
                await refresh()
                // The first step may have worked and the second not: say which it is.
                let gone = keys.first { $0.name == name }.map { $0.status == "missing" } ?? true
                let said: String
                if case ProvisionError.cancelled = error { said = Store.notFinished(key, "delete", error) }
                else if gone { said = error.localizedDescription + " The key \(name) was deleted, but its settings are still here. Remove them with Remove Key… on its page." }
                else { said = Store.notFinished(key, "delete", error) }
                outputs[name] = Output(text: (r.output.isEmpty ? "" : r.output + "\n\n") + said, ok: false, running: false, commands: [], kind: .remove)
                return
            }
            outputs[name] = nil
            selection = keys.first { $0.name != name }?.name ?? Pane.passkeys
            await refresh()
            return
        }
        if r.ok, let step {
            do {
                try agentAdmin(step, name)
                outputs[name]?.text = (r.output.isEmpty ? "" : r.output + "\n\n") + (step == "delete" ? "The key was deleted." : "Replaced with a new key.")
            } catch {
                outputs[name] = Output(text: (r.output.isEmpty ? "" : r.output + "\n\n") + Store.notFinished(key, step, error), ok: false, running: false, commands: [], kind: .remove)
                await refresh()
                return
            }
        }
        // A key not in use is deleted with no administrator; its settings still take one.
        if r.ok, step == nil, alsoSettings { removeFromPolicy(name) }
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
            return said + " The key \(key.name) is not deleted, but it is already off its servers and cannot log in there. "
                + "Delete it again to finish, or click Install on Servers to restore it."
        }
        return said + " The key \(key.name) is as it was."
    }

    // `secondkey admin key remove NAME`, as an administrator: the key leaves the policy.
    func removeFromPolicy(_ name: String) {
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            try runAsAdmin(["admin", "key", "remove", name],
                           prompt: "SecondKey wants to remove the key \(name) and its settings.")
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
#if PROBE
        if probeMadeUp != nil { return nil }
#endif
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
    // server: taking one server out of the key or moving it, shown with the key's servers.
    enum Kind { case servers, remove, server }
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
                    Label("Your own ssh could not log in to a server. If SecondKey is the only way in, continuing locks you out. "
                        + "Add your own key there first, or use Terminal if the server asks for a password.",
                        systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        Button("Open in Terminal") {
                            do { try Program.openInTerminal(out.commands) } catch {
                                store.note(key, error.localizedDescription, .problem)
                            }
                        }
                        Button(out.forceLabel ?? "Continue Anyway", role: .destructive) {
                            if let server = out.forceServer, let to = out.forceMoveTo, let k = store.keys.first(where: { $0.name == key }) {
                                Task { await store.moveServer(k, server, to: to, force: true) }
                            } else if let server = out.forceServer, let k = store.keys.first(where: { $0.name == key }) {
                                Task { await store.removeServer(k, server, force: true) }
                            } else if let f = out.force {
                                Task { await store.removeAction(key, f, doing: "Continuing…", forceLabel: nil) }
                            }
                        }
                    }
                }
            } else if !out.running && !out.ok && !out.commands.isEmpty {
                HStack {
                    Text("A server that asks for a password, or that ssh has not connected to before, needs an answer in Terminal.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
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
                Text("This key was never created on this Mac and is on no server.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    AdminNote()
                    Spacer()
                    Button("Remove Key…", role: .destructive) { ask.what = .policy }
                }
            } else if store.removalGuarded == nil {
                ProgressView().controlSize(.small)
            } else if store.removalGuarded == false {
                UpdateOffer(reason: "The installed SecondKey is older than this app and cannot safely delete or replace keys. "
                    + "Install the new version first.")
            } else {
                // What each action does, and what it leaves elsewhere, is said in its question.
                HStack {
                    if key.status == "ready" && key.isGit {
                        Button("Where to Remove It") {
                            Task {
                                await store.removeAction(key.name, ["key", "uninstall", key.name],
                                                         doing: "Finding the key on the account…", forceLabel: nil)
                            }
                        }
                        .help("Shows where to remove the key from the account, and whether the git host still accepts it")
                    } else if key.status == "ready" && !key.noServers {
                        Button("Remove from Servers…") { ask.what = .uninstall }
                        .help("Removes this key from its servers. Other keys on the servers stay")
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
                Button("Delete Key and Its Settings", role: .destructive) { delete(fromPolicy: true) }
                Button("Delete Key Only", role: .destructive) { delete(fromPolicy: false) }
            case .rotate:
                Button("Rotate") {
                    Task {
                        await store.removeAction(key.name, ["key", "rotate", key.name], doing: "Checking ssh access, then making a new key…",
                                                 forceLabel: "Rotate Anyway")
                    }
                }
            case .policy:
                Button("Remove", role: .destructive) { store.removeFromPolicy(key.name) }
            case .uninstall:
                Button("Remove from Servers", role: .destructive) {
                    Task {
                        await store.removeAction(key.name, ["key", "uninstall", key.name],
                                                 doing: "Removing the key from its servers…", forceLabel: nil)
                    }
                }
            case nil: EmptyView()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(message)
        }
    }



    private var title: String {
        switch ask.what {
        case .delete: return "Delete the key \(key.name)?"
        case .rotate: return "Replace the key \(key.name) with a new one?"
        case .policy: return "Remove \(key.name)?"
        case .uninstall: return "Remove \(key.name) from its servers?"
        case nil: return ""
        }
    }

    private var message: String { KeyActions.message(ask.what, key: key) }

    // What a key leaves behind elsewhere when it goes from this Mac, by what it is for.
    static func left(_ key: AgentKey) -> String {
        key.isAzure ? "Its stored sign-in is removed from this Mac. Microsoft accepts the sign-in until it ends or is signed out. "
            : key.isDigitalOcean ? "Its stored API token is removed from this Mac. The token still works at DigitalOcean until it is deleted in the control panel. "
            : key.isCloud ? "Its stored access key is removed from this Mac. The access key still works at AWS until it is deleted in the IAM console. "
            : key.isGit ? "SecondKey cannot remove the key from the account at the git host. The git host accepts it until it is removed there, though only this Mac can use it. "
            : ""
    }

    // The question before each action: what it does, and what it does not undo.
    static func message(_ what: AskState.What?, key: AgentKey) -> String {
        let servers = key.hostNames.joined(separator: ", ")
        let adminFor = key.needsAdmin == true ? " " + AdminNote.words : ""
        let policyToo = key.needsAdmin == true ? AdminNote.words : "Deleting its settings as well requires an administrator password."
        let elsewhere = key.isCloud || key.isGit
        switch what {
        case .delete where key.isSign:
            return "The key is deleted permanently. Existing signatures still verify wherever its public key is trusted. " + policyToo
        case .rotate where key.isSign:
            return "The old key stops working immediately and can sign nothing new. The new key is then confirmed with a passkey, "
                + "and its public key goes to whoever verifies the signatures." + adminFor
        case .delete where elsewhere:
            return "The key is deleted permanently. " + left(key) + policyToo
        case .rotate where elsewhere:
            return "The old key stops working immediately. " + left(key) + "The new key is then confirmed with a passkey." + adminFor
        case .delete:
            return "The key is first removed from \(servers) using your own ssh, then deleted permanently. "
                + "If your own ssh cannot log in, it stops. " + policyToo
        case .rotate:
            return "The old key stops working immediately. The new key is then confirmed with a passkey and added to \(servers) with your own ssh. "
                + "ssh access is checked first." + adminFor
        case .policy:
            return "This key was never created on this Mac and is on no server. " + AdminNote.words
        case .uninstall:
            return "The key's line is removed from \(servers) using your own ssh. Other keys on the servers stay, and this key stays on this Mac."
        case nil: return ""
        }
    }

    private func delete(fromPolicy: Bool) {
        let name = key.name
        Task {
            await store.removeAction(name, ["key", "delete", name], doing: "Removing the key from its servers, then deleting it…",
                                     forceLabel: "Delete Anyway", alsoSettings: fromPolicy)
        }
    }
}

final class AskState: ObservableObject {
    enum What { case delete, rotate, policy, uninstall }
    @Published var what: What?
}

// A command that runs for a task which may be cancelled: ended when it is, also if that comes
// before the command has started.
final class RunningCommand: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?
    private var stopped = false

    func started(_ p: Process) {
        lock.lock()
        process = p
        let end = stopped
        lock.unlock()
        if end, p.isRunning { p.terminate() }
    }

    func stop() {
        lock.lock()
        stopped = true
        let p = process
        lock.unlock()
        if let p, p.isRunning { p.terminate() }
    }

    // The commands to end when the app quits: only ones this app started and that wait for a
    // person. Held weakly, so one that ended is gone from here with its task.
    private static let quitLock = NSLock()
    private static var atQuit: [() -> RunningCommand?] = []
    private static var watching = false

    static func endAtQuit(_ c: RunningCommand) {
        quitLock.lock()
        atQuit = atQuit.filter { $0() != nil } + [{ [weak c] in c }]
        let first = !watching
        watching = true
        quitLock.unlock()
        guard first else { return }
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: nil) { _ in
            stopAtQuit()
        }
    }

    // What quitting does; apart so that a test can do it without quitting.
    static func stopAtQuit() {
        quitLock.lock()
        let all = atQuit.compactMap { $0() }
        atQuit = []
        quitLock.unlock()
        all.forEach { $0.stop() }
    }
}
