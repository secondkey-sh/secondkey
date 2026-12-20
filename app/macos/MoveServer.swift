// Gives one server of a key a key of its own, or moves it to another key, as
// `secondkey key move-server` does: the old key's line comes off the server with your own ssh,
// the server moves in the policy through the system's administrator dialog, the local agent
// makes the new key, you confirm it with your passkey, and its line goes on the server with your
// own ssh. Nothing here unlocks anything: every unlock of either key is still approved, and the
// text that is signed names the servers it is for.

import SwiftUI

@MainActor
final class MoveServerState: ObservableObject {
    @Published var open = false
    @Published var target = ""  // an existing key's name, or "" for a new key
    @Published var newName = ""
}

enum MoveServer {
    // A key for servers, named in the policy, and a server of it from the policy: one added on
    // the approval pages is taken out there. A key's only server goes only to a key that
    // exists, and the old key is then deleted: a new key for it alone is what Rotate gives.
    static func offered(_ key: AgentKey, _ server: String, keys: [AgentKey]) -> Bool {
        guard !key.isGit && !key.noServers && key.byLabel != true && key.added?.contains(server) != true,
              key.hostNames.contains(server) else { return false }
        return !alone(key) || !targets(keys, from: key, server: server).isEmpty
    }

    // The server is the key's only one: moving it away deletes the key.
    static func alone(_ key: AgentKey) -> Bool { key.hostNames.count == 1 }

    // The keys that may take the server: for servers, named in the policy, without it.
    static func targets(_ keys: [AgentKey], from key: AgentKey, server: String) -> [String] {
        keys.filter { k in
            k.name != key.name && !k.isGit && !k.noServers && k.byLabel != true && k.status != "mismatch"
                && !(k.hosts ?? []).contains { $0.name == server }
        }.map(\.name)
    }

    // The server's name for the new key, or NAME-key, -2, ... if a key has it.
    static func proposedName(_ server: String, taken: [String]) -> String {
        var name = server
        if taken.contains(name) { name = server + "-key" }
        var n = 2
        while taken.contains(name) {
            name = "\(server)-key-\(n)"
            n += 1
        }
        return name
    }
}

struct MoveServerButton: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let server: String
    // With words, on a server's page; an icon alone in a key's list of servers.
    var labelled = false
    @StateObject private var s = MoveServerState()

    var body: some View {
        let alone = MoveServer.alone(key)
        let button = Button {
            s.target = alone ? MoveServer.targets(store.keys, from: key, server: server).first ?? "" : ""
            s.newName = MoveServer.proposedName(server, taken: store.keys.map(\.name))
            s.open = true
        } label: {
            if labelled {
                Label(alone ? "Put it on another key…" : "Give it a key of its own…", systemImage: "arrow.right.circle")
            } else {
                Image(systemName: "arrow.right.circle")
            }
        }
        Group {
            if labelled { button } else { button.buttonStyle(.borderless).foregroundStyle(.secondary) }
        }
            .help(alone ? "Put \(server) on a key you have, and delete \(key.name)" : "Give \(server) a key of its own, instead of \(key.name)")
            .disabled(store.busy.contains(key.name))
            .sheet(isPresented: $s.open) { MoveServerSheet(key: key, server: server, s: s) }
    }
}

struct MoveServerSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let key: AgentKey
    let server: String
    @ObservedObject var s: MoveServerState

    private var to: String { s.target.isEmpty ? s.newName.trimmingCharacters(in: .whitespaces) : s.target }
    private var alone: Bool { MoveServer.alone(key) }
    private var problem: String? {
        if alone && s.target.isEmpty { return "Pick the key to put it on." }
        guard s.target.isEmpty else { return nil }
        if to.isEmpty { return "Name the new key." }
        if !Check.name(to) { return "A key's name is letters, digits, dot, dash and underscore." }
        if store.keys.contains(where: { $0.name == to }) { return "There is a key called \(to) already: pick it above, or another name." }
        return nil
    }
    private var users: String { key.usersOn(server).joined(separator: ", ") }
    private var onServer: Bool { key.status == "ready" }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(alone ? "Put \(server) on another key" : "Give \(server) a key of its own").font(.title2.weight(.semibold))
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Move it to").gridColumnAlignment(.trailing)
                    Picker("", selection: $s.target) {
                        if !alone { Text("A new key").tag("") }
                        ForEach(MoveServer.targets(store.keys, from: key, server: server), id: \.self) { Text("Key \($0)").tag($0) }
                    }
                    .labelsHidden().fixedSize()
                }
                if s.target.isEmpty {
                    GridRow {
                        Text("Called")
                        TextField("name", text: $s.newName).textFieldStyle(.roundedBorder).frame(width: 220)
                            .font(.system(.body, design: .monospaced))
                    }
                }
            }
            if let p = problem, !s.newName.isEmpty {
                Text(p).font(.callout).foregroundStyle(.orange)
            }
            Text(steps).font(.callout).fixedSize(horizontal: false, vertical: true)
            Text(s.target.isEmpty
                 ? "The new key logs in to \(server) as \(users), with \(key.name)'s unlock times and who may ask for it. "
                   + "Every unlock of it is approved, as now."
                 : "Key \(s.target) logs in to \(server) as \(users), as \(key.name) did. Every unlock is approved, and names its servers.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Move") {
                    let t = to
                    dismiss()
                    Task { await store.moveServer(key, server, to: t, force: false) }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(problem != nil)
            }
        }
        .padding(20)
        .frame(width: 500, height: 350)
    }

    private var steps: String {
        var out: [String] = []
        if onServer {
            out.append((key.isUnlocked || key.isPending ? "\(key.name) is locked, so that only your own ssh is used. " : "")
                + "\(key.name)'s line comes off \(server), with your own ssh. If that ssh cannot log in, nothing is changed.")
        }
        out.append("\(server) moves to \(s.target.isEmpty ? "the new key" : "key \(s.target)") in the policy, which asks for an administrator.")
        if alone { out.append("\(key.name) has no other server, so it leaves the policy with it, and this Mac deletes it, here and on the broker.") }
        if s.target.isEmpty { out.append("This Mac makes the new key in its chip, and you confirm it with your passkey.") }
        out.append((s.target.isEmpty ? "The new key's" : "Key \(s.target)'s") + " line goes on \(server), with your own ssh.")
        return out.enumerated().map { "\($0.offset + 1). \($0.element)" }.joined(separator: "\n")
    }
}

extension Store {
    // The steps of `secondkey key move-server`, each as the command line does it: your own ssh
    // for the servers, the administrator dialog for the policy. force goes on although your own
    // ssh could not take the old line off, which then stays there, of no use to the old key.
    func moveServer(_ key: AgentKey, _ server: String, to: String, force: Bool) async {
        let name = key.name
        guard Check.name(name), Check.name(server), Check.name(to), to != name else {
            note(name, "\(to) is not a key name.", .problem)
            return
        }
        if key.added?.contains(server) == true {
            note(name, "\(server) was added on the approval pages: take it out there, on the key's page, with your passkey.", .problem)
            return
        }
        let alone = MoveServer.alone(key)
        if alone && !keys.contains(where: { $0.name == to }) {
            note(name, "\(server) is the only server of \(name): Rotate gives it a new key. It moves only to a key you have.", .problem)
            return
        }
        if key.status == "ready" && !force {
            var args = ["key", "uninstall", name, server]
            if let h = key.hosts?.first(where: { $0.name == server }), let a = h.address,
               let via = SSHConfig.alias(address: a, port: h.port ?? 22, not: server) {
                args += ["--via", via]
            }
            if key.isUnlocked || key.isPending { await lock(key: name) }
            busy.insert(name)
            outputs[name] = Output(text: "Taking \(name)'s line off \(server)…", ok: true, running: true, commands: [], kind: .remove)
            let r = await Program.run(args, socket: client.path)
            busy.remove(name)
            outputs[name] = Output(text: r.output.isEmpty ? (r.ok ? "Done." : "Failed.") : r.output, ok: r.ok, running: false,
                                   commands: [args], kind: .remove,
                                   forceLabel: r.ok ? nil : "Move it anyway", forceServer: r.ok ? nil : server,
                                   forceMoveTo: r.ok ? nil : to)
            if !r.ok {
                await refresh()
                return
            }
        }
        do {
            try runAsAdmin(["admin", "key", "move-server", name, server, to],
                           prompt: "SecondKey wants to move the server \(server) from the key \(name) to the key \(to).")
        } catch ProvisionError.cancelled {
            note(name, "Cancelled. \(server) is still a server of \(name)" + (key.status == "ready" ? ", and its line may be off it: Put the key on its servers, on the key's page, puts it back." : "."), .problem)
            await refresh()
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            await refresh()
            return
        }
        if alone {
            // The key left the policy with its only server: what this Mac keeps of it goes too.
            let c = client
            let r = await Task.detached { Result { try c.call(AgentRequest(op: "key.delete", key: name)) } }.value
            let failed: String? = switch r {
            case .success(let rep): rep.error.flatMap { $0.isEmpty ? nil : $0 }
            case .failure(let e): e.localizedDescription
            }
            if let failed {
                note(to, "\(name) is out of the policy, but this Mac still has it (\(failed)). In a terminal: secondkey key delete \(name)", .problem)
            } else {
                note(to, "\(server) moved here from \(name), which had no other server and is deleted.", .done)
            }
        } else {
            note(name, "\(server) is no longer a server of this key: it moved to \(to).", .done)
        }
        await refresh()
        installWhenReady[to] = server
        if keys.first(where: { $0.name == to })?.status == "missing" { await createKey(to) }
        selection = to
        await refresh()
    }
}
