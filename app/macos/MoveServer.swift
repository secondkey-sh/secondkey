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

    // Opens the sheet with what it proposes: the first key that can take the server when the
    // key would be left empty, else a new key named after the server.
    @MainActor static func open(_ s: MoveServerState, key: AgentKey, server: String, keys: [AgentKey]) {
        s.target = alone(key) ? targets(keys, from: key, server: server).first ?? "" : ""
        s.newName = proposedName(server, taken: keys.map(\.name))
        s.open = true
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
        let button = Button { MoveServer.open(s, key: key, server: server, keys: store.keys) } label: {
            if labelled {
                Label(alone ? "Move to Another Key…" : "Move to Its Own Key…", systemImage: "arrow.right.circle")
            } else {
                Image(systemName: "arrow.right.circle")
                    .accessibilityLabel(alone ? "Move \(server) to another key" : "Move \(server) to its own key")
            }
        }
        Group {
            if labelled { button } else { button.buttonStyle(.borderless).foregroundStyle(.secondary) }
        }
            .help(alone ? "Move \(server) to another key and delete \(key.name)" : "Move \(server) from \(key.name) to its own key")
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
        if alone && s.target.isEmpty { return "Choose a key." }
        guard s.target.isEmpty else { return nil }
        if to.isEmpty { return "Enter a name for the new key." }
        if !Check.name(to) { return "A key name can contain letters, digits, dots, dashes and underscores." }
        if store.keys.contains(where: { $0.name == to }) { return "A key named \(to) already exists. Choose it above, or enter another name." }
        return nil
    }
    private var users: String { key.usersOn(server).joined(separator: ", ") }
    private var onServer: Bool { key.status == "ready" }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(alone ? "Move \(server) to another key" : "Move \(server) to its own key").font(.title2.weight(.semibold))
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                GridRow {
                    Text("Move to").gridColumnAlignment(.trailing)
                    Picker("Move to", selection: $s.target) {
                        if !alone { Text("New key").tag("") }
                        ForEach(MoveServer.targets(store.keys, from: key, server: server), id: \.self) { Text("Key \($0)").tag($0) }
                    }
                    .labelsHidden().fixedSize()
                }
                if s.target.isEmpty {
                    GridRow {
                        Text("Name")
                        TextField("name", text: $s.newName).textFieldStyle(.roundedBorder).frame(width: 220).accessibilityLabel("Name of the new key")
                            .font(.system(.body, design: .monospaced))
                    }
                }
            }
            if let p = problem, !s.newName.isEmpty {
                Text(p).font(.callout).foregroundStyle(.orange)
            }
            Text(steps).font(.callout).fixedSize(horizontal: false, vertical: true)
            Text(s.target.isEmpty
                 ? "The new key logs in to \(server) as \(users) and keeps \(key.name)'s unlock settings."
                 : "\(s.target) will log in to \(server) as \(users).")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            HStack {
                AdminNote()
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
        .frame(width: 500)
        .fixedSize(horizontal: false, vertical: true)  // as tall as what it holds
    }

    private var steps: String {
        var out: [String] = []
        if onServer {
            out.append((key.isUnlocked || key.isPending ? "\(key.name) is locked first. " : "")
                + "\(key.name)'s public key is removed from \(server) using your own ssh. If ssh cannot log in, nothing changes.")
        }
        out.append("\(server) moves to \(s.target.isEmpty ? "the new key" : s.target).")
        if alone { out.append("\(key.name) has no other server, so it is deleted.") }
        if s.target.isEmpty { out.append("A new key is created on this Mac and must be confirmed with a passkey.") }
        out.append((s.target.isEmpty ? "The new key's" : "\(s.target)'s") + " public key is added to \(server) using your own ssh.")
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
            note(name, "\(server) was added on the approval site. Remove it there, on the key's page, with a passkey.", .problem)
            return
        }
        let alone = MoveServer.alone(key)
        if alone && !keys.contains(where: { $0.name == to }) {
            note(name, "\(server) is the only server of \(name). Move it to an existing key, or use Rotate for a new key.", .problem)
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
            outputs[name] = Output(text: "Removing \(name)'s public key from \(server)…", ok: true, running: true, commands: [], kind: .server)
            let r = await Program.run(args, socket: client.path)
            busy.remove(name)
            outputs[name] = Output(text: r.output.isEmpty ? (r.ok ? "Done." : "Failed.") : r.output, ok: r.ok, running: false,
                                   commands: [args], kind: .server,
                                   forceLabel: r.ok ? nil : "Move Anyway", forceServer: r.ok ? nil : server,
                                   forceMoveTo: r.ok ? nil : to)
            if !r.ok {
                await refresh()
                return
            }
        }
        // A key in use that loses its only server is deleted as an administrator too: both
        // behind the one dialog, the delete only after the move worked.
        let both = alone && key.needsAdmin == true
        var deleteFailed: String?
        do {
            let move = ["admin", "key", "move-server", name, server, to]
            if both {
                try runAsAdmin(steps: [move, ["agent-admin", "delete", name]],
                               prompt: "SecondKey wants to move the server \(server) from the key \(name) to the key \(to), and delete the key \(name), which has no other server. It cannot be undone.")
            } else {
                try runAsAdmin(move, prompt: "SecondKey wants to move the server \(server) from the key \(name) to the key \(to).")
            }
        } catch ProvisionError.cancelled {
            note(name, "Cancelled. \(server) is still a server of \(name)" + (key.status == "ready" ? ", but its public key may be off the server. To add it again, click Install on Servers on the key's page." : "."), .problem)
            await refresh()
            return
        } catch {
            await refresh()
            // Of the two steps the move may have worked and the delete not: then go on, and say so.
            let moved = both && keys.first { $0.name == to }?.hostNames.contains(server) == true
                && keys.first { $0.name == name }?.hostNames.contains(server) != true
            guard moved else {
                note(name, error.localizedDescription, .problem)
                return
            }
            deleteFailed = error.localizedDescription
        }
        if alone {
            // The key left the policy with its only server: what this Mac keeps of it goes too.
            let failed: String?
            if both { failed = deleteFailed } else { failed = await orAsAdmin(AgentRequest(op: "key.delete", key: name), "delete") }
            if let failed {
                note(to, "\(name) was removed, but this Mac still has it (\(failed)). To delete it, run in Terminal: secondkey key delete \(name)", .problem)
            } else {
                note(to, "\(server) moved here from \(name). \(name) had no other server and was deleted.", .done)
            }
        } else {
            note(name, "\(server) moved to \(to).", .done)
        }
        await refresh()
        installWhenReady[to] = server
        if keys.first(where: { $0.name == to })?.status == "missing" { await createKey(to) }
        selection = to
        await refresh()
    }
}
