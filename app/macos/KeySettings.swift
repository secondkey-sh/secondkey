// A key's other settings in the policy, as `secondkey key open-only`, `key until-locked`,
// `key users` and `key remove-server` change them: whether only the approval pages may unlock
// it, whether an unlock stays until it is locked, who it logs in as, and taking one server out
// of it. The policy is root's, so each change goes through the
// system's administrator dialog with checked values, as KeyTimes.swift does. None unlocks
// anything: every unlock is still approved on the phone or with Touch ID, and the text that is
// signed names the servers and users, which the local agent goes by.

import SwiftUI

@MainActor
final class KeySettingsState: ObservableObject {
    enum Sheet: Identifiable {
        case users, openOnly, remove(String)
        var id: String {
            switch self {
            case .users: return "users"
            case .openOnly: return "open-only"
            case .remove(let s): return "remove:" + s
            }
        }
    }
    @Published var sheet: Sheet?
    @Published var users = ""
    @Published var openOnly = false
}

// The lines under a key's servers: who it logs in as, how long it may be unlocked, and who may
// ask for an unlock, each with its Change….
struct KeySettingsLines: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var s = KeySettingsState()

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            if !key.noServers {
                KeyFact(label: "Login users", value: usersText, help: "The users this key logs in as on its servers",
                        change: canChangeUsers ? {
                            s.users = key.usersDiffer ? "" : (key.users ?? []).joined(separator: ", ")
                            s.sheet = .users
                        } : nil)
            }
            // One line for how long an unlock lasts: its times, or that it stays until locked.
            KeyTimesLine(key: key)
            KeyFact(label: "Requests from", value: key.openOnly == true ? "the approval site only" : "programs on this Mac, and the approval site",
                    help: "Whether programs on this Mac can request an unlock, or the key is unlocked only on the approval site") {
                s.openOnly = key.openOnly == true
                s.sheet = .openOnly
            }
        }
        .sheet(item: $s.sheet) { which in
            switch which {
            case .users: KeyUsersSheet(key: key, s: s)
            case .openOnly: OpenOnlySheet(key: key, s: s)
            case .remove(let server): RemoveServerSheet(key: key, server: server)
            }
        }
    }

    private var usersText: String {
        key.usersDiffer ? "vary by server" : (key.users ?? []).joined(separator: ", ")
    }

    // A key for git hosts or a cloud, or one that signs files, has the one user that says what it is for.
    private var canChangeUsers: Bool { !key.isGit && !key.noServers }
}

// One thing a key does on all its servers: what it is, how it stands, and Change. The names are
// in a column, so the values start at one place.
struct KeyFact: View {
    @EnvironmentObject var store: Store
    static var labelWidth: CGFloat { 110 }
    let label: String
    let value: String
    var help = ""
    var change: (() -> Void)?

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label).foregroundStyle(.secondary).frame(width: Self.labelWidth, alignment: .leading)
            Text(value).lineLimit(1).truncationMode(.tail).help(help)
            if let change {
                Button("Change…", action: change)
                    .buttonStyle(.link).foregroundStyle(Color.accentColor)
            }
        }
        .font(.callout)
    }
}

// The small button on a server's row that takes it out of the key, and its sheet.
struct RemoveServerButton: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let server: String
    // With words, on a server's page; an icon alone in a key's list of servers.
    var labelled = false
    @StateObject private var s = KeySettingsState()

    // A key keeps one server, and one whose servers are named by label is changed in the policy.
    static func offered(_ key: AgentKey) -> Bool {
        (key.hosts ?? []).count > 1 && key.byLabel != true && !key.noServers
    }

    var body: some View {
        let button = Button { s.sheet = .remove(server) } label: {
            if labelled { Label("Remove from \(key.name)…", systemImage: "minus.circle") } else { Image(systemName: "minus.circle").accessibilityLabel("Remove \(server) from \(key.name)") }
        }
        Group {
            if labelled { button } else { button.buttonStyle(.borderless).foregroundStyle(.secondary) }
        }
            .help("Remove \(server) from this key")
            .disabled(store.busy.contains(key.name))
            .sheet(item: $s.sheet) { _ in RemoveServerSheet(key: key, server: server) }
    }
}

// On a key's list of servers: what is rarely done with one of them, in words, behind one button.
struct ServerRowMenu: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let server: String
    @StateObject private var remove = KeySettingsState()
    @StateObject private var move = MoveServerState()

    static func offered(_ key: AgentKey, _ server: String, keys: [AgentKey]) -> Bool {
        MoveServer.offered(key, server, keys: keys) || RemoveServerButton.offered(key)
    }

    var body: some View {
        Menu {
            if MoveServer.offered(key, server, keys: store.keys) {
                Button(MoveServer.alone(key) ? "Move to Another Key…" : "Move to Its Own Key…") {
                    MoveServer.open(move, key: key, server: server, keys: store.keys)
                }
            }
            if RemoveServerButton.offered(key) {
                Button("Remove from \(key.name)…", role: .destructive) { remove.sheet = .remove(server) }
            }
        } label: { Image(systemName: "ellipsis.circle") }
        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .help("Move \(server) to another key, or remove it from this one")
        .accessibilityLabel("Actions for \(server)")
        .disabled(store.busy.contains(key.name))
        .sheet(item: $remove.sheet) { _ in RemoveServerSheet(key: key, server: server) }
        .sheet(isPresented: $move.open) { MoveServerSheet(key: key, server: server, s: move) }
    }
}

struct KeyUsersSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let key: AgentKey
    @ObservedObject var s: KeySettingsState

    private var users: [String] {
        s.users.split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init)
    }
    private var problem: String? {
        if users.isEmpty { return "Enter at least one user." }
        if let bad = users.first(where: { !Check.user($0) }) {
            return "\(bad) is not a valid user name. Use lowercase letters, digits, dots, dashes and underscores."
        }
        if users == ["git"] || CloudKind.all.contains(where: { [$0.user] == users }) {
            return "\(users[0]) on its own is reserved for git host and cloud keys."
        }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Login users for \(key.name)").font(.title2.weight(.semibold))
            TextField("root, deploy", text: $s.users).textFieldStyle(.roundedBorder).font(.system(.body, design: .monospaced))
                .accessibilityLabel("Login users")
            if let p = problem, !s.users.isEmpty {
                Text(p).font(.callout).foregroundStyle(.orange)
            }
            Text("Separate users with commas. "
                + (key.usersDiffer ? "A server with its own users keeps them. " : "")
                + "Install the key on its servers again afterwards, so they accept a new user. "
                + "A removed user's line stays on the servers, but the key no longer logs in as that user.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            HStack {
                AdminNote()
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Change") {
                    let u = users
                    dismiss()
                    Task { await store.setKeyUsers(key, u) }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(problem != nil)
            }
        }
        .padding(20)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)  // as tall as what it holds
    }
}

struct OpenOnlySheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let key: AgentKey
    @ObservedObject var s: KeySettingsState

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Unlock requests for \(key.name)").font(.title2.weight(.semibold))
            Picker("Unlock requests", selection: $s.openOnly) {
                Text("Programs on this Mac can request an unlock").tag(false)
                Text("Unlocked only on the approval site").tag(true)
            }
            .pickerStyle(.radioGroup).labelsHidden()
            Text(s.openOnly
                 ? "Nothing on this Mac can request the key, including AI agents, ssh, git, aws, az, doctl and Touch ID. "
                   + "It is unlocked on the approval site, for the servers and time chosen there."
                 : "A program that needs the key requests an unlock. The request shows the servers, users and time, "
                   + "and is approved with a passkey, with Touch ID or in the iPhone app.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            HStack {
                AdminNote()
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Change") {
                    let on = s.openOnly
                    dismiss()
                    store.setOpenOnly(key.name, on)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(s.openOnly == (key.openOnly == true))
            }
        }
        .padding(20)
        .frame(width: 480)
        .fixedSize(horizontal: false, vertical: true)  // as tall as what it holds
    }
}

struct RemoveServerSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let key: AgentKey
    let server: String

    private var onPages: Bool { key.added?.contains(server) == true }
    private var onServer: Bool { key.status == "ready" && !key.noServers }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Remove \(server) from \(key.name)?").font(.title2.weight(.semibold))
            Text(steps).font(.callout).fixedSize(horizontal: false, vertical: true)
            if onServer {
                Text("If your own ssh cannot log in to \(server), nothing changes, and the server can then be removed anyway. "
                    + "If SecondKey is the only way in, removing it locks you out.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            HStack {
                if !onPages { AdminNote() }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Remove", role: .destructive) {
                    dismiss()
                    Task { await store.removeServer(key, server, force: false) }
                }
            }
        }
        .padding(20)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)  // as tall as what it holds
    }

    private var steps: String {
        let line = key.isGit
            ? "First, SecondKey shows where to remove the key from the account at \(server). "
            : "First, the key's public key is removed from \(server) using your own ssh. "
        let first = onServer ? line : "The key is not on \(server) yet. "
        if onPages {
            return first + "\(server) was added on the approval site. Remove it there, on the key's page, with a passkey."
        }
        return first + (onServer ? "Then \(server)" : "\(server)") + " is removed from the key. "
            + "If no other key uses \(server), SecondKey forgets it."
    }
}

extension Store {
    // `secondkey admin key open-only NAME on|off`, as an administrator.
    func setOpenOnly(_ name: String, _ on: Bool) {
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            try runAsAdmin(["admin", "key", "open-only", name, on ? "on" : "off"],
                           prompt: on ? "SecondKey wants to let only the approval site unlock the key \(name)."
                                      : "SecondKey wants to let this Mac request unlocks of the key \(name).")
        } catch ProvisionError.cancelled {
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            return
        }
        note(name, on ? "Can now be unlocked only from the approval site." : "Programs on this Mac can now request an unlock.", .done)
        Task { await refresh() }
    }

    // `secondkey admin key until-locked NAME on|off`, as an administrator. Nothing unlocked now
    // changes: the next unlock is the first that stays, and one approved for longer keeps its time.
    func setUntilLocked(_ name: String, _ on: Bool) {
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            try runAsAdmin(["admin", "key", "until-locked", name, on ? "on" : "off"],
                           prompt: on ? "SecondKey wants to let an unlock of the key \(name) stay until the key is locked."
                                      : "SecondKey wants to make each unlock of the key \(name) end after its time.")
        } catch ProvisionError.cancelled {
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            return
        }
        note(name, on ? "The next unlock stays until the key is locked, up to 7 days." : "Each unlock now ends after the approved time.", .done)
        Task { await refresh() }
    }

    // `secondkey admin key users NAME A,B`, as an administrator. A user taken away: the key is
    // locked first, as `secondkey key users` does, so no unlock signed for it is left.
    func setKeyUsers(_ key: AgentKey, _ users: [String]) async {
        let name = key.name
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            guard !users.isEmpty, users.allSatisfy(Check.user) else {
                throw ProvisionError.badInput("User names can contain lowercase letters, digits, dots, dashes and underscores.")
            }
            let dropped = key.usersDiffer || (key.users ?? []).contains { !users.contains($0) }
            if dropped && (key.isUnlocked || key.isPending) { await lock(key: name) }
            try runAsAdmin(["admin", "key", "users", name, users.joined(separator: ",")],
                           prompt: "SecondKey wants to change who the key \(name) logs in as.")
        } catch ProvisionError.cancelled {
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            return
        }
        // A new user works only once the servers have the key's line for it: that stays in view,
        // with its button, until it is done or closed.
        let added = users.filter { !(key.users ?? []).contains($0) }
        let again = key.status == "ready" && (!added.isEmpty || key.usersDiffer)
        note(name, "Logs in as \(users.joined(separator: ", ")) now." + (again ? " Install the key on its servers again for the new users." : ""),
             again ? .next : .done)
        await refresh()
    }

    // `secondkey key uninstall NAME SERVER` as you, then `secondkey admin key remove-server` as
    // an administrator: the same steps as `secondkey key remove-server`. If your own ssh cannot
    // log in, it stops, and force goes on.
    func removeServer(_ key: AgentKey, _ server: String, force: Bool) async {
        let name = key.name
        guard Check.name(name), Check.name(server) else {
            note(name, "\(server) is not a server name.", .problem)
            return
        }
        if key.status == "ready" && !key.noServers && !force {
            var args = ["key", "uninstall", name, server]
            if let h = key.hosts?.first(where: { $0.name == server }), let a = h.address,
               let via = SSHConfig.alias(address: a, port: h.port ?? 22, not: server) {
                args += ["--via", via]
            }
            busy.insert(name)
            outputs[name] = Output(text: "Removing the public key from \(server)…", ok: true, running: true, commands: [], kind: .server)
            let r = await Program.run(args, socket: client.path)
            busy.remove(name)
            outputs[name] = Output(text: r.output.isEmpty ? (r.ok ? "Done." : "Failed.") : r.output, ok: r.ok, running: false,
                                   commands: [args], kind: .server,
                                   forceLabel: r.ok ? nil : "Remove Anyway", forceServer: r.ok ? nil : server)
            if !r.ok {
                await refresh()
                return
            }
        }
        if key.added?.contains(server) == true {
            note(name, "\(server) was added on the approval site. Remove it there, on the key's page, with a passkey.", .problem)
            await refresh()
            return
        }
        do {
            try runAsAdmin(["admin", "key", "remove-server", name, server],
                           prompt: "SecondKey wants to take the server \(server) out of the key \(name).")
        } catch ProvisionError.cancelled {
            note(name, "Cancelled. \(server) is still a server of the key" + (key.status == "ready" ? ", but its public key may be off the server. To add it again, click Install on Servers on the key's page." : "."), .problem)
            await refresh()
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            await refresh()
            return
        }
        note(name, "\(server) was removed from this key.", .done)
        await refresh()
    }
}
