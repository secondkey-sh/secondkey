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
        case users, openOnly, untilLocked, remove(String)
        var id: String {
            switch self {
            case .users: return "users"
            case .openOnly: return "open-only"
            case .untilLocked: return "until-locked"
            case .remove(let s): return "remove:" + s
            }
        }
    }
    @Published var sheet: Sheet?
    @Published var users = ""
    @Published var openOnly = false
    @Published var untilLocked = false
}

// The lines under a key's servers: who it logs in as, how long it may be unlocked, and who may
// ask for an unlock, each with its Change….
struct KeySettingsLines: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    @StateObject private var s = KeySettingsState()

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if !key.noServers {
                HStack(spacing: 6) {
                    Label(usersText, systemImage: "person").help("Users it logs in as")
                    if canChangeUsers {
                        change {
                            s.users = key.usersDiffer ? "" : (key.users ?? []).joined(separator: ", ")
                            s.sheet = .users
                        }
                    }
                }
            }
            // A key that stays unlocked has no times of its own to change: the line below says it.
            if key.untilLocked != true { KeyTimesLine(key: key) }
            if !key.isSign {
                HStack(spacing: 6) {
                    Label(key.untilLocked == true ? "Stays unlocked until you lock it (at most 7 days)" : "Each unlock ends after its time",
                          systemImage: key.untilLocked == true ? "lock.open.rotation" : "timer")
                        .help("Whether an unlock an app or a terminal asks for lasts until you lock it, or ends after its time")
                    change {
                        s.untilLocked = key.untilLocked == true
                        s.sheet = .untilLocked
                    }
                }
            }
            HStack(spacing: 6) {
                Label(key.openOnly == true ? "Unlocked only from the approval pages" : "The Mac may ask for an unlock",
                      systemImage: key.openOnly == true ? "iphone" : "laptopcomputer")
                    .help("Whether this Mac and its programs may ask for an unlock, or only you, on the approval pages")
                change {
                    s.openOnly = key.openOnly == true
                    s.sheet = .openOnly
                }
            }
        }
        .sheet(item: $s.sheet) { which in
            switch which {
            case .users: KeyUsersSheet(key: key, s: s)
            case .openOnly: OpenOnlySheet(key: key, s: s)
            case .untilLocked: UntilLockedSheet(key: key, s: s)
            case .remove(let server): RemoveServerSheet(key: key, server: server)
            }
        }
    }

    private var usersText: String {
        key.usersDiffer ? "users differ by server" : (key.users ?? []).joined(separator: ", ")
    }

    // A key for git hosts or AWS, or one that signs files, has the one user that says what it is for.
    private var canChangeUsers: Bool { !key.isGit && !key.noServers }

    private func change(_ action: @escaping () -> Void) -> some View {
        Button("Change…", action: action)
            .buttonStyle(.link).controlSize(.small).foregroundStyle(Color.accentColor)
            .disabled(store.busy.contains(key.name))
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
            if labelled { Label("Take it out of \(key.name)…", systemImage: "minus.circle") } else { Image(systemName: "minus.circle") }
        }
        Group {
            if labelled { button } else { button.buttonStyle(.borderless).foregroundStyle(.secondary) }
        }
            .help("Take \(server) out of this key")
            .disabled(store.busy.contains(key.name))
            .sheet(item: $s.sheet) { _ in RemoveServerSheet(key: key, server: server) }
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
        if users.isEmpty { return "Name at least one user." }
        if let bad = users.first(where: { !Check.user($0) }) {
            return "\(bad) is not a user name: small letters, digits, dot, dash and underscore."
        }
        if users == ["git"] || users == ["aws"] { return "\(users[0]) alone is for keys for git hosts or AWS." }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Who \(key.name) logs in as").font(.title2.weight(.semibold))
            TextField("root, deploy", text: $s.users).textFieldStyle(.roundedBorder).font(.system(.body, design: .monospaced))
            if let p = problem, !s.users.isEmpty {
                Text(p).font(.callout).foregroundStyle(.orange)
            }
            Text("The users on its servers, separated by commas. "
                + (key.usersDiffer ? "A server that has a user of its own keeps it. " : "")
                + "Afterwards, put the key on its servers again, so they accept it as the new users. "
                + "The line for a user you take away stays on the servers; the key cannot log in with it, "
                + "because every unlock names its users.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text("Adding a user lets the key do more. The users are in the policy, so changing them asks for an administrator, "
                + "and every unlock is still approved, with its users shown.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            HStack {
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
        .frame(width: 460, height: 300)
    }
}

struct OpenOnlySheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let key: AgentKey
    @ObservedObject var s: KeySettingsState

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Who may ask to unlock \(key.name)").font(.title2.weight(.semibold))
            Picker("", selection: $s.openOnly) {
                Text("This Mac and its programs may ask; you approve each unlock").tag(false)
                Text("Only you, on the approval pages: the Mac cannot ask").tag(true)
            }
            .pickerStyle(.radioGroup).labelsHidden()
            Text(s.openOnly
                 ? "Nothing on the Mac can ask for the key: not an agent, not ssh, git or aws by themselves, not Touch ID. "
                   + "You open it on the approval pages on your phone, for the servers and the time you choose there."
                 : "A program that needs the key asks, and you approve on your phone or with Touch ID, which shows the servers, "
                   + "the users and the time. This lets the Mac ask, which it cannot while the key is opened only from the approval pages.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text("This is in the policy, so changing it asks for an administrator.")
                .font(.caption).foregroundStyle(.secondary)
            Spacer(minLength: 0)
            HStack {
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
        .frame(width: 480, height: 290)
    }
}

struct UntilLockedSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let key: AgentKey
    @ObservedObject var s: KeySettingsState

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("How long an unlock of \(key.name) lasts").font(.title2.weight(.semibold))
            Picker("", selection: $s.untilLocked) {
                Text("Each unlock ends after its time").tag(false)
                Text("It stays unlocked until you lock it, at most 7 days").tag(true)
            }
            .pickerStyle(.radioGroup).labelsHidden()
            Text(s.untilLocked
                 ? "When an app or a terminal asks for the key, you approve once, and it stays unlocked for that app or terminal "
                   + "until you lock it: in this menu, on the approval pages or on your phone. A restart of SecondKey, or the app quitting, "
                   + "locks it too. An unlock for any program still ends within a day."
                 : "Each unlock lasts the time you approve, at most the key's longest time, and then the key locks by itself.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if s.untilLocked {
                Label("Not protected: until you lock it, anything that runs in that app or terminal can use the key without asking you, "
                      + "for up to 7 days. Use it for keys where that is acceptable.", systemImage: "exclamationmark.triangle")
                    .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            Text("Every unlock is still approved, with its time shown. This is in the policy, so changing it asks for an administrator.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Change") {
                    let on = s.untilLocked
                    dismiss()
                    store.setUntilLocked(key.name, on)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(s.untilLocked == (key.untilLocked == true))
            }
        }
        .padding(20)
        .frame(width: 480, height: 340)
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
            Text("Take \(server) out of \(key.name)?").font(.title2.weight(.semibold))
            Text(steps).font(.callout).fixedSize(horizontal: false, vertical: true)
            if onServer {
                Text("If your own ssh cannot log in to \(server), nothing is changed and you are asked again: "
                    + "if SecondKey is your only way in, taking it out locks you out.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Take it out", role: .destructive) {
                    dismiss()
                    Task { await store.removeServer(key, server, force: false) }
                }
            }
        }
        .padding(20)
        .frame(width: 460, height: 240)
    }

    private var steps: String {
        let line = key.isGit
            ? "First SecondKey says where to take the key off your account at \(server). "
            : "First the key's line comes off \(server), with your own ssh. "
        let first = onServer ? line : "Nothing of the key is on \(server) yet. "
        if onPages {
            return first + "\(server) was added to the key on the approval pages: take it out there, on the key's page, with your passkey."
        }
        return first + (onServer ? "Then \(server)" : "\(server)") + " is taken out of the key in the policy, which asks for an administrator. "
            + "If no other key uses it, it leaves the policy too."
    }
}

extension Store {
    // `secondkey admin key open-only NAME on|off`, as an administrator.
    func setOpenOnly(_ name: String, _ on: Bool) {
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            try runAsAdmin(["admin", "key", "open-only", name, on ? "on" : "off"],
                           prompt: on ? "SecondKey wants to let only the approval pages unlock the key \(name)."
                                      : "SecondKey wants to let this Mac ask to unlock the key \(name).")
        } catch ProvisionError.cancelled {
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            return
        }
        note(name, on ? "Unlocked only from the approval pages now." : "The Mac may ask for an unlock now.", .done)
        Task { await refresh() }
    }

    // `secondkey admin key until-locked NAME on|off`, as an administrator. Nothing unlocked now
    // changes: the next unlock is the first that stays, and one approved for longer keeps its time.
    func setUntilLocked(_ name: String, _ on: Bool) {
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            try runAsAdmin(["admin", "key", "until-locked", name, on ? "on" : "off"],
                           prompt: on ? "SecondKey wants to let an unlock of the key \(name) stay until you lock it."
                                      : "SecondKey wants to make each unlock of the key \(name) end after its time.")
        } catch ProvisionError.cancelled {
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            return
        }
        note(name, on ? "Its next unlock stays until you lock it, at most 7 days." : "Each unlock ends after its time now.", .done)
        Task { await refresh() }
    }

    // `secondkey admin key users NAME A,B`, as an administrator. A user taken away: the key is
    // locked first, as `secondkey key users` does, so no unlock signed for it is left.
    func setKeyUsers(_ key: AgentKey, _ users: [String]) async {
        let name = key.name
        do {
            guard Check.name(name) else { throw ProvisionError.badInput("\(name) is not a key name.") }
            guard !users.isEmpty, users.allSatisfy(Check.user) else {
                throw ProvisionError.badInput("Users are names of small letters, digits, dot, dash and underscore.")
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
        let added = users.filter { !(key.users ?? []).contains($0) }
        note(name, "Logs in as \(users.joined(separator: ", ")) now."
             + (key.status == "ready" && (!added.isEmpty || key.usersDiffer) ? " Put the key on its servers again for the new users." : ""),
             .done)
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
            outputs[name] = Output(text: "Taking this Mac's line off \(server)…", ok: true, running: true, commands: [], kind: .remove)
            let r = await Program.run(args, socket: client.path)
            busy.remove(name)
            outputs[name] = Output(text: r.output.isEmpty ? (r.ok ? "Done." : "Failed.") : r.output, ok: r.ok, running: false,
                                   commands: [args], kind: .remove,
                                   forceLabel: r.ok ? nil : "Take it out anyway", forceServer: r.ok ? nil : server)
            if !r.ok {
                await refresh()
                return
            }
        }
        if key.added?.contains(server) == true {
            note(name, "\(server) was added on the approval pages: take it out there, on the key's page, with your passkey.", .problem)
            await refresh()
            return
        }
        do {
            try runAsAdmin(["admin", "key", "remove-server", name, server],
                           prompt: "SecondKey wants to take the server \(server) out of the key \(name).")
        } catch ProvisionError.cancelled {
            note(name, "Cancelled. \(server) is still a server of the key" + (key.status == "ready" ? ", and its line may be off it: Put the key on its servers, on the key's page, puts it back." : "."), .problem)
            await refresh()
            return
        } catch {
            note(name, error.localizedDescription, .problem)
            await refresh()
            return
        }
        note(name, "\(server) is no longer a server of this key.", .done)
        await refresh()
    }
}
