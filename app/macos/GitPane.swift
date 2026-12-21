// The Git page: the keys for git hosts (GitHub, GitLab, a host of your own), one card each.
// A git key is used by git, not by logging in, so its card has no Connect: it says which
// account the key is, whether an app can push and pull now, and locks it.

import SwiftUI

extension Store {
    var gitKeys: [AgentKey] { keys.filter(\.isGit) }
    var serverKeys: [AgentKey] { keys.filter { !$0.isGit } }
}

// What a person calls the git host at an address.
func gitSiteName(_ address: String?) -> String {
    switch (address ?? "").lowercased() {
    case "github.com", "ssh.github.com": return "GitHub"
    case "gitlab.com", "altssh.gitlab.com": return "GitLab"
    default: return address ?? ""
    }
}

// A time left for a list: "7 h 40 min", "12 min", "under a minute". No seconds: a list is not
// a countdown.
func roughLeft(_ seconds: Int) -> String {
    let s = max(seconds, 0)
    if s < 60 { return "under a minute" }
    if s < 3600 { return "\(s / 60) min" }
    if s >= Day.seconds { return s / 3600 % 24 == 0 ? "\(s / Day.seconds) d" : "\(s / Day.seconds) d \(s / 3600 % 24) h" }
    return s / 60 % 60 == 0 ? "\(s / 3600) h" : "\(s / 3600) h \(s / 60 % 60) min"
}

struct GitPane: View {
    @EnvironmentObject var store: Store

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Git", about: "Keys for git push and pull. The first git command in an app asks you to approve; "
                + "then that app can use the key until the time is up, you lock it, or it quits.")
            if store.gitKeys.isEmpty && store.loaded {
                VStack(alignment: .leading, spacing: 10) {
                    Text("No key for a git host yet.").foregroundStyle(.secondary)
                    Button { store.addGitHost() } label: { Label("Add GitHub or GitLab…", systemImage: "plus") }
                        .buttonStyle(.borderedProminent)
                }
            } else {
                ForEach(store.gitKeys) { k in GitCard(key: k) }
                Text("An unlock covers every repository your account there can reach: SecondKey cannot see which one git uses. "
                    + "A key you had before keeps working until you take it off your account there.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

// One git key: the host and account, who can use it now, and what to do about it.
struct GitCard: View {
    @EnvironmentObject var store: Store
    let key: AgentKey

    private var host: HostAddr? { key.hosts?.first }
    private var account: String? { host.flatMap { key.accounts?[$0.name] } }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 14) {
                Image(systemName: "arrow.triangle.branch")
                    .font(.system(size: 22, weight: .medium))
                    .foregroundStyle(key.isUnlocked ? Color.orange : Color.accentColor)
                    .frame(width: 44, height: 44)
                    .background((key.isUnlocked ? Color.orange : Color.accentColor).opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                VStack(alignment: .leading, spacing: 2) {
                    Text(gitSiteName(host?.address)).font(.title3.weight(.semibold)).lineLimit(1)
                    Text(subtitle).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 12)
                Button("Details") { store.selection = key.name }
                    .help("The key's page: its fingerprint, putting it on your account, replacing or removing it")
            }
            Divider()
            if key.allUnlocks.isEmpty && key.allWaiting.isEmpty {
                HStack(spacing: 8) {
                    KeyIcon(key: key)
                    Text(lockedText).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            ForEach(key.allUnlocks) { u in
                let left = store.secondsLeft(u)
                HStack(spacing: 8) {
                    Image(systemName: "lock.open.fill").foregroundStyle(.orange).frame(width: 18)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Unlocked for \(programParts(u.who).name)").fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                        Text(key.staysUntilLocked(left) ? "Until you lock it · locks \(locksAt(store.now, left)) at the latest"
                                                        : "\(roughLeft(left)) left · locks at \(locksAt(store.now, left))")
                            .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                    }
                    .help(u.who)
                    Spacer(minLength: 8)
                    Button { Task { await store.lock(key: key.name, id: u.grant, wasPending: false) } } label: {
                        Label("Lock", systemImage: "lock.fill").frame(width: KeyRow.actionWidth - 24)
                    }
                    .tint(.orange)
                    .help("Ends this unlock: git in that app asks again")
                }
            }
            ForEach(key.allWaiting) { w in
                HStack(spacing: 8) {
                    Image(systemName: "lock.badge.clock").foregroundStyle(.blue).frame(width: 18)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(Words.waiting).fontWeight(.medium)
                        Text("asked by \(programParts(w.who).name)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    Button("Withdraw") { Task { await store.lock(key: key.name, id: w.id, wasPending: true) } }
                }
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(key.isUnlocked ? Color.orange.opacity(0.45) : Color(nsColor: .separatorColor).opacity(0.6)))
        .disabled(store.busy.contains(key.name))
    }

    // "github.com · account ibaranov91 · key github"
    private var subtitle: String {
        var parts: [String] = []
        if let h = host, gitSiteName(h.address) != h.address { parts.append(serverAddress(h.address, h.port)) }
        if let a = account { parts.append("account \(a)") }
        parts.append("key \(key.name)")
        return parts.joined(separator: " · ")
    }

    private var lockedText: String {
        switch key.status {
        case "missing": return "Not made yet. Details makes it."
        case "unconfirmed": return "Not confirmed yet: confirm it with your passkey."
        case "mismatch": return "This Mac's key is not the one the broker has. Details says what to do."
        default: return "Locked. git asks you when an app next needs it."
        }
    }
}
