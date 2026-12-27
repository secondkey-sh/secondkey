// The Activity page: what this Mac asked for and how each request ended, newest first. The
// app asks the local agent (op "activity"), which asks the approval service as itself and
// hands on only this Mac's own requests, each name checked (internal/client/activity.go).
//
// It is read and shown. Nothing here approves, locks, unlocks or changes anything, and no
// button for that belongs on this page. It is the approval service's record: one that was
// taken over could show a wrong history here, as it could on the approval site.

import SwiftUI

// What a story says, in words. Kept apart from the views so the tests can hold each line.
enum ActivityWords {
    // How a request stands: one or two words, and a symbol that says the same without colour.
    struct Outcome: Equatable {
        let word: String
        let symbol: String
        let tint: Color
    }

    static func outcome(_ st: ActivityStory) -> Outcome {
        // Approved, and then this Mac would not unlock: said first, whatever ended it after.
        if st.refused != nil { return Outcome(word: "Not unlocked", symbol: "exclamationmark.triangle.fill", tint: .orange) }
        switch st.status {
        case "pending": return Outcome(word: "Waiting", symbol: "clock", tint: .blue)
        case "live": return Outcome(word: st.key == nil ? "Active" : "Unlocked", symbol: "lock.open.fill", tint: .orange)
        case "ended": return Outcome(word: "Ended", symbol: "lock.fill", tint: .secondary)
        case "released": return Outcome(word: "Locked", symbol: "lock.fill", tint: .secondary)
        case "revoked": return Outcome(word: "Locked early", symbol: "lock.fill", tint: .secondary)
        case "denied": return Outcome(word: "Denied", symbol: "xmark.circle.fill", tint: .red)
        case "expired": return Outcome(word: "Not answered", symbol: "clock.badge.xmark", tint: .secondary)
        case "cancelled": return Outcome(word: "Withdrawn", symbol: "arrow.uturn.backward.circle", tint: .secondary)
        case "refused": return Outcome(word: "Refused", symbol: "nosign", tint: .red)
        default: return Outcome(word: "Unknown", symbol: "questionmark.circle", tint: .secondary)
        }
    }

    // The cloud a request was for, by the rule of internal/wire/cloud.go; nil for any other.
    private static func cloud(_ st: ActivityStory) -> CloudKind? {
        CloudKind.of(users: [st.user ?? ""], servers: st.hosts)
    }

    private static func isSign(_ st: ActivityStory) -> Bool { st.user == Sign.user && Sign.places(st.hosts) }

    private static func count(_ n: Int, _ one: String, _ many: String) -> String { n == 1 ? "1 \(one)" : "\(n) \(many)" }

    // Up to three names, or how many; with fewer approved than asked, those approved, of how many.
    static func servers(_ hosts: [String], limited: [String]?) -> String {
        func names(_ list: [String]) -> String { list.count > 3 ? count(list.count, "server", "servers") : list.joined(separator: ", ") }
        if hosts.isEmpty { return "no server" }
        if let l = limited, !l.isEmpty { return names(l) + " of " + count(hosts.count, "server", "servers") }
        return names(hosts)
    }

    // The users of a key as they are written (root,deploy or root@web1,deploy@web2), for a person.
    static func users(_ text: String?) -> String {
        guard let t = text, !t.isEmpty else { return "" }
        let names = t.split(separator: ",").map { String($0.split(separator: "@").first ?? "") }.filter { !$0.isEmpty }
        var seen = Set<String>()
        return names.filter { seen.insert($0).inserted }.joined(separator: ", ")
    }

    // What the request was for: servers and users, an account at a cloud, or the names files are signed as.
    static func what(_ st: ActivityStory) -> String {
        if isSign(st) {
            let from = (st.limited ?? []).isEmpty ? st.hosts : st.limited!
            return "Signing files as " + from.map(Sign.namespace).joined(separator: ", ")
        }
        if let c = cloud(st) { return c.words(st.hosts) }
        // A request the settings refused may name no server that exists.
        if st.key != nil && st.hosts.isEmpty { return "" }
        let u = users(st.user)
        let where_ = servers(st.hosts, limited: st.limited)
        if st.key == nil {
            // A certificate request: the mode, the user, the servers.
            return [st.mode ?? "", u.isEmpty ? "" : "as \(u)", "on \(where_)"].filter { !$0.isEmpty }.joined(separator: " ")
        }
        return u.isEmpty ? where_ : "\(where_) as \(u)"
    }

    // Who asked: the program, every program, or the approval site.
    static func asker(_ st: ActivityStory) -> String? {
        if st.opened == true { return "Started on the approval site" }
        if st.scope == "any" { return "For any program" }
        if let p = st.program, !p.isEmpty { return p }
        return nil
    }

    // Who decided, and with what. A passkey is named by its person; Touch ID and Face ID by
    // the device.
    static func approver(_ st: ActivityStory) -> String? {
        guard let a = st.approver, !a.isEmpty else { return nil }
        if a == "Touch ID" { return "Touch ID on this Mac" }
        if a.hasPrefix("Touch ID on ") || a.hasPrefix("Face ID on ") { return a }
        return st.passkey == true ? "\(a) with a passkey" : a
    }

    // How it was decided, for how long, how it ended and what was done under it.
    static func detail(_ st: ActivityStory) -> String {
        var parts: [String] = []
        let lasted = (st.granted ?? 0) > 0 ? " for \(formatDuration(Int(st.granted!)))" : ""
        func by(_ word: String) -> String { approver(st).map { "\(word) by \($0)" } ?? word }
        switch st.status {
        case "pending": parts.append("Waiting for approval")
        case "denied": parts.append(by("Denied"))
        case "expired": parts.append("Not answered in time")
        case "cancelled": parts.append("Withdrawn before it was answered")
        case "refused": parts.append((st.why ?? "").isEmpty ? "Refused by the settings" : "Refused: \(st.why!)")
        case "live": parts.append(by("Approved") + lasted)
        case "ended": parts += [by("Approved") + lasted, "ended on time"]
        case "released": parts += [by("Approved") + lasted, "locked at this Mac"]
        case "revoked": parts += [by("Approved") + lasted, lockedEarly(st)]
        default: break
        }
        if let n = st.signatures, n > 0 {
            parts.append(isSign(st) ? count(n, "file signed", "files signed")
                         : cloud(st).map { $0.counted + " " + count(n, "time", "times") }
                         ?? count(n, "login", "logins"))
        }
        if let n = st.certificates, n > 0 { parts.append(count(n, "certificate", "certificates")) }
        return parts.joined(separator: " · ")
    }

    // Who ended an unlock before its time. The record names a person, or says in a sentence
    // what happened; where this Mac would not unlock, the reason is shown below instead.
    static func lockedEarly(_ st: ActivityStory) -> String {
        guard let by = st.endedBy, !by.isEmpty, st.refused == nil else { return "locked early" }
        if by == "agent" { return "locked at this Mac" }
        if !by.contains(" ") { return "locked early by \(by)" }
        return "locked early: " + by.replacingOccurrences(of: "the broker", with: "the approval service")
    }

    // Why this Mac did not unlock, from the code it gave. Fixed words: nothing that was sent
    // with the code is shown for it.
    static func refused(_ code: String) -> String {
        switch code {
        case "no-list": return "This Mac has no list of approvers yet."
        case "no-proof": return "No signature came with the approval."
        case "unknown": return "The approval was signed by a passkey this Mac does not accept."
        case "signature": return "The signature on the approval was not valid."
        case "other": return "The signature was for a different request, key or Mac."
        case "more": return "The approval was for longer, or for more servers, than was requested."
        case "stale": return "The unlock was started too long before, or this Mac's clock is wrong."
        case "recipient": return "The password was not sent for this request."
        case "memory": return "This Mac could not protect the password in memory."
        case "password": return "The password that arrived did not open the key."
        default: return "The reason is not known to this version."
        }
    }

    static func fullDate(_ unix: Int64) -> String {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(unix)))
    }

    static let footer = "Requests from this Mac only, as the approval service recorded them. "
        + "Requests from other Macs, and older ones, are on the approval site."
    static let about = "What this Mac requested, who approved it, and how each request ended."
}

struct ActivityPane: View {
    @EnvironmentObject var store: Store

    // The keys to pick from: those the history names, and this Mac's own.
    private var keys: [String] {
        Array(Set((store.activity?.keys ?? []) + store.keys.map(\.name) + (store.activityKey.isEmpty ? [] : [store.activityKey]))).sorted()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            PageHeader(title: "Activity", about: ActivityWords.about) {
                if store.activityLoading { ProgressView().controlSize(.small) }
                Button { Task { await store.readActivity() } } label: { Label("Refresh", systemImage: "arrow.clockwise") }
                    .disabled(store.activityLoading)
                if store.site != nil {
                    Button { store.openActivityPage() } label: { Label("Open on Approval Site", systemImage: "arrow.up.right.square") }
                        .help("Every Mac's requests, and older ones")
                }
            }
            HStack(spacing: 8) {
                Text("Key").foregroundStyle(.secondary)
                Picker("Key", selection: Binding(get: { store.activityKey }, set: { store.activityKey = $0; Task { await store.readActivity() } })) {
                    Text("All keys").tag("")
                    ForEach(keys, id: \.self) { Text($0).tag($0) }
                }
                .labelsHidden().fixedSize()
                Spacer()
            }
            if let e = store.activityError {
                Callout(systemImage: "exclamationmark.triangle.fill", tint: .orange, text: "Activity could not be read. \(e)")
            }
            if let a = store.activity {
                if a.stories.isEmpty {
                    Text(store.activityKey.isEmpty ? "No requests from this Mac yet." : "No requests for \(store.activityKey) yet.")
                        .foregroundStyle(.secondary).padding(.leading, Look.inset)
                } else {
                    VStack(alignment: .leading, spacing: 8) {
                        RowList {
                            ForEach(Array(a.stories.enumerated()), id: \.offset) { i, st in
                                if i > 0 { Divider().padding(.leading, Look.inset + 40) }
                                ActivityRow(story: st)
                            }
                        }
                        Footnote((a.more == true ? "Older requests are not shown here. " : "") + ActivityWords.footer)
                    }
                }
            } else if store.activityError == nil {
                Text("Reading…").foregroundStyle(.secondary).padding(.leading, Look.inset)
            }
        }
        .task { await store.readActivity() }
    }
}

// One request: what it was for and how it stands on the first line, who asked and who decided
// below it, then what the program said it was for.
struct ActivityRow: View {
    @EnvironmentObject var store: Store
    let story: ActivityStory

    var body: some View {
        let o = ActivityWords.outcome(story)
        HStack(alignment: .top, spacing: 10) {
            IconTile(systemName: o.symbol, tint: o.tint)
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    if let k = story.key, !k.isEmpty {
                        // A key this Mac still has leads to its page.
                        if store.keys.contains(where: { $0.name == k }) {
                            Button { store.selection = k } label: { Text(k).fontWeight(.semibold) }.buttonStyle(.plain)
                                .help("Open \(k)")
                        } else {
                            Text(k).fontWeight(.semibold)
                        }
                    }
                    Text(ActivityWords.what(story)).foregroundStyle(story.key == nil ? .primary : .secondary)
                        .lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 8)
                    Pill(o.word, tint: o.tint)
                    Text(agoText(story.time)).font(.caption).foregroundStyle(.secondary).monospacedDigit()
                        .frame(minWidth: 62, alignment: .trailing)
                        .help(ActivityWords.fullDate(story.time))
                }
                Text([ActivityWords.asker(story), ActivityWords.detail(story)].compactMap { $0 }.joined(separator: " · "))
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if let code = story.refused {
                    Text(ActivityWords.refused(code)).font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                }
                if let c = story.command, !c.isEmpty {
                    Text(c).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).lineLimit(2).textSelection(.enabled)
                }
                if let r = story.reason, !r.isEmpty {
                    // The program's own words, shown as its claim.
                    Text("Reason given: \(r)").font(.caption).foregroundStyle(.secondary).lineLimit(2).help(r)
                }
            }
        }
        .padding(.horizontal, Look.inset).padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
