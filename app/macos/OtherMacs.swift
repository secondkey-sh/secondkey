// Another Mac that this Mac's Touch ID approves for: its page, and its part of the map.
//
// What is shown of the other Mac's keys is what its broker tells this Mac's local agent, which
// checks the names and takes nothing else from it. Nothing here unlocks or locks: this Mac
// answers a request a program on the other Mac made, and that is all its Touch ID signs.

import SwiftUI

// A key's state on another Mac, in words.
@MainActor
func macKeyState(_ k: AgentMacKey, _ store: Store) -> String {
    guard k.isUnlocked else { return k.ready == true ? "Locked" : "Locked · your phone approves its next unlock" }
    var s = "Unlocked · \(formatLeft(store.secondsLeft(k))) left"
    let programs = k.programs ?? []
    if programs.count > 1 { s += " · \(programs.count) programs" } else if let p = programs.first { s += " · \(p)" }
    return s
}

func macKeyServers(_ k: AgentMacKey) -> String {
    if k.isGit { return k.servers.joined(separator: ", ") }
    if k.isSign { return "Signs files" }
    return k.servers.count == 1 ? k.servers[0] : "\(k.servers.count) servers"
}

struct OtherMacPane: View {
    @EnvironmentObject var store: Store
    let mac: AgentMac

    private var waiting: [AgentOther] { store.others.filter { $0.mac == mac.name } }
    private var keys: [AgentMacKey] {
        (mac.keys ?? []).sorted { ($0.isUnlocked ? 0 : 1, $0.name) < ($1.isUnlocked ? 0 : 1, $1.name) }
    }
    private var approved: [AgentApproved] { store.approved.filter { $0.mac == mac.name } }
    private var code: String { store.touchID?.code ?? "" }
    @StateObject private var adding = AddElsewhereChoice()

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            PageHeader(title: mac.shown, about: about) {
                // A key there is made by that Mac, over your own ssh (AddElsewhere.swift); this
                // page itself still neither locks nor unlocks.
                Menu {
                    ForEach(AddElsewhere.allCases) { k in Button(k.menuTitle) { adding.kind = k } }
                } label: { Label("Add a key there", systemImage: "plus") }
                .fixedSize()
                if mac.site != nil {
                    Button { store.openSite(of: mac) } label: { Label("Its approval pages", systemImage: "arrow.up.right.square") }
                }
            }
            if !mac.allowed {
                Callout(systemImage: "hourglass", tint: .orange,
                        text: "One more step. On your phone, open that Mac's approval pages, Passkeys, and allow "
                            + "\"\(mac.agent ?? "this Mac")\" if it shows the code \(code).")
            } else if !mac.reached {
                Callout(systemImage: "exclamationmark.triangle.fill", tint: .orange,
                        text: "Its broker does not answer. Nothing can be approved from here until it does.")
            } else if !keys.isEmpty && !keys.contains(where: { $0.online == true }) {
                Callout(systemImage: "moon.zzz", tint: .secondary,
                        text: "\(mac.shown) is not asking its broker now: it may be asleep or off.")
            }

            if !waiting.isEmpty {
                Panel(title: waiting.count == 1 ? "Waiting for an approval" : "\(waiting.count) wait for an approval") {
                    ForEach(Array(waiting.enumerated()), id: \.element.id) { i, r in
                        if i > 0 { Divider() }
                        OtherRequestRow(request: r)
                    }
                }
            }

            if mac.allowed && mac.reached {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Its keys").font(.headline)
                    if keys.isEmpty {
                        Text("Its broker tells this Mac of no key. If that Mac has keys, update SecondKey there.")
                            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    } else {
                        RowList {
                            ForEach(Array(keys.enumerated()), id: \.element.name) { i, k in
                                if i > 0 { Divider() }
                                OtherKeyRow(key: k)
                            }
                        }
                        Text("As that Mac's broker says. To unlock a key with no request waiting, or to lock one, use its approval pages with your passkey.")
                            .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            if !approved.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Approved from this Mac").font(.headline)
                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(approved, id: \.self) { a in
                            HStack(spacing: 6) {
                                Text(a.key).fontWeight(.medium)
                                Text(approvedText(a)).foregroundStyle(.secondary)
                                Spacer()
                                Text(Date(timeIntervalSince1970: TimeInterval(a.at)), format: .dateTime.weekday(.abbreviated).hour().minute())
                                    .foregroundStyle(.secondary).monospacedDigit()
                            }
                            .font(.callout).lineLimit(1)
                        }
                    }
                    Text("Since this Mac's agent last started. The full record is under Activity on that Mac's approval pages.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .sheet(item: $adding.kind) { AddElsewhereSheet(mac: mac, kind: $0) }
    }

    private var about: String {
        // The name it calls itself is its broker's word; the one it was paired as is this Mac's.
        let paired = mac.pairedAs.map { "Paired as \($0); \(mac.shown) is what it calls itself. " } ?? ""
        guard mac.allowed else { return paired + "This Mac's Touch ID is offered to it and approves nothing there yet." }
        return paired + "This Mac approves its unlocks with Touch ID" + (code.isEmpty ? "." : ", code \(code.replacingOccurrences(of: "-", with: "\u{2011}")).") // kept on one line
            + " A request there opens a window here while this app runs."
    }

    private func approvedText(_ a: AgentApproved) -> String {
        var s = ""
        if let p = a.program, !p.isEmpty { s += "for \(p)" }
        if let d = a.seconds, d > 0 { s += (s.isEmpty ? "" : ", ") + formatDuration(Int(d)) }
        return s
    }
}

// One waiting request of another Mac: what it asks for, and the Touch ID button.
struct OtherRequestRow: View {
    @EnvironmentObject var store: Store
    let request: AgentOther

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: "lock.badge.clock").font(.title3).foregroundStyle(.blue).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(request.key).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                Text(asks).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                if let r = request.reason, !r.isEmpty {
                    Text("The agent says: \(r)").font(.caption).foregroundStyle(.secondary).lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !request.ready {
                    Text("Waits for your phone: this Mac can approve this key after its next unlock.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 8)
            if request.ready && store.touchID?.forOthers == true {
                Button { Task { await store.openTouchID(key: request.key, id: request.id) } } label: {
                    Label("Approve with Touch ID", systemImage: "touchid")
                }
                .buttonStyle(.borderedProminent)
                .help("Opens the window that shows the request in full and asks for your finger")
            }
        }
    }

    private var asks: String {
        var parts: [String] = []
        let who = (request.program ?? "").isEmpty ? "A program" : request.program!
        if let s = request.seconds, s > 0 { parts.append("\(who) asks for \(formatDuration(Int(s)))") } else { parts.append("\(who) asks") }
        if request.anyProgram == true { parts.append("for any program") }
        if request.users == Sign.user, let k = store.macs.first(where: { $0.name == request.mac })?.keys?.first(where: { $0.name == request.key }), k.isSign {
            // That Mac's broker says the key signs files. What is signed is in the window, from the signed text.
            parts.append("to sign files")
        } else if let n = request.servers, n > 0 {
            let users = (request.users ?? "").isEmpty ? "" : " as \(request.users!)"
            parts.append((n == 1 ? "1 server" : "\(n) servers") + users)
        }
        return parts.joined(separator: " · ")
    }
}

// One key of another Mac, in the columns of the Keys page: the key and its state, what it opens.
struct OtherKeyRow: View {
    @EnvironmentObject var store: Store
    let key: AgentMacKey

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: key.isUnlocked ? "lock.open.fill" : "lock.fill")
                .foregroundStyle(key.isUnlocked ? Color.orange : Color.secondary).font(.title3).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(key.name).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                Text(macKeyState(key, store)).font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1).truncationMode(.tail)
                if let by {
                    Text(by).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            VStack(alignment: .leading, spacing: 2) {
                Text(opens).lineLimit(1).truncationMode(.tail)
                Text("as " + (key.isSign ? key.signNamespaces : key.users ?? []).joined(separator: ", ")).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
            }
            .font(.callout)
            .frame(width: KeyRow.opensWidth, alignment: .leading)
            .help(key.servers.joined(separator: ", "))
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
    }

    private var by: String? {
        guard key.isUnlocked else { return nil }
        if key.byHere == true { return "Approved here with Touch ID" }
        guard let b = key.by, !b.isEmpty else { return nil }
        return "Approved by \(b)"
    }

    private var opens: String {
        if key.isSign { return "Signs files" }
        if key.isUnlocked, let only = key.limited, !only.isEmpty {
            return "\(only.count) of " + macKeyServers(key)
        }
        return macKeyServers(key)
    }
}

// One other Mac on the map: this Mac's Touch ID, that Mac, its keys and what each opens. A key
// with many servers gets one box for them all.
struct OtherMacMap: View {
    @EnvironmentObject var store: Store
    let mac: AgentMac
    let avail: CGFloat

    private let row: CGFloat = 46
    private let boxH: CGFloat = 76

    private struct Node: Identifiable {
        let id: String
        let key: AgentMacKey
        let text: String
        var at: CGPoint = .zero
    }

    var body: some View {
        // Four columns need more room than the window's default gives; the map is scaled to fit.
        let natural = max(avail, 900)
        let scale = min(1, avail / natural)
        let pad: CGFloat = 24
        let boxW: CGFloat = 160, keyW: CGFloat = 200, serverW: CGFloat = 160
        let keys = (mac.keys ?? [])
        let waiting = store.others.filter { $0.mac == mac.name }

        // What each key opens: its servers by name, or one box when they are many.
        var nodes: [Node] = keys.flatMap { k -> [Node] in
            k.servers.count > 3
                ? [Node(id: k.name + " all", key: k, text: "\(k.servers.count) servers")]
                : k.servers.map { Node(id: k.name + " " + $0, key: k, text: $0) }
        }
        let rows = max(nodes.count, keys.count, 1)
        let height = max(CGFloat(rows) * row, boxH) + pad * 2
        let hereX = pad + boxW / 2
        let serverX = natural - pad - serverW / 2
        let thereX = hereX + boxW / 2 + 56 + boxW / 2
        let keyX = (thereX + boxW / 2 + serverX - serverW / 2) / 2
        let mid = height / 2
        let nodeTop = (height - CGFloat(nodes.count) * row) / 2 + row / 2
        let _ = nodes.indices.forEach { nodes[$0].at = CGPoint(x: serverX, y: nodeTop + CGFloat($0) * row) }
        // A key sits level with the middle of what it opens.
        let keyAt: [String: CGPoint] = Dictionary(uniqueKeysWithValues: keys.map { k in
            let ys = nodes.filter { $0.key.name == k.name }.map(\.at.y)
            return (k.name, CGPoint(x: keyX, y: ys.isEmpty ? mid : (ys.min()! + ys.max()!) / 2))
        })

        var edges: [Edge] = [Edge(from: CGPoint(x: hereX + boxW / 2, y: mid), to: CGPoint(x: thereX - boxW / 2, y: mid),
                                  state: !mac.allowed ? .inactive : !mac.reached ? .broken : waiting.isEmpty ? .locked : .waiting)]
        let _ = keys.forEach { k in
            guard let at = keyAt[k.name] else { return }
            let state: Edge.State = k.isUnlocked ? .open : waiting.contains { $0.key == k.name } ? .waiting : .locked
            edges.append(Edge(from: CGPoint(x: thereX + boxW / 2, y: mid), to: CGPoint(x: keyX - keyW / 2, y: at.y), state: state))
            for n in nodes where n.key.name == k.name {
                let open = k.isUnlocked && ((k.limited ?? []).isEmpty || (k.limited ?? []).contains(n.text) || k.servers.count > 3)
                edges.append(Edge(from: CGPoint(x: keyX + keyW / 2, y: at.y), to: CGPoint(x: serverX - serverW / 2, y: n.at.y),
                                  state: open ? .open : .locked))
            }
        }
        let drawn = edges.sorted { $0.state.rawValue < $1.state.rawValue }

        VStack(alignment: .leading, spacing: 6) {
            Text(mac.shown).font(.headline)
            Text("This Mac's Touch ID approves its unlocks. Its keys and servers are as its broker says.")
                .font(.caption).foregroundStyle(.secondary)
            ZStack(alignment: .topLeading) {
                DotGrid()
                Edges(edges: drawn)
                MapBox(spacing: 3) {
                    Label("This Mac", systemImage: "touchid").fontWeight(.medium)
                    Text("approves with Touch ID").font(.caption).foregroundStyle(.secondary)
                    if let c = store.touchID?.code {
                        Text(c).font(.system(.caption2, design: .monospaced)).foregroundStyle(.secondary)
                    }
                }
                .frame(width: boxW, height: boxH).position(x: hereX, y: mid)
                MapBox(spacing: 3, border: mac.reached ? Color(nsColor: .separatorColor) : .red) {
                    Label(mac.shown, systemImage: "desktopcomputer").fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                    Text(state).font(.caption).foregroundStyle(.secondary).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                }
                .frame(width: boxW, height: boxH).position(x: thereX, y: mid)
                .contentShape(Rectangle())
                .onTapGesture { store.selection = Pane.otherMac(mac.name) }
                .help("\(mac.shown): open its page")
                ForEach(keys) { k in
                    MacKeyPill(key: k, waits: waiting.contains { $0.key == k.name })
                        .frame(width: keyW).position(keyAt[k.name] ?? .zero)
                        .onTapGesture { store.selection = Pane.otherMac(mac.name) }
                }
                ForEach(nodes) { n in
                    HStack(spacing: 8) {
                        Image(systemName: n.key.isGit ? "arrow.triangle.branch" : n.key.isSign ? "signature" : placeIcon(n.text))
                            .foregroundStyle(n.key.isUnlocked ? .orange : .secondary)
                        // What a key signs files as is shown as that, not as a server's name.
                        Text(n.key.isSign && !Sign.namespace(n.text).isEmpty ? "as " + Sign.namespace(n.text) : n.text)
                            .font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 10).padding(.vertical, 7)
                    .background(.background, in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator))
                    .frame(width: serverW).position(n.at)
                    .help(n.key.servers.joined(separator: ", "))
                }
            }
            .frame(width: natural, height: height)
            .scaleEffect(scale, anchor: .topLeading)
            .frame(width: avail, height: height * scale, alignment: .topLeading)
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.separator.opacity(0.6)))
        }
        .padding(.top, 6)
    }

    private var state: String {
        if !mac.allowed { return "no passkey there allowed this Mac yet" }
        if !mac.reached { return "its broker does not answer" }
        let n = store.others.filter { $0.mac == mac.name }.count
        if n > 0 { return n == 1 ? "1 request waits" : "\(n) requests wait" }
        let open = (mac.keys ?? []).filter(\.isUnlocked).count
        return open == 0 ? "nothing unlocked" : open == 1 ? "1 key unlocked" : "\(open) keys unlocked"
    }
}

// A key of another Mac on the map.
struct MacKeyPill: View {
    @EnvironmentObject var store: Store
    let key: AgentMacKey
    let waits: Bool

    var body: some View {
        HStack(spacing: 6) {
            Circle().fill(key.isUnlocked ? Color.orange : waits ? Color.blue : Color.secondary).frame(width: 7, height: 7)
            VStack(alignment: .leading, spacing: 0) {
                Text(key.name).font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
                Text(text).font(.caption2).foregroundStyle(.secondary).monospacedDigit().lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 9)
        .frame(height: 34)
        .background(.background, in: Capsule())
        .overlay(Capsule().strokeBorder(key.isUnlocked ? Color.orange : Color(nsColor: .separatorColor), lineWidth: key.isUnlocked ? 1.5 : 1))
        .contentShape(Capsule())
        .help("\(key.name): open the Mac's page")
    }

    private var text: String {
        if key.isUnlocked { return "Unlocked · \(formatLeft(store.secondsLeft(key))) left" }
        return waits ? "Waiting for an approval" : "Locked"
    }
}
