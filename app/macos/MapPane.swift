// A map of this Mac's keys: the phone with the passkey, the broker, the Mac and the passkeys it
// accepts, each key and whether it is unlocked, and the servers each key opens. It also says
// where the two halves of each key's password are. Lines that can be used right now move.

import SwiftUI

struct MapPane: View {
    @EnvironmentObject var store: Store
    @StateObject private var width = MapWidth()
    @StateObject private var fold = MapFold()

    private let keyRow: CGFloat = 46
    private let serverRow: CGFloat = 58

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            PageHeader(title: "Map", about: "Click a key or a server to connect.")
            Legend(halves: store.keys.contains { $0.otherHalf != .unknown })
            // Measures the width the map has, without taking any height.
            Color.clear.frame(maxWidth: .infinity).frame(height: 0)
                .background(GeometryReader { g in
                    Color.clear
                        .onAppear { width.value = g.size.width }
                        .onChange(of: g.size.width) { _, w in width.value = w }
                })
            if store.keys.isEmpty {
                Text(store.macs.isEmpty ? "This Mac has no keys." : "This Mac has no keys of its own.").foregroundStyle(.secondary)
            } else {
                // The map is laid out at no less than a usable width and scaled down to fit a
                // narrower window, so all of it shows.
                let avail = max(width.value, 300)
                let natural = max(avail, 760)
                let scale = min(1, avail / natural)
                let inner = natural - 48 - 2 * 50
                let macW = min(220, inner * 0.3), keyW = min(260, inner * 0.37), serverW = min(250, inner * 0.33)
                let layout = Layout(store: store, width: natural, macW: macW, keyW: keyW,
                                    serverW: serverW, keyRow: keyRow, serverRow: serverRow, expanded: fold.keys)
                MapCanvas(layout: layout, macW: macW, keyW: keyW, serverW: serverW, fold: fold)
                    .scaleEffect(scale, anchor: .topLeading)
                    .frame(width: avail, height: layout.height * scale, alignment: .topLeading)
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.separator.opacity(0.6)))
            }
            // The Macs this one approves for, each as its broker tells it.
            ForEach(store.macs) { m in
                OtherMacMap(mac: m, avail: max(width.value, 300))
            }
        }
    }
}

final class MapWidth: ObservableObject {
    @Published var value: CGFloat = 760
}

// The keys whose servers the map shows one by one. A key with many servers shows them as one
// box until it is clicked: sixty lines from one key are a smear, not a picture.
final class MapFold: ObservableObject {
    @Published var keys: Set<String> = []
    func toggle(_ key: String) {
        if keys.contains(key) { keys.remove(key) } else { keys.insert(key) }
    }
}

// The servers of one key that the map shows as one box.
struct MapServerGroup {
    let key: String
    let count: Int
    let expanded: Bool
    let point: CGPoint
}

struct MapCanvas: View {
    @EnvironmentObject var store: Store
    let layout: Layout
    let macW: CGFloat, keyW: CGFloat, serverW: CGFloat
    @ObservedObject var fold: MapFold

    var body: some View {
        ZStack(alignment: .topLeading) {
            // The lines say nothing a box does not: each box reads its own state aloud.
            DotGrid().accessibilityHidden(true)
            Edges(edges: layout.edges).accessibilityHidden(true)
            PhoneNode(passkeys: store.accepts, halves: layout.halves.phone)
                .frame(width: macW, height: layout.phoneH)
                .position(layout.phone)
            BrokerNode(halves: layout.halves.broker)
                .frame(width: macW, height: layout.brokerH)
                .position(layout.broker)
            MacNode(passkeys: store.accepts, name: store.agentName ?? "this Mac", halves: layout.halves.mac)
                .frame(width: macW, height: layout.macH)
                .position(layout.mac)
            ForEach(Array(store.keys.enumerated()), id: \.element.name) { i, k in
                MapKey(key: k, width: keyW)
                    .position(layout.keys[i])
            }
            ForEach(Array(layout.servers.enumerated()), id: \.element.name) { i, s in
                MapServer(server: s, keys: layout.keysOf[s.name] ?? [], width: serverW)
                    .position(layout.serverPoints[i])
            }
            ForEach(layout.groups, id: \.key) { g in
                MapServerGroupNode(group: g)
                    .frame(width: serverW)
                    .contentShape(Rectangle())
                    .onTapGesture { fold.toggle(g.key) }
                    .accessibilityAddTraits(.isButton)
                    .position(g.point)
            }
        }
        .frame(width: layout.width, height: layout.height)
    }
}

// Where everything goes: the phone, the broker and the Mac on the left, keys in the middle,
// servers on the right, each column centred on the tallest.
@MainActor
struct Layout {
    let width: CGFloat
    let height: CGFloat
    let mac: CGPoint
    let keys: [CGPoint]
    let servers: [HostAddr]
    let serverPoints: [CGPoint]
    let groups: [MapServerGroup]
    let keysOf: [String: [AgentKey]]
    let macRight: CGFloat
    let broker: CGPoint
    let brokerH: CGFloat
    let macH: CGFloat
    let phone: CGPoint
    let phoneH: CGFloat
    let halves: Halves
    let keyLeft: CGFloat
    let keyRight: CGFloat
    let serverLeft: CGFloat
    let edges: [Edge]

    // A key with more servers than this, that no other key opens and nothing uses now, shows
    // them as one box.
    static let fold = 5

    init(store: Store, width: CGFloat, macW: CGFloat, keyW: CGFloat, serverW: CGFloat, keyRow: CGFloat, serverRow: CGFloat,
         expanded: Set<String> = []) {
        var keysOf: [String: [AgentKey]] = [:]
        for k in store.keys {
            for h in k.hosts ?? [] { keysOf[h.name, default: []].append(k) }
        }
        // The right column, top to bottom: a server, or the box that stands for a key's many.
        enum Row { case server(HostAddr), group(key: String, count: Int, expanded: Bool) }
        var rows: [Row] = []
        var seen = Set<String>()
        // The servers the map does not show one by one, and the key whose box stands for them.
        var foldedInto: [String: String] = [:]
        for k in store.keys {
            let hosts = k.hosts ?? []
            // Only what is the same for all of them folds: one key's, locked, waited for by nobody.
            let quiet = hosts.filter { h in
                keysOf[h.name]?.count == 1 && [.locked, .inactive].contains(Edge.State.of(k, server: h.name))
            }
            let folds = quiet.count > Self.fold
            let open = expanded.contains(k.name)
            for h in hosts where !(folds && quiet.contains(h)) {
                if seen.insert(h.name).inserted { rows.append(.server(h)) }
            }
            if folds {
                rows.append(.group(key: k.name, count: quiet.count, expanded: open))
                for h in quiet {
                    if open {
                        if seen.insert(h.name).inserted { rows.append(.server(h)) }
                    } else {
                        foldedInto[h.name] = k.name
                    }
                }
            }
        }
        // The boxes are as tall as what they say: a header, a row for each passkey, and the
        // line about the halves where there is one.
        let halves = Halves(store: store)
        let passkeys = CGFloat(max(store.accepts.count, 1)) * 36
        let textW = macW - 20 - 18
        let phoneH = 56 + passkeys + (halves.phone.map { 17 + HalfLine.height($0, width: textW) } ?? 0)
        let brokerH = 100 + (halves.broker.map { 13 + HalfLine.height($0, width: textW) } ?? 0)
        let macH = 78 + passkeys + (halves.mac.map { 8 + HalfLine.height($0, width: textW) } ?? 0)
        let gap: CGFloat = 30
        let left = phoneH + gap + brokerH + gap + macH
        let pad: CGFloat = 24
        let height = max(CGFloat(store.keys.count) * keyRow, CGFloat(rows.count) * serverRow, left) + pad * 2
        self.macH = macH
        self.brokerH = brokerH
        self.phoneH = phoneH
        self.halves = halves
        self.width = width
        self.height = height
        self.keysOf = keysOf
        let macX = pad + macW / 2
        let serverX = width - pad - serverW / 2
        let keyX = (macX + macW / 2 + serverX - serverW / 2) / 2
        let leftTop = (height - left) / 2
        phone = CGPoint(x: macX, y: leftTop + phoneH / 2)
        broker = CGPoint(x: macX, y: leftTop + phoneH + gap + brokerH / 2)
        mac = CGPoint(x: macX, y: leftTop + phoneH + gap + brokerH + gap + macH / 2)
        let keyTop = (height - CGFloat(store.keys.count) * keyRow) / 2 + keyRow / 2
        keys = store.keys.indices.map { CGPoint(x: keyX, y: keyTop + CGFloat($0) * keyRow) }
        let serverTop = (height - CGFloat(rows.count) * serverRow) / 2 + serverRow / 2
        var servers: [HostAddr] = [], serverPoints: [CGPoint] = [], groups: [MapServerGroup] = []
        for (i, row) in rows.enumerated() {
            let at = CGPoint(x: serverX, y: serverTop + CGFloat(i) * serverRow)
            switch row {
            case .server(let h): servers.append(h); serverPoints.append(at)
            case .group(let key, let count, let open): groups.append(MapServerGroup(key: key, count: count, expanded: open, point: at))
            }
        }
        self.servers = servers
        self.serverPoints = serverPoints
        self.groups = groups
        macRight = macX + macW / 2
        keyLeft = keyX - keyW / 2
        keyRight = keyX + keyW / 2
        serverLeft = serverX - serverW / 2

        var edges: [Edge] = []
        // The phone approves on the broker's pages.
        edges.append(Edge(from: CGPoint(x: macX, y: phone.y + phoneH / 2), to: CGPoint(x: macX, y: broker.y - brokerH / 2),
                          state: .locked))
        // The broker sends this Mac its requests' approvals; red while it does not answer.
        edges.append(Edge(from: CGPoint(x: macX, y: broker.y + brokerH / 2), to: CGPoint(x: macX, y: mac.y - macH / 2),
                          state: Broker.answering(store) ? .locked : .broken))
        for (i, k) in store.keys.enumerated() {
            let state = Edge.State.of(k, server: nil)
            edges.append(Edge(from: CGPoint(x: macRight, y: mac.y), to: CGPoint(x: keyLeft, y: keys[i].y), state: state))
            for h in k.hosts ?? [] where foldedInto[h.name] == nil {
                guard let j = servers.firstIndex(where: { $0.name == h.name }) else { continue }
                edges.append(Edge(from: CGPoint(x: keyRight, y: keys[i].y), to: CGPoint(x: serverLeft, y: serverPoints[j].y),
                                  state: Edge.State.of(k, server: h.name)))
            }
            // One line to the box that stands for its folded servers, which are all locked.
            if let g = groups.first(where: { $0.key == k.name && !$0.expanded }) {
                edges.append(Edge(from: CGPoint(x: keyRight, y: keys[i].y), to: CGPoint(x: serverLeft, y: g.point.y),
                                  state: k.status == "ready" || k.status == nil ? .locked : .inactive))
            }
        }
        // Drawn last on top: the lines that matter now.
        self.edges = edges.sorted { $0.state.rawValue < $1.state.rawValue }
    }
}

struct Edge {
    enum State: Int {
        case inactive, broken, locked, waiting, open

        static func of(_ k: AgentKey, server: String?) -> State {
            if k.isUnlocked {
                if let s = server, !k.opens(s) { return .locked }
                return .open
            }
            if k.isPending { return .waiting }
            return k.status == "ready" || k.status == nil ? .locked : .inactive
        }

        // The legend's words, which a box reads aloud for its lines.
        var words: String {
            switch self {
            case .open: return "usable now"
            case .waiting: return "waiting for approval"
            case .locked: return "locked"
            case .inactive: return "not created or not confirmed"
            case .broken: return "approval service not responding"
            }
        }

        var color: Color {
            switch self {
            case .open: return .orange
            case .waiting: return .blue
            case .locked: return .secondary
            case .inactive: return .secondary.opacity(0.35)
            case .broken: return .red
            }
        }
    }

    let from: CGPoint
    let to: CGPoint
    let state: State

    var path: Path {
        var p = Path()
        p.move(to: from)
        let mid = (from.x + to.x) / 2
        p.addCurve(to: to, control1: CGPoint(x: mid, y: from.y), control2: CGPoint(x: mid, y: to.y))
        return p
    }
}

struct Edges: View {
    let edges: [Edge]
    @Environment(\.controlActiveState) private var window
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    // Whether the lines are drawn moving, thirty times a second: only while one is of a key
    // that is unlocked or waited for, and only in the window a person is at. A key can stay
    // unlocked for days, and a window left open on the map behind others, or on a Mac nobody
    // is at with another app in front, then draws its lines once and lets them rest. Not at
    // all with Reduce Motion on.
    static func moves(_ states: [Edge.State], windowIsKey: Bool, reduceMotion: Bool) -> Bool {
        windowIsKey && !reduceMotion && states.contains { $0 == .open || $0 == .waiting }
    }

    var body: some View {
        let moves = Self.moves(edges.map(\.state), windowIsKey: window == .key, reduceMotion: reduceMotion)
        TimelineView(.animation(minimumInterval: 1 / 30, paused: !moves)) { tl in
            let t = tl.date.timeIntervalSinceReferenceDate
            Canvas { ctx, _ in
                for e in edges {
                    let moving = e.state == .open || e.state == .waiting
                    let dash: [CGFloat] = e.state == .open ? [6, 5] : [3, 4]
                    // Within one length of the pattern: the same picture, where seconds since
                    // 2001 as the phase had the dasher walk billions of dashes for each line.
                    let phase = (t * (e.state == .open ? 22 : 10)).truncatingRemainder(dividingBy: Double(dash.reduce(0, +)))
                    let style = StrokeStyle(lineWidth: e.state == .open ? 2 : 1.3, lineCap: .round,
                                            dash: dash, dashPhase: moving ? CGFloat(-phase) : 0)
                    ctx.stroke(e.path, with: .color(e.state.color), style: style)
                }
            }
        }
    }
}

struct DotGrid: View {
    var body: some View {
        Canvas { ctx, size in
            let step: CGFloat = 18
            var y: CGFloat = step / 2
            while y < size.height {
                var x: CGFloat = step / 2
                while x < size.width {
                    ctx.fill(Path(ellipseIn: CGRect(x: x, y: y, width: 1.6, height: 1.6)), with: .color(.secondary.opacity(0.25)))
                    x += step
                }
                y += step
            }
        }
        .background(.background.secondary)
    }
}

// What each box on the left says about the two halves of the keys' passwords. A key's password
// is whole only in the local agent's memory, while the key is unlocked.
@MainActor
struct Halves {
    var mac: String?
    var broker: String?
    var phone: String?

    init(store: Store) {
        let keys = store.keys
        let here = keys.filter { $0.half ?? false }.count
        let made = keys.filter { !($0.publicKey ?? "").isEmpty }.count
        if here > 0 {
            mac = here == made ? "One half of each key's password" : "One half of the password of \(counted(here, "key"))"
        }
        let known = keys.filter { $0.otherHalf != .unknown }.count
        let signer = keys.filter { $0.kept == "signer" }.count
        let passkeys = keys.filter { $0.kept == "passkeys" }.count
        if signer > 0 && passkeys == 0 {
            broker = "The other half of " + (signer == known && known > 1 ? "each key's password" : "the password of \(counted(signer, "key"))")
        } else if signer > 0 {
            broker = "The other half of \(counted(signer, "key")). Of \(passkeys) more, only copies it cannot open"
        } else if passkeys > 0 {
            broker = "Only copies of the other halves that it cannot open"
        }
        if passkeys > 0 {
            let it = store.accepts.count > 1 ? "Only they open" : "Only it opens"
            phone = it + " the other half of " + (passkeys == known && known > 1 ? "each key's password" : "the password of \(counted(passkeys, "key"))")
        }
    }
}

func counted(_ n: Int, _ noun: String) -> String { n == 1 ? "1 \(noun)" : "\(n) \(noun)s" }

// Where the other half of a key's password is, as far as the broker has said.
enum OtherHalf {
    case signer, passkeys, wholeAtSigner, wholeWithPasskeys, unknown

    var symbol: String? {
        switch self {
        case .signer, .wholeAtSigner: return "building.columns"
        case .passkeys, .wholeWithPasskeys: return "iphone"
        case .unknown: return nil
        }
    }
}

extension AgentKey {
    var otherHalf: OtherHalf {
        switch (kept, split ?? false) {
        case ("signer", true): return .signer
        case ("signer", false): return .wholeAtSigner
        case ("passkeys", true): return .passkeys
        case ("passkeys", false): return .wholeWithPasskeys
        default: return .unknown
        }
    }

    // Where the key's password is, in a sentence or two; nil while the broker has not said.
    func passwordText(brokerHere: Bool) -> String? {
        let mac = "Its password is in two halves. This Mac keeps one"
        let whole = " The password is whole only in memory on this Mac, while the key is unlocked."
        switch otherHalf {
        case .signer:
            return mac + " and the approval service keeps the other"
                + (brokerHere ? ", also on this Mac under another account." : ", on another machine.") + whole
        case .passkeys:
            return mac + ". The other is kept only with the passkeys. The approval service holds copies it cannot open." + whole
        case .wholeAtSigner:
            return "Its password is still kept whole by the approval service. At the next unlock, this Mac splits it into two halves and keeps one."
        case .wholeWithPasskeys:
            return "Its password is still kept whole with the passkeys. At the next unlock, this Mac splits it into two halves and keeps one."
        case .unknown:
            return nil
        }
    }
}

// One line about halves in a box on the left.
struct HalfLine: View {
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: "circle.lefthalf.filled").font(.caption2).foregroundStyle(.secondary).frame(width: 12)
                .accessibilityHidden(true)
            Text(text).font(.caption2).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    // How tall the line is at a width, to size its box before it is drawn.
    static func height(_ text: String, width: CGFloat) -> CGFloat {
        let font = NSFont.preferredFont(forTextStyle: .caption2)
        let box = (text as NSString).boundingRect(with: CGSize(width: width, height: .greatestFiniteMagnitude),
                                                  options: [.usesLineFragmentOrigin, .usesFontLeading], attributes: [.font: font])
        return ceil(box.height) + 1
    }
}

// A box on the left of the map. It fills the height the layout gave it, so the lines end at it.
struct MapBox<Content: View>: View {
    var spacing: CGFloat = 8
    var border: Color = Color(nsColor: .separatorColor)
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: spacing) { content() }
            .padding(10)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(.background, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(border))
    }
}

struct PasskeyRows: View {
    let passkeys: [AcceptedPasskey]

    var body: some View {
        if passkeys.isEmpty {
            Label("no passkey", systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange)
        }
        ForEach(passkeys, id: \.self) { p in
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Image(systemName: "person.badge.key").foregroundStyle(.blue).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 0) {
                    Text(p.approver).font(.caption).lineLimit(1)
                    Text(p.code).font(.system(.caption2, design: .monospaced)).foregroundStyle(.secondary).fixedSize()
                }
            }
        }
    }
}

// Where the passkey is. The Mac does not see the phone: these are the passkeys on its own list,
// of which it holds the public halves only.
struct PhoneNode: View {
    let passkeys: [AcceptedPasskey]
    let halves: String?

    var body: some View {
        MapBox {
            HStack(spacing: 8) {
                Image(systemName: "iphone").font(.title3).foregroundStyle(.secondary).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(passkeys.count > 1 ? "Devices" : "Phone").fontWeight(.medium)
                    Text(passkeys.count > 1 ? "hold the passkeys" : "holds the passkey").font(.caption).foregroundStyle(.secondary)
                }
            }
            Divider()
            PasskeyRows(passkeys: passkeys)
            if let halves {
                Divider()
                HalfLine(text: halves)
            }
        }
        .help("The passkey stays on the device it was made on, protected by Face ID or Touch ID. "
            + "This Mac has only the public key, to check each approval")
        .accessibilityElement(children: .combine)
    }
}

struct MacNode: View {
    let passkeys: [AcceptedPasskey]
    let name: String
    let halves: String?

    var body: some View {
        MapBox {
            HStack(spacing: 8) {
                Image(systemName: "laptopcomputer").font(.title3).foregroundStyle(.secondary).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text("This Mac").fontWeight(.medium)
                    Text(name).font(.caption).foregroundStyle(.secondary)
                }
            }
            if let halves { HalfLine(text: halves) }
            Divider()
            Text("Accepts approvals from").font(.caption2).foregroundStyle(.secondary)
            PasskeyRows(passkeys: passkeys)
        }
        .help("The keys are in this Mac's Secure Enclave and work only with the whole password. "
            + "This Mac unlocks them only for an approval from a passkey on its own list")
        .accessibilityElement(children: .combine)
    }
}

struct KeyPill: View {
    let key: AgentKey
    let left: Int

    var body: some View {
        HStack(spacing: 0) {
            HStack(spacing: 6) {
                // The word under the name says the same as the dot's colour.
                Circle().fill(dot).frame(width: 7, height: 7)
                VStack(alignment: .leading, spacing: 0) {
                    Text(key.name).font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
                    Text(state).font(.caption2).foregroundStyle(.secondary).monospacedDigit()
                }
            }
            .padding(.horizontal, 9)
            Spacer(minLength: 0)
            if let symbol = key.otherHalf.symbol {
                Image(systemName: symbol).font(.caption2).foregroundStyle(.tertiary).padding(.trailing, 5)
            }
            Text((key.users ?? []).joined(separator: ","))
                .font(.system(.caption2, design: .monospaced)).foregroundStyle(.secondary)
                .lineLimit(1)
                .padding(.horizontal, 7).frame(maxHeight: .infinity)
                .overlay(alignment: .leading) { Rectangle().fill(.separator).frame(width: 1) }
        }
        .frame(height: 34)
        .background(.background, in: Capsule())
        .overlay(Capsule().strokeBorder(key.isUnlocked ? Color.orange : Color(nsColor: .separatorColor), lineWidth: key.isUnlocked ? 1.5 : 1))
        .contentShape(Capsule())
        .help("Open the page for \(key.name)")
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(spoken)
    }

    // The whole pill in words: the name, the state, who it logs in as, where the other half is.
    private var spoken: String {
        var out = ["Key \(key.name)", state]
        if let u = key.users, !u.isEmpty { out.append("user " + u.joined(separator: ", ")) }
        switch key.otherHalf {
        case .signer, .wholeAtSigner: out.append("other half of its password with the approval service")
        case .passkeys, .wholeWithPasskeys: out.append("other half of its password only with the passkeys")
        case .unknown: break
        }
        return out.joined(separator: ", ")
    }

    private var dot: Color {
        if key.isUnlocked { return .orange }
        if key.isPending { return .blue }
        if key.status == "ready" || key.status == nil { return .secondary }
        return .secondary.opacity(0.35)
    }

    private var state: String { stateWords(key, left: left, detail: false) }
}

struct ServerNode: View {
    @EnvironmentObject var store: Store
    let server: HostAddr
    let keys: [AgentKey]

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: signs ? "signature" : placeIcon(server.name)).foregroundStyle(open ? .orange : .secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(signs ? Sign.namespace(server.name) : server.name).font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
                Text(address).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
            // A shape as well as the colour, for whoever does not see the orange.
            if open { Image(systemName: "lock.open.fill").font(.caption).foregroundStyle(.orange) }
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .background(.background, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator))
        .help(signs ? "Files are signed as \(Sign.namespace(server.name)) with " + keys.map(\.name).joined(separator: ", ")
              : "\(server.name) \(address), opened by " + keys.map(\.name).joined(separator: ", "))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(spoken)
    }

    // The whole box in words: what it is, its state as its lines show it, and its keys.
    private var spoken: String {
        let name: String = signs ? "Files signed as " + Sign.namespace(server.name) : server.name
        let by: String = (signs ? "signed with " : "opened by ") + keys.map(\.name).joined(separator: ", ")
        let parts: [String] = [name, address, state.words, by]
        return parts.filter { !$0.isEmpty }.joined(separator: ", ")
    }

    // What a key signs files as, not a server: every key that has it is one that signs.
    private var signs: Bool { !keys.isEmpty && keys.allSatisfy(\.isSign) }

    // Some key opens this server right now.
    private var open: Bool { state == .open }

    // The most that any of its keys can do here now, as its lines show it.
    private var state: Edge.State {
        keys.map { Edge.State.of($0, server: server.name) }.max { $0.rawValue < $1.rawValue } ?? .inactive
    }

    var address: String {
        if let c = CloudKind.ofServer(server.name) { return c.word }
        if signs { return "signs files" }
        guard let a = server.address, !a.isEmpty else { return "" }
        if let p = server.port, p != 0, p != 22 { return "\(a):\(p)" }
        return a
    }
}

struct Legend: View {
    // Whether some key says where the other half of its password is.
    var halves = false

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 16) {
                item(.orange, "usable now", [6, 5], 2)
                item(.blue, "waiting for approval", [3, 4], 1.3)
                item(.secondary, "locked", [3, 4], 1.3)
                item(.secondary.opacity(0.35), "not created or not confirmed", [3, 4], 1.3)
                item(.red, "approval service not responding", [3, 4], 1.3)
            }
            if halves {
                HStack(spacing: 16) {
                    Text("On a key, the other half of its password:")
                    Label("with the approval service", systemImage: "building.columns")
                    Label("only with the passkeys", systemImage: "iphone")
                }
            }
        }
        .font(.caption).foregroundStyle(.secondary)
    }

    private func item(_ c: Color, _ text: String, _ dash: [CGFloat], _ w: CGFloat) -> some View {
        HStack(spacing: 5) {
            Canvas { ctx, size in
                var p = Path()
                p.move(to: CGPoint(x: 0, y: size.height / 2))
                p.addLine(to: CGPoint(x: size.width, y: size.height / 2))
                ctx.stroke(p, with: .color(c), style: StrokeStyle(lineWidth: w, lineCap: .round, dash: dash))
            }
            .frame(width: 22, height: 8)
            .accessibilityHidden(true)
            Text(text)
        }
    }
}

// A key on the map: a click opens what can be done with it now, in place.
struct MapKey: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let width: CGFloat
    @StateObject private var shown = Shown()

    var body: some View {
        KeyPill(key: key, left: store.secondsLeft(key))
            .frame(width: width)
            .onTapGesture { shown.value = true }
            .accessibilityAddTraits(.isButton)
            .popover(isPresented: $shown.value, arrowEdge: .trailing) {
                KeyPopover(key: store.keys.first { $0.name == key.name } ?? key) { shown.value = false }
                    .environmentObject(store)
            }
    }
}

final class Shown: ObservableObject {
    @Published var value = false
}

struct KeyPopover: View {
    @EnvironmentObject var store: Store
    let key: AgentKey
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                KeyIcon(key: key).font(.title3)
                VStack(alignment: .leading, spacing: 1) {
                    Text(key.name).font(.headline)
                    Text(stateText(key, store)).font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
            }
            KeyNote(key: key.name)
            if key.status == "ready" || key.isUnlocked || key.isPending {
                if key.isPending {
                    Callout(systemImage: "clock", tint: .blue, text: "\(Words.waiting). Approve or deny the request on the approval site.")
                }
                HStack {
                    ConnectButton(key: key, prominent: true)
                    if !key.isPending { UnlockButton(key: key, prominent: true, then: close) }
                    if key.isUnlocked || key.isPending {
                        Button { Task { await store.lock(key: key.name) } } label: { Label(Words.lockKey, systemImage: "lock.fill") }
                            .buttonStyle(.bordered).tint(.orange).controlSize(.large)
                            .help(Words.lockKeyHelp)
                    }
                }
                // Only where there is a Connect: a git host, a cloud account and a key that signs have none.
                if !key.isGit && !key.noServers {
                    Text("Connect opens a terminal window and requests an unlock for that window only.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if let t = key.passwordText(brokerHere: Broker.onThisMac(store)) {
                    Label(t, systemImage: "circle.lefthalf.filled").font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else {
                Text(key.status == "missing" ? "This key has not been created yet."
                     : key.status == "mismatch" ? "The key on this Mac does not match the one on record. Open the key's page to compare."
                     : "Confirm this key with a passkey first.")
                    .foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Open Key Page") {
                    store.selection = key.name
                    close()
                }
                .buttonStyle(.link)
            }
        }
        .padding(14)
        .frame(width: 400)
        .disabled(store.busy.contains(key.name))
    }
}

// Many servers of one key as one box: a click shows them one by one, and hides them again.
struct MapServerGroupNode: View {
    let group: MapServerGroup

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "square.stack.3d.up").foregroundStyle(.secondary).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(counted(group.count, "server")).font(.callout.weight(.medium)).lineLimit(1)
                Text(group.key).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 0)
            Text(group.expanded ? "Hide" : "Show All").font(.caption).foregroundStyle(Color.accentColor)
            Image(systemName: group.expanded ? "chevron.up" : "chevron.down").font(.caption).foregroundStyle(Color.accentColor)
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .background(.background, in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator, style: StrokeStyle(lineWidth: 1, dash: group.expanded ? [] : [4, 3])))
        .help(group.expanded ? "Hide these servers of \(group.key) again" : "Servers that only \(group.key) opens, all locked. Click to show each one")
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(counted(group.count, "server")) of \(group.key), locked. " + (group.expanded ? "Hide" : "Show All"))
    }
}

// A server on the map: a click shows the keys that open it and connects with one.
struct MapServer: View {
    @EnvironmentObject var store: Store
    let server: HostAddr
    let keys: [AgentKey]
    let width: CGFloat
    @StateObject private var shown = Shown()

    var body: some View {
        ServerNode(server: server, keys: keys)
            .frame(width: width)
            .contentShape(Rectangle())
            .onTapGesture { shown.value = true }
            .accessibilityAddTraits(.isButton)
            .popover(isPresented: $shown.value, arrowEdge: .leading) {
                ServerPopover(server: server, keyNames: keys.map(\.name)) { shown.value = false }
                    .environmentObject(store)
            }
    }
}

struct ServerPopover: View {
    @EnvironmentObject var store: Store
    let server: HostAddr
    let keyNames: [String]
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: signs ? "signature" : placeIcon(server.name)).font(.title3).foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(signs ? "Files signed as " + Sign.namespace(server.name) : server.name).font(.headline)
                    Text(signs ? "Not a server. Used only to sign files." : serverAddress(server.address, server.port)).font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            Text(signs ? "Signed with:" : keyNames.count == 1 ? "Opened by one key:" : "Opened by these keys:").font(.caption).foregroundStyle(.secondary)
            ForEach(keyNames, id: \.self) { name in
                if let k = store.keys.first(where: { $0.name == name }) {
                    HStack {
                        KeyIcon(key: k)
                        VStack(alignment: .leading, spacing: 0) {
                            Text(k.name).fontWeight(.medium)
                            Text(stateText(k, store)).font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1)
                        }
                        Spacer()
                        if usable(k) && k.isSign { SignFilesButton(key: k) } else if usable(k) { ConnectButton(key: k, servers: [server.name]) }
                        Button { store.selection = k.name; close() } label: { Image(systemName: "chevron.right") }
                            .buttonStyle(.borderless).help("Open \(k.name)").accessibilityLabel("Open \(k.name)")
                    }
                }
            }
            Text(signs ? "Sign Files opens \(TerminalApp.chosen.title) and requests an unlock that only that command can use. "
                     + "While a key is unlocked, the program that requested it can sign any file as this, and a signature cannot be taken back."
                 : "Connect opens \(TerminalApp.chosen.title) and requests an unlock of this server for that window only.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(width: 380)
    }

    // What a key signs files as: every key here is one that signs.
    private var signs: Bool {
        let keys = store.keys.filter { keyNames.contains($0.name) }
        return !keys.isEmpty && keys.allSatisfy(\.isSign)
    }

    // Connect works for a confirmed key: the window asks for its own unlock.
    private func usable(_ k: AgentKey) -> Bool {
        return k.status == "ready" && k.hostNames.contains(server.name)
    }
}

// What the map knows of the broker: the approval pages' address, the address the agent uses,
// whether it is on this Mac, and whether it answers.
enum Broker {
    // The agent got the broker's word on every key; a key with no state means it did not answer.
    @MainActor static func answering(_ store: Store) -> Bool {
        store.problem == nil && !store.keys.isEmpty && store.keys.allSatisfy { !($0.status ?? "").isEmpty }
    }

    @MainActor static func onThisMac(_ store: Store) -> Bool {
        if store.services.contains(where: { $0.name == "signer" && $0.installed }) { return true }
        guard let b = store.broker, let host = URL(string: b)?.host else { return false }
        return ["127.0.0.1", "localhost", "::1"].contains(host)
    }

    static func short(_ url: String?) -> String {
        guard let url, let u = URL(string: url), let host = u.host else { return url ?? "unknown" }
        return host + (u.port.map { ":\($0)" } ?? "")
    }
}

struct BrokerNode: View {
    @EnvironmentObject var store: Store
    let halves: String?

    var body: some View {
        MapBox(spacing: 6, border: Broker.answering(store) ? Color(nsColor: .separatorColor) : .red) {
            HStack(spacing: 8) {
                Image(systemName: "building.columns").font(.title3).foregroundStyle(.secondary).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text("Approval service").fontWeight(.medium)
                    Text(Broker.onThisMac(store) ? "on this Mac" : "on another machine").font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
                // A shape for each state, not the colour alone.
                Image(systemName: Broker.answering(store) ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.caption).foregroundStyle(Broker.answering(store) ? Color.green : .red)
                    .help(Broker.answering(store) ? "Responding" : "Not responding")
                    .accessibilityLabel(Broker.answering(store) ? "Responding" : "Not responding")
            }
            Divider()
            line("site", Broker.short(store.site))
            line("service", Broker.short(store.broker))
            if let halves {
                Divider()
                HalfLine(text: halves)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture { store.openSite() }
        .help("Open the approval site: \(store.site ?? "unknown")")
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityHint("Opens the approval site")
    }

    private func line(_ label: String, _ value: String) -> some View {
        HStack(spacing: 6) {
            Text(label).font(.caption2).foregroundStyle(.secondary).frame(width: 44, alignment: .leading)
            Text(value).font(.system(.caption, design: .monospaced)).lineLimit(1).truncationMode(.middle)
        }
    }
}
