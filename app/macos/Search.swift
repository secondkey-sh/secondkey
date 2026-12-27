// Search over everything the window lists, and the Go menu's pages. It reads only what the app
// already shows: names, addresses, users and accounts from the last status. A click on a result
// opens its page; search does nothing else.

import AppKit
import SwiftUI

struct SearchHit: Identifiable, Equatable {
    enum Kind: String, CaseIterable {
        case server, git, cloud, signing, key, mac, page

        var title: String {
            switch self {
            case .server: return "Servers"
            case .git: return "Git"
            case .cloud: return "Cloud"
            case .signing: return "Signing"
            case .key: return "Keys"
            case .mac: return "Other Macs"
            case .page: return "Pages"
            }
        }

        var icon: String {
            switch self {
            case .server: return "server.rack"
            case .git: return "arrow.triangle.branch"
            case .cloud: return "cloud"
            case .signing: return "signature"
            case .key: return "key"
            case .mac: return "touchid"
            case .page: return "doc"
            }
        }
    }

    let kind: Kind
    let title: String
    let detail: String
    // What the sidebar's selection becomes on a click.
    let pane: String
    var id: String { kind.rawValue + "\u{1F}" + pane + "\u{1F}" + title }
}

enum Search {
    // The pages of the Go menu, in the sidebar's order: the first nine take Command-1 to 9.
    static let pages: [(title: String, pane: String)] = [
        ("Servers", Pane.servers), ("Git", Pane.git), ("Cloud", Pane.cloud), ("Signing", Pane.signing),
        ("Keys", Pane.keys), ("Map", Pane.map), ("Approvers", Pane.passkeys), ("Activity", Pane.activity),
        ("Notifications", Pane.notifications), ("Services", Pane.mac), ("General", Pane.settings),
    ]

    // Every word typed must be somewhere in what a thing is called or shows, in any order.
    static func matches(_ query: String, _ fields: [String?]) -> Bool {
        let words = query.lowercased().split(whereSeparator: \.isWhitespace)
        guard !words.isEmpty else { return false }
        let hay = fields.compactMap { $0 }.joined(separator: " ").lowercased()
        return words.allSatisfy { hay.contains($0) }
    }

    static func hits(_ query: String, keys: [AgentKey], macs: [AgentMac]) -> [SearchHit] {
        var out: [SearchHit] = []
        // A server under several keys is one result, with all its keys.
        var servers: [String: (address: String, keys: [String], users: [String])] = [:]
        var order: [String] = []
        for k in keys where !k.isGit && !k.noServers {
            for h in k.hosts ?? [] {
                if servers[h.name] == nil { order.append(h.name) }
                var s = servers[h.name] ?? (serverAddress(h.address, h.port), [], [])
                s.keys.append(k.name)
                s.users += k.usersOn(h.name)
                servers[h.name] = s
            }
        }
        for name in order.sorted() {
            guard let s = servers[name], matches(query, [name, s.address] + s.keys + s.users) else { continue }
            out.append(SearchHit(kind: .server, title: name,
                                 detail: ([s.address] + ["key " + s.keys.joined(separator: ", ")]).filter { !$0.isEmpty }.joined(separator: " · "),
                                 pane: Pane.server(name)))
        }
        for k in keys where k.isGit {
            for h in k.hosts ?? [] where matches(query, [h.name, h.address, gitSiteName(h.address), k.name, k.accounts?[h.name], "git"]) {
                out.append(SearchHit(kind: .git, title: gitSiteName(h.address).isEmpty ? h.name : gitSiteName(h.address),
                                     detail: "key " + k.name, pane: k.name))
            }
        }
        for k in keys where k.isCloud {
            let kind = k.cloudKind
            guard let c = k.cloud, matches(query, [c.account, c.role, c.identity, c.region, k.name, kind?.id, kind?.command, kind?.word]) else { continue }
            out.append(SearchHit(kind: .cloud, title: k.cloudWords, detail: "key " + k.name, pane: k.name))
        }
        for k in keys where k.isSign {
            guard matches(query, k.signNamespaces + [k.name, "sign"]) else { continue }
            out.append(SearchHit(kind: .signing, title: k.signNamespaces.joined(separator: ", "), detail: "key " + k.name, pane: k.name))
        }
        for k in keys where matches(query, [k.name]) {
            out.append(SearchHit(kind: .key, title: k.name, detail: stateWords(k, left: Int(k.left ?? 0), detail: false), pane: k.name))
        }
        for m in macs where matches(query, [m.name, m.display]) {
            out.append(SearchHit(kind: .mac, title: m.shown, detail: m.shown == m.name ? "" : m.name, pane: Pane.otherMac(m.name)))
        }
        for p in pages where matches(query, [p.title]) {
            out.append(SearchHit(kind: .page, title: p.title, detail: "", pane: p.pane))
        }
        // One row for what would read the same and open the same page: a git key with two
        // addresses of one site, github.com and ssh.github.com.
        return out.once(by: \.id)
    }

    // Puts the cursor in the window's search field, for Command-F: the one search the window
    // has, on every page. The field is the toolbar's own, which SwiftUI makes; AppKit is asked
    // for it since macOS 14 has no other way.
    @MainActor
    static func focus() {
#if !TESTS
        guard let w = NSApp.windows.first(where: { $0.toolbar != nil && $0.isVisible && $0.canBecomeMain }) else { return }
        w.makeKeyAndOrderFront(nil)
        if let item = w.toolbar?.items.compactMap({ $0 as? NSSearchToolbarItem }).first {
            item.beginSearchInteraction()
        } else if let field = searchField(in: w.contentView?.superview) {
            w.makeFirstResponder(field)
        }
#endif
    }

    private static func searchField(in view: NSView?) -> NSSearchField? {
        guard let view else { return nil }
        if let f = view as? NSSearchField { return f }
        for sub in view.subviews {
            if let f = searchField(in: sub) { return f }
        }
        return nil
    }
}

// What is found, in place of the page, while something is typed in the search field. On the
// Servers page the servers found are that page's own rows, and this shows only the rest,
// under them and with no heading.
struct SearchResults: View {
    @EnvironmentObject var store: Store
    var rest = false

    var body: some View {
        let hits = Search.hits(store.query, keys: store.keys, macs: store.macs).filter { !rest || $0.kind != .server }
        // Under the Servers page's own rows, nothing at all when there is nothing more.
        if !(rest && hits.isEmpty) {
        VStack(alignment: .leading, spacing: 16) {
            if !rest {
                PageHeader(title: "Search", about: hits.isEmpty ? "No results for \u{201C}\(store.query.trimmingCharacters(in: .whitespaces))\u{201D}."
                           : hits.count == 1 ? "1 result" : "\(hits.count) results")
            }
            ForEach(SearchHit.Kind.allCases, id: \.self) { kind in
                let group = hits.filter { $0.kind == kind }
                if !group.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        SectionTitle(kind.title)
                        RowList {
                            ForEach(Array(group.enumerated()), id: \.element.id) { i, hit in
                                if i > 0 { Divider().padding(.leading, Look.inset) }
                                SearchRow(hit: hit)
                            }
                        }
                    }
                }
            }
        }
        }
    }
}

struct SearchRow: View {
    @EnvironmentObject var store: Store
    let hit: SearchHit

    var body: some View {
        Button { store.selection = hit.pane } label: {
            HStack(spacing: 10) {
                IconTile(systemName: hit.kind.icon, tint: .secondary, size: 26)
                Text(hit.title).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                if !hit.detail.isEmpty {
                    Text(hit.detail).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 8)
                Image(systemName: "chevron.right").foregroundStyle(.tertiary).accessibilityHidden(true)
            }
            .padding(.horizontal, Look.inset).padding(.vertical, 8)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(hit.detail.isEmpty ? hit.title : "\(hit.title), \(hit.detail)")
    }
}
