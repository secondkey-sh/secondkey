// The views shoot.sh can draw, by name, with the made-up state each needs. probe.swift writes
// each as a PNG; the tests in test/app draw every one offscreen and check it is not blank.
// Compiled with app/macos/*.swift and -D PROBE, which gives Store.probe().

import AppKit
import SwiftUI

// Every name probePane knows, with a key of fixture.json where a name takes one. The tests draw
// each of these; a new view added below belongs in this list too.
let probePaneNames = [
    "menu", "keys", "servers", "git", "map", "cloud", "signing", "passkeys", "agent", "services", "settings", "settings:notifications", "settings:notifications:many", "notify:site", "notify:stop",
    "passkeys:offered", "passkeys:approver", "passkeys:setup", "passkeys:accept", "unlock:github", "unlock:aws-prod", "unlock:azure-work", "unlock:do-shop",
    "menu:approver", "mac", "mac:wait", "map:approver", "map:both", "mac:add", "mac:add:servers", "mac:add:sign", "mac:add:azure", "mac:add:digitalocean",
    "touchid", "touchid:two", "touchid:git", "touchid:mac", "touchid:mac:any", "touchid:shorter", "touchid:stopped", "touchid:many", "touchid:all", "touchid:aws", "touchid:azure", "touchid:digitalocean", "touchid:sign",
    "add", "add:git", "add:aws", "add:aws:key", "add:aws:confirm", "add:aws:done", "add:azure", "add:azure:signed", "add:azure:confirm", "add:azure:done", "add:digitalocean", "add:digitalocean:checked", "add:digitalocean:key", "add:digitalocean:confirm", "add:digitalocean:done", "add:result", "add:many", "passkey:add", "phone:add",
    "add:sign", "add:sign:confirm", "add:sign:done", "key:release", "key:backups", "add:confirm", "add:confirm:one", "key:staging", "guide:open",
    "backup", "backup:start", "backup:found", "backup:several",
    "key", "key:prod", "times:prod", "users:prod", "openonly:prod", "untillocked:github", "untillocked:prod", "remove:prod:web-1", "move:prod:web-1", "refused:prod",
    "server", "server:web-1", "servers:search", "server:held", "update",
    "activity", "activity:empty", "activity:error",
    "setup", "search", "details:prod", "agent:services",
    "key:azure-work", "azure:empty", "azure:signing", "key:do-shop", "digitalocean:empty",
    "keys:problem", "cloud:problem", "menu:problem", "installagain:prod", "key:home",
    "local:passkeys:setup", "local:phone:add", "local:passkey:add", "local:add:confirm:one", "local:guide:open",
    "local:setup", "local:notify:stop", "local:settings:notifications",
]

// What the installed secondkey would say, by its arguments, from fixture-commands.json beside
// the fixture. A value that is not text is JSON, written out as the command would. "~/" at the
// start of a text is the home folder of this run, so that the app shortens it as it does a
// real one.
func probeMadeUpAnswers(beside fixture: String) -> [String: String]? {
    let file = URL(fileURLWithPath: fixture).deletingLastPathComponent().appendingPathComponent("fixture-commands.json")
    guard let data = try? Data(contentsOf: file), let all = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    let home = NSHomeDirectory() + "/"
    func expand(_ v: Any) -> Any {
        if let s = v as? String { return s.hasPrefix("~/") ? home + s.dropFirst(2) : s.replacingOccurrences(of: "(~/", with: "(" + home) }
        if let a = v as? [Any] { return a.map(expand) }
        if let d = v as? [String: Any] { return d.mapValues(expand) }
        return v
    }
    var out: [String: String] = [:]
    for (args, said) in all where args != "_" {
        if let s = said as? String {
            out[args] = s
        } else if let d = try? JSONSerialization.data(withJSONObject: expand(said)) {
            out[args] = String(decoding: d, as: UTF8.self)
        }
    }
    return out
}

// A key for servers, for a request that names servers: prod if there is one, else the first
// that is for no git host, cloud or signing. The first key of all may be one for an AWS account.
@MainActor
func probeServerKey(_ store: Store) -> String {
    let servers = store.keys.filter { !$0.isGit && !$0.isCloud && !$0.isSign }
    return (servers.first { $0.name == "prod" } ?? servers.first)?.name ?? "prod"
}

// Draws one view by name: sets the store up for it and hands the view to draw, with its size
// (nil: the view's own) and how long to let it settle. Returns why it could not, or nil.
@MainActor
func probePane(_ name: String, store: Store, window: CGSize, wait: Double,
               draw: (AnyView, CGSize?, Double) async -> Void) async -> String? {
    if name.hasPrefix("local:") {
        // The same view on a Mac set up for this Mac only: the approval site at localhost, where
        // no phone reaches it. Its words and its QR codes differ.
        store.probeSite("http://localhost:8443")
        return await probePane(String(name.dropFirst(6)), store: store, window: window, wait: wait, draw: draw)
    }
    let panes = [
        "keys": Pane.keys, "servers": Pane.servers, "map": Pane.map,
        "passkeys": Pane.passkeys, "agent": Pane.mac, "services": Pane.mac, "setup": Pane.setup, "settings": Pane.settings, "git": Pane.git, "cloud": Pane.cloud, "signing": Pane.signing,
    ]
    if name == "touchid" || name == "touchid:git" || name == "touchid:stopped" || name == "touchid:shorter" || name == "touchid:two" {
        // The window a waiting request opens when Touch ID is on, with the time asked picked;
        // touchid:shorter, with a shorter time picked; touchid:git, for a key of git hosts;
        // touchid:stopped, after macOS gave up waiting for a touch; touchid:two, with two
        // servers of short names, as the site shows the window.
        let git = name == "touchid:git"
        let times = ["2h0m0s", "1h0m0s", "30m0s", "15m0s"]
        probeTouchIDStopped = name == "touchid:stopped"
        defer { probeTouchIDStopped = false }
        let prompt = git ? TouchIDPrompt(
            id: "0123456789ac", key: "github", for: "claude (process 4121) in T3 Code",
            program: "claude", reason: "push the fix for the login page to octocat/website", duration: "2h0m0s",
            servers: ["github.com"], users: "git",
            intent: "", nonce: Data(), blob: Data(), times: times) : TouchIDPrompt(
            id: "0123456789ab", key: probeServerKey(store), for: "Claude Code, thread \"fix nginx on the edge proxies\"",
            program: "claude", reason: "restart nginx on web1 and web2 after the config change", duration: "2h0m0s",
            servers: name == "touchid:two" ? ["web1", "web2"] : ["web1", "web2-with-a-rather-long-name.internal.example.com"], users: "root",
            intent: "", nonce: Data(), blob: Data(), times: times)
        var picked: TouchIDPrompt?
        if name == "touchid:shorter" { picked = prompt; picked?.duration = "30m0s" }
        await draw(AnyView(TouchIDPromptView(prompt: prompt, picked: picked).environmentObject(store)), nil, wait)
    } else if name == "touchid:sign" {
        // The window for a key that signs files: what it may sign as, and that nobody sees which files.
        let prompt = TouchIDPrompt(
            id: "0123456789b0", key: "release", for: "secondkey (process 5120) in Terminal",
            program: "secondkey", reason: "sign SecondKey-0.10.0.pkg, SHA256SUMS, from the SecondKey app", duration: "5m0s",
            servers: ["sign-secondkey-release"], users: "sign",
            intent: "", nonce: Data(), blob: Data(), times: nil)
        await draw(AnyView(TouchIDPromptView(prompt: prompt).environmentObject(store)), nil, wait)
    } else if name == "touchid:azure" {
        // The window for a key for an Azure tenant: tokens, and for whom.
        let prompt = TouchIDPrompt(
            id: "0123456789b1", key: "azure-work", for: "secondkey (process 6120) in Terminal",
            program: "secondkey", reason: "list the resource groups of the web shop", duration: "30m0s",
            servers: ["azure-11111111-2222-3333-4444-555555555555"], users: "azure",
            intent: "", nonce: Data(), blob: Data(), times: ["30m0s", "15m0s"])
        await draw(AnyView(TouchIDPromptView(prompt: prompt).environmentObject(store)), nil, wait)
    } else if name == "touchid:digitalocean" {
        // The window for a key for a DigitalOcean team: calls to its API, and for which team.
        let prompt = TouchIDPrompt(
            id: "0123456789b2", key: "do-shop", for: "secondkey (process 7120) in Terminal",
            program: "secondkey", reason: "list the droplets of the web shop", duration: "30m0s",
            servers: ["digitalocean-66666666-7777-8888-9999-aaaaaaaaaaaa"], users: "digitalocean",
            intent: "", nonce: Data(), blob: Data(), times: ["30m0s", "15m0s"])
        await draw(AnyView(TouchIDPromptView(prompt: prompt).environmentObject(store)), nil, wait)
    } else if ["touchid:many", "touchid:all", "touchid:aws"].contains(name) {
        // touchid:many, a request for forty named servers; touchid:all, for all of a key's;
        // touchid:aws, for an AWS account.
        let many = (1...16).map { "web\($0)" } + (1...8).map { "db\($0)" } + (0...9).map { "worker-0\($0)" }
            + ["cache1", "cache2", "cache3", "edge-fra", "edge-ams", "bastion.internal.example.com"]
        let prompt = TouchIDPrompt(
            id: "0123456789af", key: name == "touchid:aws" ? "aws-prod" : probeServerKey(store),
            for: "Claude Code, thread \"roll out the nginx fix\"", program: "claude",
            reason: name == "touchid:aws" ? "list the load balancers of the edge proxies" : "restart nginx everywhere after the config change",
            duration: "30m0s",
            servers: name == "touchid:many" ? many : name == "touchid:aws" ? ["aws-123456789012"] : nil,
            users: name == "touchid:aws" ? "aws" : "root",
            intent: "", nonce: Data(), blob: Data(), times: name == "touchid:many" ? nil : ["30m0s", "15m0s"])
        await draw(AnyView(TouchIDPromptView(prompt: prompt).environmentObject(store)), nil, wait)
    } else if name == "touchid:mac" || name == "touchid:mac:any" {
        // The window on a Mac that approves for another: the request is the Mac mini's, for one
        // program there, or (any) for all of them.
        let any = name == "touchid:mac:any"
        let prompt = TouchIDPrompt(
            id: "0123456789ad", key: "prod-fleet", for: any ? "any program on the Mac mini" : "Claude Code on the Mac mini",
            program: any ? nil : "Claude Code", reason: "restart nginx on web1 and web2 after the config change", duration: "1h0m0s",
            servers: ["web1", "web2"], users: "root",
            intent: "", nonce: Data(), blob: Data(), mac: "mini", times: ["1h0m0s", "30m0s", "15m0s"], anyProgram: any ? true : nil)
        await draw(AnyView(TouchIDPromptView(prompt: prompt).environmentObject(store)), nil, wait)
    } else if name == "passkeys:approver" || name == "menu:approver" {
        // A Mac with no key of its own, whose Touch ID approves for another Mac.
        store.probeTouchID(name == "menu:approver" ? AgentTouchID(state: "approver", code: "a1b2-c3d4-e5f6-0718-293a")
            : AgentTouchID(state: "allowed", code: "a1b2-c3d4-e5f6-0718-293a", links: [
                TouchIDLink(name: "mac-mini", site: "https://mac-mini.example.ts.net:9443", agent: "air", allowed: true),
                TouchIDLink(name: "studio", site: "https://studio.example.ts.net:9443", agent: "air", allowed: false),
            ]))
        store.probeOthers([
            AgentOther(id: "0123456789ad", mac: "mini", key: "prod-fleet", program: "Claude Code", ready: true),
            AgentOther(id: "0123456789ae", mac: "mini", key: "github", program: "T3 Code", ready: false),
            AgentOther(id: "0123456789af", mac: "mini", key: "backup", anyProgram: true, ready: true),
        ])
        if name == "menu:approver" {
            await draw(AnyView(MenuPanel().environmentObject(store)), nil, wait)
        } else {
            store.selection = Pane.passkeys
            await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
        }
    } else if name == "mac" || name == "mac:wait" || name == "map:approver" || name == "map:both" {
        // Another Mac this one approves for: mac, its page; mac:wait, before a passkey there
        // allowed it; map:approver, the map of a Mac with no key of its own; map:both, of
        // one with keys.
        store.probeTouchID(AgentTouchID(state: "allowed", code: "a1b2-c3d4-e5f6-0718-293a", links: [
            TouchIDLink(name: "mac-mini", site: "https://mac-mini.example.ts.net:9443", agent: "air", allowed: name != "mac:wait"),
        ]))
        let waiting = [
            AgentOther(id: "0123456789ad", mac: "mac-mini", key: "prod-fleet", program: "Claude Code", ready: true,
                       seconds: 1800, servers: 14, users: "root", reason: "restart nginx on the edge hosts after the config change"),
            AgentOther(id: "0123456789ae", mac: "mac-mini", key: "gitlab", program: "T3 Code", ready: false, seconds: 7200, servers: 1, users: "git"),
            AgentOther(id: "0123456789af", mac: "mac-mini", key: "backup", anyProgram: true, ready: true, seconds: 600, servers: 2, users: "root"),
        ]
        if name == "map:both" { store.probeOthersOnly(waiting) } else { store.probeOthers(name == "mac:wait" ? [] : waiting) }
        let fleet = (1...14).map { "edge-\($0)" }
        store.probeMacs([
            AgentMac(name: "mac-mini", site: "https://mac-mini.example.ts.net:9443", agent: "air", remote: true,
                     allowed: name != "mac:wait", reached: name != "mac:wait", keys: name == "mac:wait" ? [] : [
                AgentMacKey(name: "github", servers: ["github.com"], users: ["git"], ready: true, online: true, unlocked: true, left: 1450,
                            by: "Touch ID on air", byHere: true, programs: ["T3 Code"]),
                AgentMacKey(name: "prod-fleet", servers: fleet, users: ["root"], ready: true, online: true),
                AgentMacKey(name: "gitlab", servers: ["git.example.com"], users: ["git"], ready: false, online: true),
                AgentMacKey(name: "release", servers: ["sign-secondkey-release"], users: ["sign"], ready: true, online: true),
                AgentMacKey(name: "office-with-a-rather-long-name", servers: ["vpn-1", "vpn-2"], users: ["root", "ubuntu"], ready: true, online: true,
                            unlocked: true, left: 5400, by: "ann", limited: ["vpn-1"], programs: ["Terminal", "Claude Code"]),
            ], display: name == "mac:wait" ? nil : "Studio Mac"),
        ], name == "mac:wait" ? [] : [
            AgentApproved(mac: "mac-mini", key: "github", program: "T3 Code", seconds: 1800, at: Int64(Date().timeIntervalSince1970) - 350),
            AgentApproved(mac: "mac-mini", key: "prod-fleet", program: "Claude Code", seconds: 600, at: Int64(Date().timeIntervalSince1970) - 9000),
        ])
        store.selection = name.hasPrefix("map") ? Pane.map : Pane.otherMac("mac-mini")
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "passkeys:offered" {
        // The Approvers page with Touch ID on and no passkey's yes yet.
        store.probeTouchID(AgentTouchID(state: "offered", code: "a1b2-c3d4-e5f6-0718-293a"))
        store.selection = Pane.passkeys
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "passkeys:setup" {
        store.probeTouchID(AgentTouchID(state: "offered", code: "a1b2-c3d4-e5f6-0718-293a"))
        await draw(AnyView(TouchIDSetupSheet(sheets: ApproverSheets()).environmentObject(store)), nil, wait)
    } else if name == "passkeys:accept" {
        await draw(AnyView(AcceptSheet(sheets: ApproverSheets())), nil, wait)
    } else if name.hasPrefix("unlock:") {
        // The sheet that asks for an unlock every program can use.
        // unlock:NAME:week has the last choice of a key that stays unlocked picked.
        let parts = name.dropFirst("unlock:".count).split(separator: ":").map(String.init)
        guard let k = store.keys.first(where: { $0.name == parts.first }) else { return "no key called \(parts.first ?? "")" }
        let picked = parts.count > 1 && parts[1] == "week" ? Day.untilLocked : 0
        await draw(AnyView(UnlockSheet(key: k, seconds: picked).environmentObject(store)), nil, wait)
    } else if name == "notify:stop" {
        await draw(AnyView(SiteNotifySheet(m: NotifyModel(), stop: true).environmentObject(store)), nil, wait)
    } else if name == "settings:notifications" {
        // The Notifications page: how a request is announced.
        store.selection = Pane.notifications
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "settings:notifications:many" {
        // Two iPhones, one with its notifications off, two phones with the approval site, and
        // ntfy on: every list of the page with more than one row.
        if var n = store.notify {
            n.apps = (n.apps ?? []) + ["work-iphone"]
            n.phones = (n.phones ?? []) + [NotifyPhone(id: "b2", service: "Google", added: 1795000000, tried: 1795709438, shown: 1795709438, missed: 0)]
            n.ntfy = true
            store.notify = n
        }
        store.selection = Pane.notifications
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "notify:site" {
        await draw(AnyView(SiteNotifySheet(m: NotifyModel()).environmentObject(store)), nil, wait)
    } else if name.hasPrefix("activity") {
        // The Activity page: activity, a story of each outcome; activity:empty, a Mac that has
        // asked for nothing; activity:error, an approval service that did not answer.
        let now = Int64(Date().timeIntervalSince1970)
        func story(_ ago: Int64, _ key: String?, _ hosts: [String], user: String = "root", status: String, approver: String? = nil,
                   granted: Int64? = nil, program: String? = "claude in T3 Code", scope: String? = "session", change: (inout ActivityStory) -> Void = { _ in }) -> ActivityStory {
            var st = ActivityStory(id: "0123456789ab", time: now - ago, agent: "mac", user: user, mode: "key", hosts: hosts, scope: scope, program: program,
                                   status: status, approver: approver, passkey: approver == nil ? nil : true, granted: granted, key: key)
            change(&st)
            return st
        }
        let fleet = (1...14).map { "edge-\($0)" }
        let stories = [
            story(40, "prod", ["web-1", "web-2"], status: "pending") { $0.reason = "restart nginx on web-1 and web-2 after the config change" },
            story(900, "github", ["github.com"], user: "git", status: "live", approver: "Touch ID", granted: 7200, program: "git in Terminal") { $0.signatures = 3 },
            story(4000, "prod", fleet, status: "ended", approver: "ann", granted: 1800) {
                $0.limited = ["edge-1", "edge-2"]; $0.signatures = 12
                $0.reason = "roll out the nginx fix to the two canary hosts, then check the error rate before going on to the rest of the fleet"
            },
            story(9000, "aws-prod", ["aws-123456789012"], user: "aws", status: "released", approver: "Face ID on iphone", granted: 900, program: "aws in Terminal") { $0.signatures = 2 },
            story(12000, "do-shop", ["digitalocean-66666666-7777-8888-9999-aaaaaaaaaaaa"], user: "digitalocean", status: "ended", approver: "Touch ID", granted: 1800, program: "doctl in Terminal") { $0.signatures = 3 },
            story(20000, "release", ["sign-secondkey-release"], user: "sign", status: "ended", approver: "ann", granted: 300, program: "secondkey in Terminal") { $0.signatures = 4 },
            story(90000, "office", ["vpn-1", "vpn-2"], user: "root@vpn-1,ubuntu@vpn-2", status: "revoked", approver: "ann", granted: 28800, program: nil, scope: "any") { $0.endedBy = "ann" },
            story(100000, "prod", ["web-1"], status: "denied", approver: "ann") { $0.reason = "drop the old database" },
            story(180000, "staging", ["stage-1"], status: "expired"),
            story(200000, "staging", ["stage-1"], status: "cancelled", program: "ssh in Terminal"),
            story(260000, "home", [], status: "refused", program: nil, scope: nil) { $0.why = "the key home is not confirmed yet" },
            story(300000, "prod", ["web-1"], status: "revoked", approver: "mallory", granted: 3600) { $0.refused = "unknown"; $0.endedBy = "agent" },
            story(400000, "old-key", ["db-1"], status: "ended", approver: "ann", granted: 3600, program: nil, scope: nil) { $0.opened = true },
            story(500000, nil, ["vm1"], status: "ended", approver: "ann", granted: 300, program: nil, scope: nil) {
                $0.mode = "command"; $0.command = "systemctl restart nginx"; $0.certificates = 1
            },
        ]
        switch name {
        case "activity:empty": store.probeActivity(AgentActivity(stories: [], keys: []))
        case "activity:error": store.probeActivity(nil, error: "The approval service is not responding.")
        default: store.probeActivity(AgentActivity(stories: stories, more: true, keys: ["aws-prod", "github", "home", "office", "old-key", "prod", "release", "staging"]))
        }
        store.selection = Pane.activity
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "menu" {
        await draw(AnyView(MenuPanel().environmentObject(store)), nil, wait)
    } else if name == "add:result" {
        // The sheet's last step, with one server of three that still needs the person.
        let said = """
            office-vpn (key office), through ssh office-vpn-old:
            office-vpn: ssh office-vpn-old
            office-vpn: done; it accepts the key as root

            office-vpn-proxy (key office), through ssh office-vpn-proxy-old:
            office-vpn-proxy: ssh office-vpn-proxy-old
            office-vpn-proxy: done; it accepts the key as ubuntu

            office-web (key office), through ssh office-web-old:
            office-web: ssh office-web-old
            office-web: the line was written, but the server does not accept the key as root
            secondkey: the key's line is on the server, but the server refuses the key. Check that its sshd reads ~/.ssh/authorized_keys and accepts ecdsa-sha2-nistp256 keys
            secondkey: not done for office-web; run this again once that is fixed: secondkey import --plan FILE --install
            """
        let servers = ["office-vpn", "office-vpn-proxy", "office-web"].map { PlannedServer(name: $0, key: "office") }
        let view = VStack(alignment: .leading, spacing: 14) {
            Text("Add servers").font(.title2.weight(.semibold))
            InstallOutcome(servers: servers, out: Output(text: said, ok: false, running: false, commands: []), retry: {})
        }
        .padding(20)
        await draw(AnyView(view.environmentObject(store)), CGSize(width: 780, height: 600), wait)
    } else if name.hasPrefix("backup") {
        // The backup sheet on Telegram: backup, before anything is found; backup:start, a
        // bot nobody wrote to; backup:found, one chat; backup:several.
        let m = NotifyModel()
        m.kind = "telegram"
        m.token = "123456:made-up-made-up-made-up-made-up"
        let ann = TelegramChat(id: 123456789, name: "Ann Example @ann")
        switch name {
        case "backup:start": m.bot = TelegramBot(username: "my_key_bot", chats: [])
        case "backup:found": m.bot = TelegramBot(username: "my_key_bot", chats: [ann]); m.chat = "123456789"
        case "backup:several":
            m.bot = TelegramBot(username: "my_key_bot", chats: [ann, TelegramChat(id: -1001234, name: "Ops (a group)"), TelegramChat(id: 77, name: "")])
            m.chat = "123456789"
        default: break
        }
        await draw(AnyView(BackupSheet(m: m).environmentObject(store)), nil, wait)
    } else if name == "passkey:add" {
        await draw(AnyView(AddPasskeySheet().environmentObject(store)), nil, wait)
    } else if name == "update" {
        // What an older installed SecondKey shows, with a package that has no signature beside it.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("secondkey-pane-\(UUID().uuidString.prefix(8))")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let pkg = dir.appendingPathComponent("SecondKey-9.9.9.pkg")
        try? Data("not a package".utf8).write(to: pkg)
        let view = UpdateOffer(reason: "Update SecondKey to start and stop services from here.", package: pkg).padding(20)
        await draw(AnyView(view.environmentObject(store)), CGSize(width: 640, height: 220), wait)
    } else if name == "phone:add" {
        await draw(AnyView(AddPhoneSheet().environmentObject(store)), nil, wait)
    } else if name == "add:many" {
        // The last step for forty servers, six of them not done: the buttons must stay in
        // sight.
        let servers = (1...40).map { PlannedServer(name: "fleet-server-\($0)", key: "prod-fleet") }
        let said = servers.enumerated().map { i, s in
            i % 7 == 3 ? "\(s.name): not done; ssh \(s.name)-old could not log in" : "\(s.name): done; it accepts the key as root"
        }.joined(separator: "\n")
        let view = VStack(alignment: .leading, spacing: 14) {
            Text("Add servers").font(.title2.weight(.semibold))
            InstallOutcome(servers: servers, out: Output(text: said, ok: false, running: false, commands: []), retry: {})
        }
        .padding(20)
        await draw(AnyView(view.environmentObject(store)), CGSize(width: 780, height: 600), wait)
    } else if name.hasPrefix("times:") {
        // The sheet that changes a key's unlock times: times:NAME.
        guard let k = store.keys.first(where: { $0.name == String(name.dropFirst(6)) }) ?? store.keys.first else { return "no key to draw" }
        let s = KeyTimesState()
        s.start(k)
        await draw(AnyView(KeyTimesSheet(key: k, s: s).environmentObject(store)), nil, wait)
    } else if name.hasPrefix("untillocked:") {
        // The same sheet with "Until locked, up to 7 days" picked the other way from the key's:
        // untillocked:NAME.
        guard let k = store.keys.first(where: { $0.name == String(name.dropFirst(12)) }) ?? store.keys.first else { return "no key to draw" }
        let s = KeyTimesState()
        s.start(k)
        s.stay.toggle()
        await draw(AnyView(KeyTimesSheet(key: k, s: s).environmentObject(store)), nil, wait)
    } else if name.hasPrefix("users:") || name.hasPrefix("openonly:") {
        // The sheets that change who a key logs in as and who may ask: users:NAME, openonly:NAME.
        guard let k = store.keys.first(where: { $0.name == String(name.split(separator: ":")[1]) }) ?? store.keys.first else { return "no key to draw" }
        let s = KeySettingsState()
        s.users = k.usersDiffer ? "" : (k.users ?? []).joined(separator: ", ")
        s.openOnly = !(k.openOnly ?? false)
        let view: AnyView = name.hasPrefix("users:")
            ? AnyView(KeyUsersSheet(key: k, s: s).environmentObject(store))
            : AnyView(OpenOnlySheet(key: k, s: s).environmentObject(store))
        await draw(view, nil, wait)
    } else if name == "server:held" {
        // The part of a server's page for a name that means another place on this Mac.
        let r = ServerRecord(name: "nas", address: "203.0.113.9", port: 22, keys: ["fleet"], users: ["root"], generated: 0,
                             entries: [ServerEntry(alias: "nas", file: "/Users/ann/.ssh/config", line: 12, clash: false)],
                             held: "your own ssh config has it at 192.168.1.20:22 (/Users/ann/.ssh/config:12)", held_at: "203.0.113.9:22")
        await draw(AnyView(VStack(alignment: .leading, spacing: 18) {
            ServerCard(server: r, generatedFile: "")
            Panel(title: "Where it is written down") {
                Label(ServerWritten.warning(r) ?? "", systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
                ServerWritten(server: r, generatedFile: "")
                ServerUseName(server: r) {}
            }
            Spacer()
        }.padding(24).environmentObject(store)), CGSize(width: 760, height: 420), wait)
    } else if name.hasPrefix("remove:") {
        // The sheet that takes a server out of a key: remove:KEY:SERVER.
        let parts = name.split(separator: ":").map(String.init)
        guard let k = store.keys.first(where: { $0.name == (parts.count > 1 ? parts[1] : "") }) ?? store.keys.first else { return "no key to draw" }
        let server = parts.count > 2 ? parts[2] : k.hostNames.first ?? "web1"
        await draw(AnyView(RemoveServerSheet(key: k, server: server).environmentObject(store)), nil, wait)
    } else if name.hasPrefix("move:") {
        // The sheet that gives a server a key of its own: move:KEY:SERVER.
        let parts = name.split(separator: ":").map(String.init)
        guard let k = store.keys.first(where: { $0.name == (parts.count > 1 ? parts[1] : "") }) ?? store.keys.first else { return "no key to draw" }
        let server = parts.count > 2 ? parts[2] : k.hostNames.first ?? "web1"
        let s = MoveServerState()
        s.newName = MoveServer.proposedName(server, taken: store.keys.map(\.name))
        if MoveServer.alone(k) { s.target = MoveServer.targets(store.keys, from: k, server: server).first ?? "" }
        await draw(AnyView(MoveServerSheet(key: k, server: server, s: s).environmentObject(store)), nil, wait)
    } else if name.hasPrefix("refused:") {
        // A key's page after its server could not be taken out: refused:KEY.
        guard let k = store.keys.first(where: { $0.name == String(name.dropFirst(8)) }) ?? store.keys.first else { return "no key to draw" }
        let server = k.hostNames.first ?? "web1"
        store.outputs[k.name] = Output(text: "\(server): ssh root@\(server)\nPermission denied (publickey).\n\(server): not done (exit status 255)",
                                      ok: false, running: false, commands: [["key", "uninstall", k.name, server]], kind: .server,
                                      forceLabel: "Remove Anyway", forceServer: server)
        store.selection = k.name
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
        store.outputs[k.name] = nil
    } else if name == "keys:problem" || name == "cloud:problem" || name == "menu:problem" {
        // What an Unlock…, a Lock or a Connect started from a list could not do, under its row:
        // on Keys, on a card of Cloud, and in the menu.
        let key = name == "cloud:problem" ? "aws-prod" : "prod"
        store.notes[key] = Note(text: "The approval service did not answer. The key is as it was.", kind: .problem)
        defer { store.notes[key] = nil }
        if name == "menu:problem" {
            await draw(AnyView(MenuPanel().environmentObject(store)), nil, wait)
        } else {
            store.selection = name == "keys:problem" ? Pane.keys : Pane.cloud
            await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
        }
    } else if name.hasPrefix("installagain:") {
        // A key's page after its login users changed: what is left to do, with its button,
        // until it is done or closed. installagain:KEY.
        guard let k = store.keys.first(where: { $0.name == String(name.dropFirst(13)) }) ?? store.keys.first else { return "no key to draw" }
        store.notes[k.name] = Note(text: "Logs in as ubuntu, deploy, ci now. Install the key on its servers again for the new users.", kind: .next)
        defer { store.notes[k.name] = nil }
        store.selection = k.name
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name.hasPrefix("cancelled:") {
        // A key's page after the administrator dialog of its deletion was cancelled: cancelled:KEY.
        guard let k = store.keys.first(where: { $0.name == String(name.dropFirst(10)) }) ?? store.keys.first else { return "no key to draw" }
        store.outputs[k.name] = Output(text: "web-1: ssh root@web-1\nweb-1: the key's line is taken off\n\n" + Store.notFinished(k, "delete", ProvisionError.cancelled),
                                      ok: false, running: false, commands: [], kind: .remove)
        store.selection = k.name
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
        store.outputs[k.name] = nil
    } else if name.hasPrefix("mac:add") {
        // The sheet that adds a key on another Mac over ssh: mac:add (AWS), mac:add:servers,
        // mac:add:sign (a key that signs files, with its name and what it signs as).
        let mac = AgentMac(name: "mini", site: "https://mac-mini.example.ts.net:9443", agent: "air", allowed: true, reached: true)
        let kind: AddElsewhere = name == "mac:add:servers" ? .servers : name == "mac:add:sign" ? .sign : name == "mac:add:azure" ? .azure : name == "mac:add:digitalocean" ? .digitalocean : .aws
        await draw(AnyView(AddElsewhereSheet(mac: mac, kind: kind)), CGSize(width: 520, height: kind == .sign ? 500 : 390), wait)
    } else if name == "add:sign" {
        // The sheet for a key that signs files.
        await draw(AnyView(AddSignSheet().environmentObject(store)), nil, wait)
    } else if name == "add:sign:confirm" || name == "add:sign:done" {
        // After the key is made: the phone confirms it, then the line for those who check.
        let st = AddSignState()
        // The confirm step is drawn for the made-up key that waits to be confirmed.
        (st.name, st.namespace) = (name == "add:sign:done" ? "release" : "staging", "secondkey-release")
        st.phase = name == "add:sign:done" ? .done : .confirm
        await draw(AnyView(AddSignSheet(state: st).environmentObject(store)), nil, wait)
    } else if name == "add:aws" || name == "add:aws:key" {
        // The sheet for an AWS account; add:aws:key, to replace the access key of aws-prod.
        store.addAWSKey = name == "add:aws:key" ? "aws-prod" : nil
        await draw(AnyView(AddAWSSheet().environmentObject(store)), nil, wait)
    } else if name == "add:aws:confirm" || name == "add:aws:done" {
        // After the access key is stored: the phone confirms the new key, then what to do next.
        let st = AddAWSState()
        (st.name, st.region, st.account, st.identity) = ("staging", "eu-central-1", "111122223333", "arn:aws:iam::111122223333:user/deploy")
        st.phase = name == "add:aws:done" ? .done : .confirm
        await draw(AnyView(AddAWSSheet(state: st).environmentObject(store)), nil, wait)
    } else if name.hasPrefix("add:azure") {
        // The sheet for a sign-in to Azure: add:azure, before anyone signed in; add:azure:signed,
        // after, with the tenant Microsoft named; add:azure:confirm and add:azure:done, once the
        // sign-in is stored.
        let st = AddAzureState()
        if name != "add:azure" {
            st.signedIn = AzureSignedIn(state: "c3RhdGUtZm9yLWEtZHJhd2luZw", tenant: "11111111-2222-3333-4444-555555555555",
                                        identity: "dana@contoso.onmicrosoft.com", subject: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        }
        if name == "add:azure:confirm" { (st.name, st.phase) = ("staging", .confirm) }
        if name == "add:azure:done" { (st.name, st.phase) = ("azure-work", .done) }
        await draw(AnyView(AddAzureSheet(state: st).environmentObject(store)), nil, wait)
    } else if name.hasPrefix("add:digitalocean") {
        // The sheet for a DigitalOcean API token: add:digitalocean, before DigitalOcean is asked;
        // add:digitalocean:checked, after, with the team it named; add:digitalocean:key, to
        // replace the token of do-shop; add:digitalocean:confirm and :done, once it is stored.
        let st = AddDigitalOceanState()
        store.addDigitalOceanKey = name == "add:digitalocean:key" ? "do-shop" : nil
        if name != "add:digitalocean" && name != "add:digitalocean:key" {
            st.token = "dop_v1_" + String(repeating: "0", count: 64)
            (st.team, st.identity, st.checked) = ("66666666-7777-8888-9999-aaaaaaaaaaaa", "dana@example.com, team Web Shop", true)
        }
        if name == "add:digitalocean:confirm" { (st.name, st.phase) = ("staging", .confirm) }
        if name == "add:digitalocean:done" { (st.name, st.phase) = ("do-shop", .done) }
        await draw(AnyView(AddDigitalOceanSheet(state: st).environmentObject(store)), nil, wait)
        store.addDigitalOceanKey = nil
    } else if name == "digitalocean:empty" {
        // The page of a key for a DigitalOcean team that keeps no token yet.
        guard let before = store.keys.first(where: { $0.name == "do-shop" }) else { return "no key do-shop to draw" }
        store.probeKey("do-shop") { $0.cloud?.stored = false; $0.cloud?.identity = nil; $0.cloud?.keyId = nil }
        store.selection = "do-shop"
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
        store.probeKey("do-shop") { $0 = before }
    } else if name == "azure:empty" || name == "azure:signing" {
        // The page of a key for an Azure tenant that keeps no sign-in yet; azure:signing, one
        // with a sign-in under way in the browser.
        guard let before = store.keys.first(where: { $0.name == "azure-work" }) else { return "no key azure-work to draw" }
        if name == "azure:empty" { store.probeKey("azure-work") { $0.cloud?.stored = false; $0.cloud?.identity = nil } }
        if name == "azure:signing" { store.signingIn = ["azure-work"] }
        store.selection = "azure-work"
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
        store.probeKey("azure-work") { $0 = before }
        store.signingIn = []
    } else if name == "guide:open" {
        // The confirm guide of the first key that waits to be confirmed, with its fold open.
        guard let k = store.keys.first(where: { $0.status == "unconfirmed" }) else { return "no key waits to be confirmed" }
        probeGuideOpen = true
        defer { probeGuideOpen = false }
        store.selection = k.name
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "add:confirm" || name == "add:confirm:one" {
        // The Add servers sheet's confirm step: add:confirm, two new keys, one confirmed and one
        // that waits; add:confirm:one, one new key.
        let st = AddState()
        st.planKeys = name == "add:confirm" ? ["office", "staging"] : ["staging"]
        st.phase = .confirm
        await draw(AnyView(AddServersSheet(state: st).environmentObject(store)), CGSize(width: 780, height: 600), wait)
    } else if name == "add" || name == "add:git" {
        // The sheet reads the ssh configs when it opens, which takes longer than a pane.
        // add:git opens it on GitHub or GitLab.
        store.addPresetGit = name == "add:git"
        // A git host's first step is as tall as what it holds; the others have a fixed height.
        await draw(AnyView(AddServersSheet().environmentObject(store)), name == "add:git" ? nil : CGSize(width: 780, height: 600), max(wait, store.isLive ? 8 : 0))
    } else if let pane = panes[name] {
        store.selection = pane
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "key" || name.hasPrefix("key:") {
        // One key's page: the named key, or the first there is.
        let wanted = name.hasPrefix("key:") ? String(name.dropFirst(4)) : store.keys.first?.name
        guard let key = wanted, store.keys.contains(where: { $0.name == key }) else {
            return "no key \(wanted ?? "at all") to draw; there are: \(store.keys.map(\.name).joined(separator: ", "))"
        }
        store.selection = key
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "agent:services" {
        // The Services page with its services running and the three cards shown.
        ServicesShown.openAtFirst = true
        defer { ServicesShown.openAtFirst = false; store.services = [] }
        store.services = [ServiceInfo(name: "signer", installed: true, running: true, pid: 411),
                          ServiceInfo(name: "web", installed: true, running: true, pid: 412),
                          ServiceInfo(name: "agent", installed: true, running: true, pid: 413)]
        store.selection = Pane.mac
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "search" || name.hasPrefix("search:") {
        // What the window's search finds for "web", or for what follows.
        store.selection = Pane.keys
        store.query = name.hasPrefix("search:") ? String(name.dropFirst(7)) : "web"
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
        store.query = ""
    } else if name.hasPrefix("details:") {
        // A key's page with its Details open.
        let key = String(name.dropFirst(8))
        guard store.keys.contains(where: { $0.name == key }) else { return "no key \(key) to draw" }
        KeyDetailsState.openAtFirst = true
        defer { KeyDetailsState.openAtFirst = false }
        store.selection = key
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "servers:search" || name.hasPrefix("servers:search:") {
        // The Servers page with something typed in its search: "web", or what follows.
        store.selection = Pane.servers
        store.query = name.hasPrefix("servers:search:") ? String(name.dropFirst(15)) : "web"
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else if name == "server" || name.hasPrefix("server:") {
        // One server's page: the named server, or the first server of the first key.
        let wanted = name.hasPrefix("server:") ? String(name.dropFirst(7)) : store.keys.first(where: { !$0.isGit })?.hostNames.first
        guard let server = wanted else { return "no server to draw" }
        store.selection = Pane.server(server)
        await draw(AnyView(MainWindow().environmentObject(store)), window, wait)
    } else {
        return "no pane called \(name); there are: menu keys servers git cloud signing map passkeys passkeys:offered passkeys:approver passkeys:setup passkeys:accept unlock:NAME agent services settings settings:notifications settings:notifications:many notify:site notify:stop menu:approver mac mac:wait map:approver map:both touchid touchid:git touchid:mac touchid:shorter touchid:sign add add:git add:aws add:aws:key add:aws:confirm add:aws:done add:azure add:azure:signed add:azure:confirm add:azure:done azure:empty azure:signing touchid:azure mac:add:azure add:digitalocean add:digitalocean:checked add:digitalocean:key add:digitalocean:confirm add:digitalocean:done digitalocean:empty touchid:digitalocean mac:add:digitalocean add:sign add:sign:confirm add:sign:done add:confirm add:confirm:one guide:open mac:add:sign add:result add:many passkey:add phone:add backup backup:start backup:found backup:several key key:NAME times:NAME users:NAME openonly:NAME untillocked:NAME remove:KEY:SERVER move:KEY:SERVER refused:KEY cancelled:KEY server server:NAME servers:search servers:search:TEXT"
    }
    return nil
}
