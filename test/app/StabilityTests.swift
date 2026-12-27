// What keeps the app answering and its lists right when something is slow, doubled or wrong: a
// request that waits, a name twice, a time that is none, a command that never starts.

import AppKit
import Foundation
import LocalAuthentication

// Holds an answer of the fake agent back until a test lets it go.
final class Gate: @unchecked Sendable {
    private let held = DispatchSemaphore(value: 0)
    func wait() { held.wait() }
    func open(_ n: Int = 1) { for _ in 0..<n { held.signal() } }
}

// Waits for something that happens on another thread, for at most ten seconds.
@MainActor
func until(_ what: String, _ done: () -> Bool) async throws {
    for _ in 0..<1000 {
        if done() { return }
        try await Task.sleep(for: .milliseconds(10))
    }
    throw Stop(description: "never happened: \(what)")
}

@MainActor
func stabilityTests() async {
    await Tests.run("unlocks left waiting for an approval hold up neither a lock nor a read") {
        // Three times as many as the Mac has processors: fewer calls than that once took every
        // thread there was for a call, and Lock then seemed dead until one of them gave up.
        let n = ProcessInfo.processInfo.activeProcessorCount * 3
        let gate = Gate()
        let agent = try FakeAgent { op, _ in
            switch op {
            case "unlock":
                gate.wait()
                return .json(["error": "the request was withdrawn"])
            case "lock": return .json(["status": "locked"])
            default: return .json(mixedStatus)
            }
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        let asks = (0..<n).map { i in Task { await s.requestUnlock(key: "key\(i)", seconds: 900) } }
        try await until("every unlock was asked of the agent") { agent.requests("unlock").count == n }
        let start = Date()
        await s.lock(key: "home")
        expectEqual(agent.requests("lock").count, 1)
        expectEqual(s.notes["home"]?.text, "Locked.")
        expect(Date().timeIntervalSince(start) < 5, "the lock took \(Date().timeIntervalSince(start)) s behind \(n) waiting unlocks")
        gate.open(n)
        for a in asks { await a.value }
        expectEqual(s.busy, [], "and each unlock ended when its answer came")
    }

    await Tests.run("a read asked for while one is under way is followed by one more") {
        let gate = Gate()
        let reads = Counter()
        let agent = try FakeAgent { op, _ in
            if op == "status", reads.next() == 1 { gate.wait() }
            return .json(mixedStatus)
        }
        defer { agent.stop() }
        let s = store(agent)
        let first = Task { await s.refresh() }
        try await until("the first read is at the agent") { agent.requests("status").count == 1 }
        // What a lock does when it is done: it must not be lost because a read is under way,
        // or the key shows unlocked beside "Locked." until the next read by the clock.
        await s.refresh()
        expectEqual(agent.requests("status").count, 1, "not two reads at once")
        gate.open()
        await first.value
        try await until("one more read followed") { agent.requests("status").count == 2 }
    }

    await Tests.run("a name twice in a status is one row, for keys, passkeys, other Macs and their keys") {
        let mac: [String: Any] = ["name": "mini", "allowed": true, "reached": true,
                                  "keys": [["name": "fleet", "servers": ["web1"]], ["name": "fleet", "servers": ["web2"]]]]
        let agent = try FakeAgent(["status": [
            "keys": [agentKey("prod"), agentKey("prod", hosts: ["other"]), agentKey("home")],
            "accepts": [["approver": "owner", "code": "4F2A-91C7"], ["approver": "owner", "code": "4F2A-91C7"]],
            "macs": [mac, mac],
        ]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        expectEqual(s.keys.map(\.name), ["home", "prod"])
        expectEqual(s.keys.last?.hostNames, ["web1"], "the first of the two stands")
        expectEqual(s.accepts.count, 1)
        expectEqual(s.macs.map(\.name), ["mini"])
        expectEqual(s.macs.first?.keys?.map(\.name), ["fleet"])
        expectEqual([3, 1, 3, 2, 1].once { $0 }, [3, 1, 2])
    }

    await Tests.run("a git key with two addresses of one site is one search result, and no two results share an id") {
        let json: [String: Any] = ["keys": [
            ["name": "gh", "users": ["git"], "status": "ready", "unlocked": false,
             "hosts": [["name": "github.com", "address": "github.com", "port": 22], ["name": "ssh.github.com", "address": "ssh.github.com", "port": 443]]],
            agentKey("prod", hosts: ["web1", "web2"]),
        ]]
        let keys = try AgentClient.decode(JSONSerialization.data(withJSONObject: json)).keys ?? []
        let hits = Search.hits("gh", keys: keys, macs: [])
        expectEqual(hits.filter { $0.kind == .git }.map(\.title), ["GitHub"])
        for q in ["gh", "web", "prod", "e", "s"] {
            let ids = Search.hits(q, keys: keys, macs: []).map(\.id)
            expectEqual(ids.count, Set(ids).count, "ids for \(q)")
        }
    }

    await Tests.run("a time that is no time is read as none, and an extreme one ends nothing") {
        for bad in ["99999999999999999999h", "1e400h", "9999999999999s", "-5m"] {
            expectEqual(parseGoDuration(bad), nil, bad)
        }
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        expectEqual(agoText(1_800_000_000 - 120, now: now), "2 min ago")
        expectEqual(agoText(.max, now: now), "just now", "a time far ahead")
        expectContains(agoText(.min, now: now), "days ago")
    }

    await Tests.run("the Activity of another key that cannot be read does not stand under that key's name") {
        let story: [String: Any] = ["id": "0123456789ab", "time": 1_700_000_000, "agent": "mac", "user": "root", "mode": "key", "hosts": ["web1"],
                                    "key": "prod", "status": "ended", "approver": "ann", "passkey": true, "granted": 600, "signatures": 2]
        let agent = try FakeAgent { op, req in
            guard op == "activity" else { return .json(["status": "ok", "keys": []]) }
            if req["key"] as? String == "home" { return .json(["error": "broker not reachable"]) }
            return .json(["status": "ok", "activity": ["stories": [story], "keys": ["home", "prod"]]])
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.readActivity()
        expectEqual(s.activity?.stories.count, 1)
        s.activityKey = "home"
        await s.readActivity()
        expectEqual(s.activityError, "broker not reachable")
        expect(s.activity == nil, "the requests of every key are still shown, under home")
        expect(!s.activityLoading, "and it reads no more")
    }

    await Tests.run("a Touch ID window that closes ends its wait for a finger") {
        let agent = try FakeAgent(["status": mixedStatus])
        defer { agent.stop() }
        let s = store(agent)
        let p = try JSONDecoder().decode(TouchIDPrompt.self, from: Data(#"""
            {"id": "req-1", "key": "prod", "for": "Terminal", "duration": "30m0s", "users": "root", "intent": "approve", "nonce": "AAAA", "blob": "AAAA"}
            """#.utf8))
        let w = TouchIDWindow(store: s, prompt: p)
        let la = try require(w.attempt?.la, "the touch the window waits for")
        w.windowWillClose(Notification(name: NSWindow.willCloseNotification))
        var why: NSError?
        expect(!la.canEvaluatePolicy(.deviceOwnerAuthentication, error: &why), "the context still takes a touch")
        expectEqual(why?.code, LAError.invalidContext.rawValue, "why it takes none")
    }

    await Tests.run("a server with no keys or users from Go, written as null, does not fail the list") {
        let list = try JSONDecoder().decode([ServerRecord].self, from: Data(#"""
            [{"name": "web1", "address": "10.0.0.1", "port": 22, "keys": null, "users": null, "generated": 0},
             {"name": "web2", "address": "10.0.0.2", "port": 22, "keys": ["prod"], "users": ["root"], "generated": 1}]
            """#.utf8))
        expectEqual(list.map(\.name), ["web1", "web2"])
        expectEqual(list[0].keys, [])
        expectEqual(list[0].users, [])
    }

    await Tests.run("a key unlocked for one app can still be unlocked for every program, and one that is or was asked for all cannot again") {
        func key(_ extra: [String: Any]) throws -> AgentKey {
            let data = try JSONSerialization.data(withJSONObject: ["keys": [agentKey("prod", extra)]])
            return try require(AgentClient.decode(data).keys?.first, "a key")
        }
        expect(try !key([:]).openForAll, "locked")
        expect(try !key(["unlocked": true, "unlocks": [["grant": "g1", "left": 600, "for": "Claude Code"]]]).openForAll, "unlocked for one app")
        expect(try key(["unlocked": true, "unlocks": [["grant": "g1", "left": 600, "for": "Claude Code"], ["grant": "g2", "left": 600]]]).openForAll, "unlocked for all")
        expect(try key(["waiting": [["id": "r1"]]]).openForAll, "asked for all and waiting")
        expect(try !key(["waiting": [["id": "r1", "for": "Terminal"]]]).openForAll, "one app waits")
    }

    await Tests.run("the Touch ID window says a request for 7 days as until locked, and other times as times") {
        expectEqual(TouchIDPromptView.timeWords("168h0m0s"), "Until locked, up to 7 days")
        expectEqual(TouchIDPromptView.timeWords("24h0m0s"), "24 h")
        expectEqual(TouchIDPromptView.timeWords("30m0s"), "30 min")
    }

    await Tests.run("adding a DigitalOcean token is busy from the first moment: a second Add Key does nothing while the first runs") {
        let team = "66666666-7777-8888-9999-aaaaaaaaaaaa"
        let who = try JSONSerialization.data(withJSONObject: ["cloud": ["cloud": "digitalocean", "account": team, "identity": "dana@example.com", "key_id": "0a1b"]])
        let gate = Gate()
        let adding = Flag()
        let agent = try FakeAgent { op, _ in
            if op == "cloud.who" { return .raw(who) }
            if op == "status", adding.isSet { gate.wait() }
            return .json(["status": "ok", "keys": []])
        }
        defer { agent.stop() }
        let s = store(agent)
        var dialogs = 0
        s.asRoot = { _, _ in dialogs += 1; return "" }
        let dir = try shortTempDir()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let a = AddDigitalOceanState()
        a.planPath = dir + "/plan.json"
        a.token = "dop_v1_" + String(repeating: "a1", count: 32)
        await a.check(s)
        expect(a.checked && a.doing == nil, "checked, and idle again")
        adding.set()
        let first = Task { await a.add(s) }
        // The administrator said yes, and the read that follows is under way.
        try await until("the first add reads the keys") { dialogs == 1 && agent.requests("status").count >= 1 }
        expect(a.doing != nil, "the sheet is busy in the middle of the add")
        await a.add(s)
        expectEqual(dialogs, 1, "a second Add Key asked for no second administrator dialog")
        expect(a.doing != nil, "and did not end the first one's busy state")
        gate.open(8)
        await first.value
        expectEqual(a.doing, nil)
    }

    await Tests.run("the map's lines move only for a key that is unlocked or waited for, in the window a person is at") {
        expect(Edges.moves([.locked, .open], windowIsKey: true, reduceMotion: false), "an unlocked key, in the front window")
        expect(Edges.moves([.waiting], windowIsKey: true, reduceMotion: false), "a request that waits")
        expect(!Edges.moves([.locked, .inactive, .broken], windowIsKey: true, reduceMotion: false), "nothing to move")
        // A key can stay unlocked for days: a window left open behind others draws once.
        expect(!Edges.moves([.open], windowIsKey: false, reduceMotion: false), "a window nobody is at")
        expect(!Edges.moves([.open], windowIsKey: true, reduceMotion: true), "Reduce Motion")
    }

    await Tests.run("the time the views show moves each second only while a time left shows seconds") {
        expectEqual(Store.shownEvery(lefts: []), 60, "nothing unlocked")
        expectEqual(Store.shownEvery(lefts: [6 * 86400]), 60, "a key unlocked for days shows days and hours")
        expectEqual(Store.shownEvery(lefts: [6 * 86400, 600]), 1, "one that locks in ten minutes counts down")
        expectEqual(Store.shownEvery(lefts: [-3]), 1, "one past its time")
    }

    await Tests.run("the search is one field: on Servers it narrows the list and is kept while a server is open, and elsewhere going to a page ends it") {
        let agent = try FakeAgent(["status": mixedStatus])
        defer { agent.stop() }
        let s = store(agent)
        s.selection = Pane.servers
        s.query = "web"
        s.selection = Pane.server("web1")
        expectEqual(s.query, "", "a server's page is not a search result")
        s.selection = Pane.servers
        expectEqual(s.query, "web", "Back finds the list as it was left")
        s.selection = Pane.keys
        expectEqual(s.query, "")
        s.selection = Pane.servers
        expectEqual(s.query, "", "and coming from another page, the whole list")
        s.query = "web"
        s.selection = Pane.server("web1")
        s.selection = Pane.keys
        s.selection = Pane.servers
        expectEqual(s.query, "", "kept only for Back from the server")
    }

    await Tests.run("an unlock from the app starts at one time for Connect and for Unlock, the key's own default or the one in General") {
        UserDefaults.standard.set(1800, forKey: "connectSeconds")
        defer { UserDefaults.standard.removeObject(forKey: "connectSeconds") }
        for (usual, want) in [(nil, 1800), (3600, 3600), (300, 300)] as [(Int?, Int)] {
            let connect = Program.connectArgs(key: "prod", server: "web1", user: nil, limit: 7200, usual: usual)[6]
            expectEqual(connect, "\(want / 60)m", "Connect")
            expectEqual(unlockDefault(unlockTimes(limit: 7200, usual: usual), usual: usual, preferred: Prefs.connectSeconds), want, "Unlock…")
        }
    }

    await Tests.run("iTerm2 is asked by a program of its own, with only a plain path in the words, and opening the file is the way left") {
        let source = try require(TerminalApp.iTermSource("com.googlecode.iterm2", "/tmp/secondkey-app/secondkey-1a2b3c4d.command"), "the words")
        expectContains(source, #"tell application id "com.googlecode.iterm2""#)
        expectContains(source, #"write text "exec '/tmp/secondkey-app/secondkey-1a2b3c4d.command'""#)
        for bad in ["/tmp/a b.command", "/tmp/a'b", "/tmp/a\"b", "/tmp/$(id)", ""] {
            expect(TerminalApp.iTermSource("com.googlecode.iterm2", bad) == nil, "words for \(bad)")
        }
        expect(TerminalApp.iTermSource("x\" & (do shell script \"id\")", "/tmp/a") == nil, "an app id that is none")
        var failed = 0, onMain = true
        TerminalApp.runScript("x", with: "/usr/bin/false") { failed += 1; onMain = onMain && Thread.isMainThread }
        TerminalApp.runScript("x", with: "/nonexistent/osascript") { failed += 1; onMain = onMain && Thread.isMainThread }
        TerminalApp.runScript("x", with: "/usr/bin/true") { failed += 100 }
        try await until("the two that could not run said so") { failed >= 2 }
        try await Task.sleep(for: .milliseconds(300))
        expectEqual(failed, 2, "and the one that ran did not")
        expect(onMain, "on the main thread, where the file is opened instead")
    }

    await Tests.run("a package on this Mac is looked for off the main thread") {
        let onMain = Flag()
        let found = URL(fileURLWithPath: "/tmp/SecondKey-v1.2.3.pkg")
        let state = OfferState()
        let got = await state.first(nil) {
            if Thread.isMainThread { onMain.set() }
            return [found]
        }
        expectEqual(got, found)
        expect(!onMain.isSet, "Downloads was listed on the main thread, where macOS's question would hold the window")
        let given = URL(fileURLWithPath: "/tmp/SecondKey-v9.pkg")
        let none = await state.first(given) { onMain.set(); return [] }
        expectEqual(none, given, "a package that was given is the one offered")
        expect(!onMain.isSet, "and nothing is looked for")
    }

    await Tests.run("a command that waits for a person ends when the app quits, another runs on, and one that cannot start answers once") {
        let dir = try shortTempDir()
        defer { Program.installed = "/nonexistent/secondkey"; try? FileManager.default.removeItem(atPath: dir) }
        let path = dir + "/secondkey"
        // exec: the program itself is what waits, as the installed secondkey is.
        try "#!/bin/sh\necho started >> '\(dir)/log'\nexec sleep \"$1\"\n".write(toFile: path, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path)
        Program.installed = path
        let start = Date()
        let waits = Task { await Program.runSplit(["60"], socket: dir + "/a.sock", timeout: 120, endAtQuit: true) { _ in } }
        let works = Task { await Program.runSplit(["2"], socket: dir + "/a.sock", timeout: 120) { _ in } }
        try await until("both started") { ((try? String(contentsOfFile: dir + "/log", encoding: .utf8)) ?? "").components(separatedBy: "started").count == 3 }
        RunningCommand.stopAtQuit()
        let ended = await waits.value
        expect(!ended.ok, "the sign-in that waited was not ended")
        expect(Date().timeIntervalSince(start) < 30, "it ran to its end")
        let done = await works.value
        expect(done.ok, "a command that works for the person was ended too")
        // A folder is executable and no program: it cannot be started.
        Program.installed = dir
        let never = await Program.runSplit(["x"], socket: dir + "/a.sock", timeout: 5) { _ in }
        expect(!never.ok && !never.err.isEmpty, "a command that cannot start: \(never)")
        let neither = await Program.run(["x"], socket: dir + "/a.sock", timeout: 5)
        expect(!neither.ok && !neither.output.isEmpty, "the same with its output in one: \(neither)")
    }
}
