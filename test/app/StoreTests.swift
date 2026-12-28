// The app's state (Store) against a fake local agent: what it asks, and what it shows of the
// answers. No administrator dialog, Touch ID, window or notification: the store is given
// recorders for those.

import CryptoKit
import Foundation
import LocalAuthentication

@MainActor
func store(_ agent: FakeAgent, approveOn: ApproveOn = .phone) -> Store {
    UserDefaults.standard.set(approveOn.rawValue, forKey: "approveOn")
    let s = Store(client: agent.client, live: false)
    s.touchIDSign = { _, _, _ in throw Stop(description: "a test asked Touch ID to sign without saying how") }
    s.asRoot = { _, _ in throw Stop(description: "a test ran something as root without saying how") }
    return s
}

// The status of a Mac with three keys: home locked, prod unlocked for two programs with a
// request waiting, staging waiting for the phone.
let mixedStatus: [String: Any] = [
    "agent": "mac", "site": "https://mac.example.ts.net", "accepts": [["approver": "owner", "code": "4F2A-91C7"]],
    "keys": [
        agentKey("staging", ["pending": "req-s", "waiting": [["id": "req-s", "for": "Terminal"]]]),
        agentKey("prod", hosts: ["web1", "web2"], [
            "unlocked": true, "grant": "g1", "left": 600, "for": "Claude Code",
            "unlocks": [["grant": "g1", "left": 600, "for": "Claude Code"], ["grant": "g2", "left": 300, "only": ["web2"], "for": "Terminal"]],
            "pending": "req-p", "waiting": [["id": "req-p", "for": "T3 Code"]],
        ]),
        agentKey("home"),
    ],
]

struct RootCall {
    let program: String
    let script: String
}

@MainActor
func storeTests() async {
    await Tests.run("a refresh shows the keys in name order, every unlock and every request that waits") {
        let agent = try FakeAgent(["status": mixedStatus])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        expectEqual(s.problem, nil)
        expect(s.loaded, "loaded")
        expectEqual(s.keys.map(\.name), ["home", "prod", "staging"])
        expectEqual(s.unlocks.map(\.unlock.grant), ["g1", "g2"])
        expectEqual(s.unlocks.map(\.unlock.who), ["Claude Code", "Terminal"])
        expectEqual(s.waitingRequests.map(\.request.id), ["req-p", "req-s"])
        expectEqual(s.unlockedKeys.map(\.name), ["prod"])
        expectEqual(s.pendingKeys.map(\.name), ["prod", "staging"])
        expectEqual(s.site, "https://mac.example.ts.net")
        expectEqual(s.accepts.map(\.approver), ["owner"])
        expectEqual(agent.ops.first, "status")
    }

    await Tests.run("a Mac with nothing yet opens on Setup, and going to a page ends a search") {
        let agent = try FakeAgent(["status": ["site": "https://mac.example.ts.net", "keys": []]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        expectEqual(s.selection, Pane.setup)
        expect(s.setupShown && s.setupLeft > 0, "the sidebar has the row, with what is left")
        s.query = "web"
        s.selection = Pane.servers
        expectEqual(s.query, "", "the results stood in place of the page")
        s.doSetup(SetupStep(id: "notify", title: "", detail: "", state: .todo))
        expectEqual(s.selection, Pane.notifications)
        s.doSetup(SetupStep(id: "iphone", title: "", detail: "", state: .optional))
        expect(s.showAddPhone, "the sheet the toolbar's Add opens")
        s.selection = Pane.setup
        s.hideSetup()
        expectEqual(s.selection, Pane.keys)
        expect(s.setupShown, "hidden, but steps are still needed")
        UserDefaults.standard.removeObject(forKey: Setup.hiddenPref)
    }

    await Tests.run("a server's page stays open across a refresh, and a page for nothing goes back to Keys") {
        let agent = try FakeAgent(["status": mixedStatus])
        defer { agent.stop() }
        let s = store(agent)
        s.selection = Pane.server("web1")
        await s.refresh()
        expectEqual(s.selection, Pane.server("web1"))
        expectEqual(Pane.serverName(s.selection), "web1")
        s.selection = "no-such-key"
        await s.refresh()
        expectEqual(s.selection, Pane.keys)
        expectEqual(Pane.serverName(Pane.keys), nil)
        expectEqual(Pane.serverName("__server:"), nil, "a server's page names a server")
    }

    await Tests.run("the map shows a key's many locked servers as one box, and each one again when it is opened") {
        let many = (1...8).map { "fleet\($0)" }
        let agent = try FakeAgent(["status": ["keys": [agentKey("fleet", hosts: many + ["shared"]), agentKey("small", hosts: ["web1", "shared"])]]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        @MainActor func layout(_ open: Set<String>) -> Layout {
            Layout(store: s, width: 900, macW: 220, keyW: 260, serverW: 250, keyRow: 46, serverRow: 58, expanded: open)
        }
        let folded = await layout([])
        expectEqual(folded.groups.map(\.count), [8], "the eight only fleet opens")
        expectEqual(folded.servers.map(\.name).sorted(), ["shared", "web1"], "a server of two keys stays by itself")
        let opened = await layout(["fleet"])
        expectEqual(opened.servers.count, 10)
        expectEqual(opened.groups.first?.expanded, true)
    }

    await Tests.run("the menu's summary counts unlocked keys first, then waiting, then says all locked") {
        @MainActor func summary(_ keys: [[String: Any]]) async throws -> String {
            let agent = try FakeAgent(["status": ["keys": keys]])
            defer { agent.stop() }
            let s = store(agent)
            await s.refresh()
            return s.menuSummary
        }
        let unlocked = agentKey("a", ["unlocked": true, "grant": "g", "left": 60])
        let waiting = agentKey("b", ["pending": "r"])
        let locked = agentKey("c")
        expectEqual(try await summary([unlocked, waiting, locked]), "1 key unlocked")
        expectEqual(try await summary([unlocked, agentKey("d", ["unlocked": true, "grant": "h", "left": 60]), waiting]), "2 keys unlocked")
        expectEqual(try await summary([waiting, locked]), "Waiting for approval")
        expectEqual(try await summary([locked]), "All locked")
        expectEqual(try await summary([]), "")
    }

    await Tests.run("Lock Key sends lock with the key's name and says it is locked") {
        let agent = try FakeAgent(["status": mixedStatus, "lock": ["status": "locked"]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        await s.lock(key: "home")
        let locks = agent.requests("lock")
        expectEqual(locks.count, 1)
        expectEqual(locks.first?["key"] as? String, "home")
        expect(locks.first?["id"] == nil, "no id: the whole key")
        expectEqual(s.notes["home"]?.text, "Locked.")
        expectEqual(s.notes["home"]?.kind, .done)
        expectEqual(agent.ops.last, "status", "it reads again after")
        expect(!s.busy.contains("home"), "the key is not left busy")
    }

    await Tests.run("Lock key on a key that only waits says the request was withdrawn") {
        let agent = try FakeAgent(["status": mixedStatus, "lock": ["status": "locked"]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        await s.lock(key: "staging")
        expectEqual(s.notes["staging"]?.text, "The request was withdrawn.")
    }

    await Tests.run("Withdraw sends lock with the request's id only, and says it was withdrawn") {
        let agent = try FakeAgent(["status": mixedStatus, "lock": ["status": "locked"]])
        defer { agent.stop() }
        let s = store(agent)
        await s.lock(key: "prod", id: "req-p", wasPending: true)
        let lock = try require(agent.requests("lock").first, "a lock request")
        expectEqual(lock["id"] as? String, "req-p")
        expect(lock["key"] == nil, "no key: the other unlocks of prod stay")
        expectEqual(s.notes["prod"]?.text, "The request was withdrawn.")
    }

    await Tests.run("Lock on one unlock locks it for that program only") {
        let agent = try FakeAgent(["lock": ["status": "locked"]])
        defer { agent.stop() }
        let s = store(agent)
        await s.lock(key: "prod", id: "g2", wasPending: false)
        expectEqual(agent.requests("lock").first?["id"] as? String, "g2")
        expectEqual(s.notes["prod"]?.text, "Locked for that program.")
    }

    await Tests.run("an error from the agent becomes a problem note on the key, not a crash") {
        let agent = try FakeAgent(["lock": ["error": "no key named prod on this Mac"]])
        defer { agent.stop() }
        let s = store(agent)
        await s.lock(key: "prod")
        expectEqual(s.notes["prod"]?.text, "no key named prod on this Mac")
        expectEqual(s.notes["prod"]?.kind, .problem)
    }

    await Tests.run("a warning with a lock is shown as a problem, starting with a capital") {
        let agent = try FakeAgent(["lock": ["status": "locked", "warning": "the broker was not told; it will forget the grant by itself"]])
        defer { agent.stop() }
        let s = store(agent)
        await s.lock(key: "prod")
        expectEqual(s.notes["prod"]?.text, "The broker was not told; it will forget the grant by itself")
        expectEqual(s.notes["prod"]?.kind, .problem)
    }

    await Tests.run("an error in the status is the app's problem, and the keys read before stay") {
        let reads = Counter()
        let agent = try FakeAgent { op, _ in
            guard op == "status" else { return .json(["status": "ok"]) }
            return reads.next() == 1 ? .json(mixedStatus) : .json(["error": "the broker did not answer"])
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        await s.refresh()
        expectEqual(s.problem, "the broker did not answer")
        expectEqual(s.keys.count, 3)
    }

    await Tests.run("an agent that is not there is shown as not running, with where the app looked") {
        let dir = try shortTempDir()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let s = Store(client: AgentClient(path: dir + "/none.sock"), live: false)
        await s.refresh()
        expect(s.loaded, "loaded, so the menu shows it")
        expectContains(s.problem, "SecondKey is not running on this Mac, or not at \(dir)/none.sock")
        expectEqual(s.keys.count, 0)
    }

    await Tests.run("a reply that is not JSON is said to be unreadable") {
        let agent = try FakeAgent { _, _ in .raw(Data("<html>".utf8)) }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        expectContains(s.problem, "SecondKey sent a reply this app cannot read")
    }

    await Tests.run("an agent that hangs up is said to have closed the connection, with the likely reason") {
        let agent = try FakeAgent { _, _ in .hangUp }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        expectContains(s.problem, "closed the connection")
        expectContains(s.problem, "another account")
    }

    await Tests.run("Lock all is one request, and each key it names gets its own note") {
        let agent = try FakeAgent(["lock.all": ["keys": [agentKey("prod", ["unlocked": true]), agentKey("staging", ["pending": "r"])]]])
        defer { agent.stop() }
        let s = store(agent)
        await s.lockAll()
        expectEqual(agent.requests("lock.all").count, 1)
        expectEqual(agent.requests("lock").count, 0)
        expectEqual(s.notes["prod"]?.text, "Locked.")
        expectEqual(s.notes["staging"]?.text, "The request was withdrawn.")
    }

    await Tests.run("Forget the access key sends cloud.remove for that key and says it still works at AWS") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        await s.forgetAccessKey("aws-prod")
        expectEqual(agent.requests("cloud.remove").first?["key"] as? String, "aws-prod")
        expectContains(s.notes["aws-prod"]?.text, "It still works at AWS")
    }

    await Tests.run("turning Touch ID off sends touchid.remove, and the agent's refusal is shown") {
        let agent = try FakeAgent(["touchid.remove": ["error": "Touch ID is not on"]])
        defer { agent.stop() }
        let s = store(agent)
        await s.setTouchID(false)
        expectEqual(agent.requests("touchid.remove").count, 1)
        expectEqual(s.touchIDError, "Touch ID is not on")
    }

    await Tests.run("the approval pages open only at an http or https address") {
        let good = try FakeAgent(["status": ["site": "https://mac.example.ts.net", "keys": []]])
        defer { good.stop() }
        let s = store(good)
        await s.refresh()
        s.openSite()
        expectEqual(TestRecord.opened.map(\.absoluteString), ["https://mac.example.ts.net"])
        s.openNotificationsPage()
        expectEqual(TestRecord.opened.last?.absoluteString, "https://mac.example.ts.net/notifications", "where notifications are stopped, with a passkey")
        let bad = try FakeAgent(["status": ["site": "file:///etc/passwd", "keys": []]])
        defer { bad.stop() }
        let t = store(bad)
        await t.refresh()
        t.openSite()
        t.openSite(of: AgentMac(name: "mini", site: "javascript:alert(1)", allowed: true, reached: true))
        t.openNotificationsPage()
        expectEqual(TestRecord.opened.count, 2, "nothing more opened")
    }

    await Tests.run("the Activity page reads this Mac's requests through the agent, of one key when one is picked, and only reads") {
        let story: [String: Any] = ["id": "0123456789ab", "time": 1_700_000_000, "agent": "mac", "user": "root", "mode": "key", "hosts": ["web1"],
                                    "key": "prod", "status": "ended", "approver": "ann", "passkey": true, "granted": 600, "signatures": 2]
        let agent = try FakeAgent { op, req in
            guard op == "activity" else { return .json(["status": "ok", "site": "https://mac.example.ts.net", "keys": []]) }
            if req["key"] as? String == "home" { return .json(["status": "ok", "activity": ["stories": [], "keys": ["home", "prod"]]]) }
            return .json(["status": "ok", "activity": ["stories": [story], "more": true, "keys": ["home", "prod"]]])
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        let sent = agent.ops.count
        await s.readActivity()
        expectEqual(s.activityError, nil)
        expectEqual(s.activity?.stories.map(\.key), ["prod"])
        expectEqual(s.activity?.more, true, "older requests are on the approval site")
        expectEqual(s.activity?.keys, ["home", "prod"])
        expect(agent.requests("activity").first?["key"] == nil, "every key, when none is picked")
        // One key picked: the agent is asked for that key, and the answer stands in place of the last.
        s.activityKey = "home"
        await s.readActivity()
        expectEqual(agent.requests("activity").last?["key"] as? String, "home")
        expectEqual(s.activity?.stories.count, 0)
        // The page asks for nothing but the reading, and opens the site's page where the rest is.
        // (The store's own reading of the agent's details may fall in between.)
        expectEqual(agent.ops.dropFirst(sent).filter { $0 != "info" && $0 != "status" }, ["activity", "activity"], "what reading the Activity asks of the agent")
        let before = TestRecord.opened.count
        s.openActivityPage()
        expectEqual(TestRecord.opened.last?.absoluteString, "https://mac.example.ts.net/activity")
        expectEqual(TestRecord.opened.count, before + 1)
    }

    await Tests.run("an Activity that cannot be read says why and keeps what was shown") {
        let reads = Counter()
        let agent = try FakeAgent { op, _ in
            guard op == "activity" else { return .json(["status": "ok", "site": "file:///etc/passwd", "keys": []]) }
            switch reads.next() {
            case 1: return .json(["status": "ok", "activity": ["stories": [], "keys": ["prod"]]])
            case 2: return .json(["error": "broker not reachable"])
            default: return .json(["status": "ok"])
            }
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        await s.readActivity()
        expectEqual(s.activity?.keys, ["prod"])
        await s.readActivity()
        expectEqual(s.activityError, "broker not reachable")
        expectEqual(s.activity?.keys, ["prod"], "what was read before stays")
        // An agent from before the Activity answers with none.
        await s.readActivity()
        expectEqual(s.activityError, "The installed SecondKey is older than this app and keeps no Activity for it. Update SecondKey.")
        let before = TestRecord.opened.count
        s.openActivityPage()
        expectEqual(TestRecord.opened.count, before, "a site that is no web address is not opened")
    }

    await Tests.run("an answered request tells the person by key name, and a denied one says so") {
        let reads = Counter()
        let agent = try FakeAgent { op, _ in
            guard op == "status" else { return .json(["status": "ok"]) }
            switch reads.next() {
            case 1: return .json(["keys": [agentKey("prod", ["pending": "r1"]), agentKey("home", ["pending": "r2"])]])
            default: return .json(["keys": [agentKey("prod", ["unlocked": true, "grant": "g", "left": 1800]), agentKey("home")]])
            }
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        expectEqual(TestRecord.notifications, [], "nothing on the first read")
        await s.refresh()
        expectEqual(TestRecord.notifications.count, 2)
        expect(TestRecord.notifications.contains { $0.hasPrefix("prod is unlocked: For ") }, "prod unlocked: \(TestRecord.notifications)")
        expect(TestRecord.notifications.contains("home was not unlocked: The request was denied, withdrawn or expired."), "home not unlocked")
    }

    await confirmTests()
    await touchIDTests()
    await rootTests()
    await programTests()
}

// MARK: Touch ID, without the chip

let promptJSON: [String: Any] = [
    "id": "req-p", "key": "prod", "for": "Claude Code", "program": "claude", "reason": "restart nginx", "duration": "2h0m0s",
    "servers": ["web1"], "users": "root", "intent": "secondkey unlock v1\nid req-p", "nonce": Data([1, 2, 3]).base64EncodedString(),
    "blob": Data([9]).base64EncodedString(), "times": ["2h0m0s", "1h0m0s", "30m0s"],
]

@MainActor
func prompt(duration: String = "2h0m0s") throws -> TouchIDPrompt {
    var p = promptJSON
    p["duration"] = duration
    return try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["prompt": p])).prompt, "a prompt")
}

@MainActor
func touchIDTests() async {
    await Tests.run("picking a shorter time asks the agent for a new prompt of that time, for the same request") {
        let agent = try FakeAgent { op, req in
            guard op == "touchid.prompt" else { return .json([:]) }
            var p = promptJSON
            p["duration"] = req["duration"] as? String ?? "2h0m0s"
            return .json(["prompt": p])
        }
        defer { agent.stop() }
        let s = store(agent)
        let (p, err) = await s.touchIDPrompt(id: "req-p", duration: "30m0s")
        expectEqual(err, nil)
        expectEqual(p?.duration, "30m0s")
        let sent = try require(agent.requests("touchid.prompt").first, "a touchid.prompt request")
        expectEqual(sent["id"] as? String, "req-p")
        expectEqual(sent["duration"] as? String, "30m0s")
        _ = await s.touchIDPrompt(id: "req-p", duration: nil)
        expect(agent.requests("touchid.prompt").last?["duration"] == nil, "the time asked: no duration sent")
    }

    await Tests.run("a prompt for another request than the one shown is not taken") {
        var other = promptJSON
        other["id"] = "req-other"
        let agent = try FakeAgent(["touchid.prompt": ["prompt": other]])
        defer { agent.stop() }
        let (p, err) = await store(agent).touchIDPrompt(id: "req-p", duration: "30m0s")
        expectEqual(p, nil)
        expectEqual(err, "SecondKey could not prepare the Touch ID request. Try again.")
    }

    await Tests.run("the agent's refusal of a time is the window's error") {
        let agent = try FakeAgent(["touchid.prompt": ["error": "Touch ID approves for the time asked (2h0m0s) or one of the shorter times offered, never longer"]])
        defer { agent.stop() }
        let (p, err) = await store(agent).touchIDPrompt(id: "req-p", duration: "3h0m0s")
        expectEqual(p, nil)
        expectContains(err, "never longer")
    }

    await Tests.run("a Touch ID wait that is cancelled returns stopped, sets no error and approves nothing") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        s.touchIDSign = { _, _, _ in throw LAError(.userCancel) }
        let stopped = await s.approveTouchID(try prompt(), context: LAContext())
        expect(stopped, "returns stopped, so the window offers to wait again")
        expectEqual(s.touchIDError, nil)
        expectEqual(agent.requests("touchid.approve").count, 0)
    }

    await Tests.run("a Touch ID failure is shown and approves nothing") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        s.touchIDSign = { _, _, _ in throw TouchID.Failure.unavailable("This Mac has no Secure Enclave.") }
        let stopped = await s.approveTouchID(try prompt(), context: LAContext())
        expect(!stopped, "not a stop")
        expectEqual(s.touchIDError, "This Mac has no Secure Enclave.")
        expectEqual(agent.requests("touchid.approve").count, 0)
    }

    await Tests.run("a touch sends the prompt's id, text and nonce with the signature and the shared secret") {
        let agent = try FakeAgent(["touchid.approve": ["status": "unlocked"]])
        defer { agent.stop() }
        let s = store(agent)
        var reason = ""
        s.touchIDSign = { _, _, r in reason = r; return TouchID.Approval(signature: Data([48, 2]), shared: Data([7])) }
        let p = try prompt(duration: "30m0s")
        let stopped = await s.approveTouchID(p, context: LAContext())
        expect(!stopped, "not a stop")
        expectEqual(reason, "approve unlocking prod for 30 min")
        let sent = try require(agent.requests("touchid.approve").first, "a touchid.approve request")
        expectEqual(sent["id"] as? String, "req-p")
        expectEqual(sent["intent"] as? String, p.intent)
        expectEqual(sent["nonce"] as? String, p.nonce.base64EncodedString())
        expectEqual(sent["signature"] as? String, Data([48, 2]).base64EncodedString())
        expectEqual(sent["shared"] as? String, Data([7]).base64EncodedString())
        expectEqual(s.notes["prod"]?.text, "Approved with Touch ID.")
        expectEqual(s.touchIDError, nil)
    }

    await Tests.run("the agent's refusal of a touch is shown in the window") {
        let agent = try FakeAgent(["touchid.approve": ["error": "the signature is not over this request"]])
        defer { agent.stop() }
        let s = store(agent)
        s.touchIDSign = { _, _, _ in TouchID.Approval(signature: Data([1])) }
        _ = await s.approveTouchID(try prompt(), context: LAContext())
        expectEqual(s.touchIDError, "the signature is not over this request")
        expectEqual(s.notes["prod"], nil)
    }

    let touchStatus: [String: Any] = [
        "touch_id": ["state": "allowed", "code": "a1b2"],
        "keys": [agentKey("prod", ["pending": "req-p", "touch_id": "ready"]), agentKey("home", ["pending": "req-h", "touch_id": "next"])],
    ]

    await Tests.run("a request Touch ID can approve opens its window by itself, once, while you are at the Mac") {
        let agent = try FakeAgent(["status": touchStatus, "touchid.prompt": ["prompt": promptJSON]])
        defer { agent.stop() }
        let s = store(agent, approveOn: .mac)
        await s.refresh()
        expectEqual(TestRecord.touchIDWindows.count, 1)
        expectEqual(agent.requests("touchid.prompt").map { $0["id"] as? String }, ["req-p"], "only prod's: home needs the phone this time")
        await s.refresh()
        expectEqual(TestRecord.touchIDWindows.count, 1, "not again for the same request")
    }

    await Tests.run("with approvals on the phone, no window opens by itself") {
        let agent = try FakeAgent(["status": touchStatus, "touchid.prompt": ["prompt": promptJSON]])
        defer { agent.stop() }
        let s = store(agent, approveOn: .phone)
        await s.refresh()
        expectEqual(TestRecord.touchIDWindows.count, 0)
        expectEqual(agent.requests("touchid.prompt").count, 0)
    }

    await Tests.run("a Mac that approves only for other Macs also says whether you are at it, and one no passkey allowed says nothing") {
        @MainActor func said(_ touchID: [String: Any]) async throws -> [Bool?] {
            let agent = try FakeAgent(["status": ["touch_id": touchID]])
            defer { agent.stop() }
            let s = store(agent)
            await s.refresh()
            s.setApproveOn(.mac)
            // The word goes apart from the caller; a Mac that says nothing is given as long.
            for _ in 0..<25 where agent.requests("presence").isEmpty { try await Task.sleep(for: .milliseconds(20)) }
            return agent.requests("presence").map { $0["here"] as? Bool }
        }
        let link: [String: Any] = ["name": "mac-mini", "site": "https://mac-mini.example.ts.net", "agent": "air", "allowed": true]
        expectEqual(try await said(["state": "offered", "code": "a1b2", "links": [link]]), [true], "allowed at the other Mac's broker only")
        expectEqual(try await said(["state": "offered", "code": "a1b2"]), [], "allowed nowhere")
    }

    await Tests.run("Deny withdraws this Mac's request, and leaves another Mac's waiting") {
        let agent = try FakeAgent(["lock": ["status": "locked"]])
        defer { agent.stop() }
        let s = store(agent)
        await s.denyTouchID(try prompt())
        expectEqual(agent.requests("lock").map { $0["id"] as? String }, ["req-p"])
        var theirs = try prompt()
        theirs.mac = "mini"
        await s.denyTouchID(theirs)
        expectEqual(agent.requests("lock").count, 1, "another Mac's request is not this Mac's to withdraw")
    }
}

// MARK: What runs as root: checked before any administrator dialog

@MainActor
func rootTests() async {
    func recording(_ s: Store) -> () -> [RootCall] {
        var calls: [RootCall] = []
        s.asRoot = { program, script in calls.append(RootCall(program: program, script: script)); return "" }
        return { calls }
    }

    await Tests.run("unlock times that are out of bounds are refused before any administrator dialog") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        for (max, usual) in [(30, 0), (25 * 3600, 0), (3600, 7200), (3600, 30), (0, 0)] {
            s.notes = [:]
            s.setKeyTimes("prod", max: max, usual: usual)
            expectEqual(s.notes["prod"]?.kind, .problem, "max \(max), usual \(usual)")
        }
        s.setKeyTimes("prod;rm", max: 3600, usual: 0)
        expectContains(s.notes["prod;rm"]?.text, "is not a key name")
        expectEqual(calls().count, 0, "no administrator dialog")
    }

    await Tests.run("unlock times in bounds go to admin key times in minutes, through the administrator dialog") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        s.setKeyTimes("prod", max: 8 * 3600, usual: 3600)
        let c = try require(calls().first, "one command as root")
        expectEqual(c.program, Program.installed)
        expectContains(c.script, "'admin' 'key' 'times' 'prod' '--max-ttl' '480m' '--default-ttl' '60m' 2>&1")
        expectContains(c.script, "with prompt \"SecondKey wants to change how long the key prod may be unlocked.\" with administrator privileges")
        expectEqual(s.notes["prod"]?.text, "Unlocks for up to 8 h, default 1 h.")
        s.setKeyTimes("prod", max: 24 * 3600, usual: 0)
        expectContains(calls().last?.script, "'--max-ttl' '1440m' '--default-ttl' '0m'")
        expectEqual(s.notes["prod"]?.text, "Unlocks for up to 24 h.")
    }

    await Tests.run("a key that signs files goes into the policy with admin key add --sign, and a bad name or namespace never gets there") {
        let agent = try FakeAgent(["status": ["keys": [
            agentKey("release", hosts: ["sign-secondkey-release"], users: ["sign"]),
            agentKey("prod"),
        ]]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        let calls = recording(s)
        for (name, ns) in [("no;pe", "notes"), ("notes", "$(id)"), ("notes", "a b"), ("", "notes"), ("notes", ""), ("notes", "a'b")] {
            do { try s.addSignToPolicy(name: name, namespace: ns); expect(false, "took \(name) and \(ns)") } catch {}
            expect(s.signProblem(name: name, namespace: ns) != nil, "the sheet takes \(name) and \(ns)")
        }
        expectEqual(calls().count, 0, "no administrator dialog")
        // What the sheet refuses before it asks: a name or a namespace that is taken.
        expectContains(s.signProblem(name: "prod", namespace: "notes"), "A key named prod already exists")
        expectContains(s.signProblem(name: "release", namespace: "notes"), "does not sign as notes")
        expectContains(s.signProblem(name: "other", namespace: "secondkey-release"), "Key release already signs as secondkey-release")
        expectEqual(s.signProblem(name: "release", namespace: "secondkey-release"), nil, "the same key again, to finish it")
        expectEqual(s.signProblem(name: "notes-key", namespace: "notes"), nil)
        // Sign files is only for what the key signs as.
        let release = try require(s.keys.first { $0.name == "release" }, "the key")
        s.signFiles(release, as: "notes", ["/a/b.txt"])
        expectContains(s.notes["release"]?.text, "does not sign as notes")
        expectEqual(TestRecord.terminalScripts.count, 0, "no window")
        s.signFiles(release, as: "secondkey-release", ["/a/b.txt"])
        expectContains(TestRecord.terminalScripts.last, "'sign' 'file' 'release' '--as' 'secondkey-release' '--scope' 'process'")
        try s.addSignToPolicy(name: "notes-key", namespace: "notes")
        let c = try require(calls().first, "one command as root")
        expectEqual(c.program, Program.installed)
        expectContains(c.script, "'admin' 'key' 'add' 'notes-key' '--sign' 'notes' 2>&1")
        expectContains(c.script, "with prompt \"SecondKey wants to add the key notes-key to sign files as notes.\" with administrator privileges")
    }

    await Tests.run("a key added where the policy has several agents is named for this Mac's agent, and a bad agent name is left out") {
        for (agentName, want) in [("mac", "'--sign' 'notes' '--agent' 'mac' 2>&1"), ("ma;c", "'--sign' 'notes' 2>&1")] {
            let agent = try FakeAgent(["status": ["keys": [agentKey("prod")]], "info": ["agent": agentName]])
            defer { agent.stop() }
            let s = store(agent)
            await s.refresh()
            for _ in 0..<50 where s.agentName == nil { try await Task.sleep(for: .milliseconds(20)) }
            let calls = recording(s)
            try s.addSignToPolicy(name: "notes-key", namespace: "notes")
            expectContains(calls().first?.script, want)
            expectEqual(s.forThisAgent(["admin", "key", "import", "/p/plan.json"]).count, agentName == "mac" ? 6 : 4)
        }
    }

    await Tests.run("the administrator's command names the plan that was written by its hash") {
        struct Plan: Encodable { let keys: [String] }
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sk-plan-\(UUID().uuidString.prefix(8))")
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("import-plan.json").path
        try s.importPlan(Plan(keys: ["web"]), path: path, prompt: "SecondKey wants to add a key.")
        let written = try Data(contentsOf: URL(fileURLWithPath: path))
        let sum = SHA256.hash(data: written).map { String(format: "%02x", $0) }.joined()
        expectContains(String(decoding: written, as: UTF8.self), "web")
        expectEqual(calls().count, 1)
        expectContains(calls().first?.script, "'admin' 'key' 'import' '\(path)' '--sha256' '\(sum)' 2>&1")
        s.asRoot = { _, _ in throw ProvisionError.failed("flag provided but not defined: -sha256\nUsage of admin:") }
        do {
            try s.importPlan(Plan(keys: ["web"]), path: path, prompt: "ok")
            expect(false, "an older program passed for one that checks the plan")
        } catch { expectContains(error.localizedDescription, "older than this app") }
    }

    await Tests.run("a cancelled administrator dialog changes nothing and says nothing") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        s.asRoot = { _, _ in throw ProvisionError.cancelled }
        s.setKeyTimes("prod", max: 3600, usual: 0)
        s.setOpenOnly("prod", true)
        expectEqual(s.notes["prod"], nil)
    }

    await Tests.run("the switch for the way through the relay goes to admin phone reach on or off") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        let m = NotifyModel()
        await m.switchReach(s, on: false)
        await m.switchReach(s, on: true)
        expectEqual(calls().count, 2)
        expectContains(calls().first?.script, "'admin' 'phone' 'reach' 'off'")
        expectContains(calls().last?.script, "'admin' 'phone' 'reach' 'on'")
        expectEqual(m.reach.count, 0)
        // A refusal is said under the switch, and a cancelled dialog says nothing.
        s.asRoot = { _, _ in throw ProvisionError.failed("the policy turns the relay off") }
        await m.switchReach(s, on: true)
        expectContains(m.reach.first?.text, "the policy turns the relay off")
        s.asRoot = { _, _ in throw ProvisionError.cancelled }
        await m.switchReach(s, on: true)
        expectEqual(m.reach.count, 0)
    }

    await Tests.run("removing an approver runs trust remove with its code, or admin phone remove for an iPhone, as root") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        s.serviceOverride = true
        let calls = recording(s)
        let passkey = Approver(AcceptedPasskey(approver: "owner", code: "4F2A-91C7"), here: "mac")
        let phone = Approver(AcceptedPasskey(approver: "Face ID on anns-iphone", code: "1a2b-3c4d"), here: "mac")
        let other = Approver(AcceptedPasskey(approver: "Touch ID on air", code: "9e8d-7c6b"), here: "mac")
        expectEqual(await s.removeApprover(passkey), nil)
        expectEqual(await s.removeApprover(phone), nil)
        expectEqual(await s.removeApprover(other), nil)
        expectEqual(calls().count, 3)
        expectContains(calls()[0].script, "'trust' 'remove' '4F2A-91C7'")
        expectContains(calls()[1].script, "'admin' 'phone' 'remove' 'anns-iphone'")
        expectContains(calls()[2].script, "'trust' 'remove' '9e8d-7c6b'")
        // A code or a name that is not one never reaches the administrator dialog.
        let bad = Approver(AcceptedPasskey(approver: "owner", code: "4f2a'; rm -rf /"), here: "mac")
        let badPhone = Approver(AcceptedPasskey(approver: "Face ID on x y", code: "1a2b-3c4d"), here: "mac")
        expectContains(await s.removeApprover(bad), "cannot be removed here")
        expectContains(await s.removeApprover(badPhone), "cannot be removed here")
        expectEqual(calls().count, 3)
        // What root refuses is said, and a cancelled dialog says nothing.
        s.asRoot = { _, _ in throw ProvisionError.failed("no passkey with that code") }
        expectContains(await s.removeApprover(passkey), "no passkey with that code")
        s.asRoot = { _, _ in throw ProvisionError.cancelled }
        expectEqual(await s.removeApprover(passkey), nil)
    }

    await Tests.run("Unlock asks the local agent for an unlock every program can use, for the time chosen") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        await s.requestUnlock(key: "github", seconds: 1800)
        let asked = try require(agent.requests("unlock").first, "an unlock request")
        expectEqual(asked["key"] as? String, "github")
        expectEqual(asked["scope"] as? String, "any")
        expectEqual(asked["duration"] as? String, "1800s")
        expectEqual(s.notes["github"]?.kind, nil)
        // What the agent refuses is said on the key.
        let refusing = try FakeAgent(["unlock": ["error": "this key is unlocked only from the approval pages"]])
        defer { refusing.stop() }
        let r = store(refusing)
        await r.requestUnlock(key: "home", seconds: 900)
        expectEqual(r.notes["home"]?.kind, .problem)
    }

    await Tests.run("open-only goes to admin key open-only on or off, and a bad name never gets there") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        s.setOpenOnly("prod", true)
        s.setOpenOnly("prod", false)
        s.setOpenOnly("../x", true)
        expectEqual(calls().count, 2)
        expectContains(calls().first?.script, "'admin' 'key' 'open-only' 'prod' 'on'")
        expectContains(calls().last?.script, "'admin' 'key' 'open-only' 'prod' 'off'")
        expectContains(s.notes["../x"]?.text, "is not a key name")
    }

    await Tests.run("until-locked goes to admin key until-locked on or off, and a bad name never gets there") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        s.setUntilLocked("github", true)
        s.setUntilLocked("github", false)
        s.setUntilLocked("../x", true)
        expectEqual(calls().count, 2)
        expectContains(calls().first?.script, "'admin' 'key' 'until-locked' 'github' 'on'")
        expectContains(calls().last?.script, "'admin' 'key' 'until-locked' 'github' 'off'")
        expectContains(s.notes["../x"]?.text, "is not a key name")
        s.asRoot = { _, _ in throw ProvisionError.cancelled }
        s.setUntilLocked("prod", true)
        expectEqual(s.notes["prod"], nil)
    }

    await Tests.run("the Unlock time sheet turns until-locked on, gives times, or does both behind one dialog for a key that stayed") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        s.setKeyUnlock("github", max: 8 * 3600, usual: 0, stay: true, was: false)
        expectContains(calls().last?.script, "'admin' 'key' 'until-locked' 'github' 'on'")
        s.setKeyUnlock("github", max: 8 * 3600, usual: 0, stay: true, was: true)
        expectEqual(calls().count, 1, "it already stays: nothing to change")
        s.setKeyUnlock("github", max: 8 * 3600, usual: 3600, stay: false, was: false)
        expectContains(calls().last?.script, "'admin' 'key' 'times' 'github' '--max-ttl' '480m' '--default-ttl' '60m'")
        expect(calls().last?.script.contains("until-locked") == false, "only the times")
        s.setKeyUnlock("github", max: 8 * 3600, usual: 0, stay: false, was: true)
        expectEqual(calls().count, 3, "asked once for both")
        expectContains(calls().last?.script, "'admin' 'key' 'until-locked' 'github' 'off' 2>&1 && '")
        expectContains(calls().last?.script, "secondkey' 'admin' 'key' 'times' 'github' '--max-ttl' '480m' '--default-ttl' '0m' 2>&1\" with prompt")
        expectEqual(s.notes["github"]?.text, "Each unlock now ends after the approved time, up to 8 h.")
        s.setKeyUnlock("github", max: 2 * 86400, usual: 0, stay: false, was: true)
        expectEqual(calls().count, 3, "longer than a day is not a time")
        s.setKeyUnlock("../x", max: 3600, usual: 0, stay: false, was: true)
        expectEqual(calls().count, 3)
        expectContains(s.notes["../x"]?.text, "is not a key name")
    }

    await Tests.run("users that are not user names are refused before any administrator dialog") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        let key = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("prod")]])).keys?.first, "a key")
        for users in [[], ["Root"], ["root", "a b"], ["root'"], ["$(id)"]] {
            await s.setKeyUsers(key, users)
        }
        expectEqual(calls().count, 0, "no administrator dialog")
        expectContains(s.notes["prod"]?.text, "User names can contain lowercase letters")
    }

    await Tests.run("taking a user away from an unlocked key locks it before the policy changes") {
        let agent = try FakeAgent(["lock": ["status": "locked"]])
        defer { agent.stop() }
        let s = store(agent)
        var locksBefore = -1
        var said = ""
        s.asRoot = { _, script in
            locksBefore = agent.requests("lock").count
            said = script
            return ""
        }
        let key = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("prod", users: ["root", "deploy"], ["unlocked": true])]])).keys?.first, "a key")
        await s.setKeyUsers(key, ["deploy"])
        expectEqual(locksBefore, 1, "locked before the administrator dialog")
        expectContains(said, "'admin' 'key' 'users' 'prod' 'deploy'")
        expectEqual(agent.requests("lock").first?["key"] as? String, "prod")
        expectEqual(s.notes["prod"]?.text, "Logs in as deploy now.")
        expectEqual(s.notes["prod"]?.kind, .done, "nothing is left to do for a user taken away")
        // A new user works only once the servers have the key's line for it: that is said
        // with its button, and stays until it is done or closed.
        await s.setKeyUsers(key, ["root", "deploy", "ci"])
        expectEqual(s.notes["prod"]?.text, "Logs in as root, deploy, ci now. Install the key on its servers again for the new users.")
        expectEqual(s.notes["prod"]?.kind, .next)
    }

    await Tests.run("a server added on the approval pages is not taken out from the Mac") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        let key = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("prod", status: "unconfirmed", hosts: ["web1", "db-1"], ["added": ["db-1"]])]])).keys?.first, "a key")
        await s.removeServer(key, "db-1", force: false)
        expectEqual(calls().count, 0)
        expectContains(s.notes["prod"]?.text, "was added on the approval site")
        await s.removeServer(key, "web1;x", force: false)
        expectEqual(calls().count, 0)
        await s.removeServer(key, "web1", force: false)
        expectContains(calls().first?.script, "'admin' 'key' 'remove-server' 'prod' 'web1'")
    }

    await Tests.run("moving a server asks the administrator for exactly that move, and puts the key on once it is confirmed") {
        let keys = [agentKey("prod", status: "unconfirmed", hosts: ["web1", "db-1"]), agentKey("stage", status: "unconfirmed", hosts: ["db-2"])]
        let agent = try FakeAgent(["status": ["keys": keys]])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        let key = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": keys])).keys?.first, "a key")
        await s.moveServer(key, "web1", to: "stage", force: false)
        expectEqual(calls().count, 1)
        expectContains(calls().first?.script, "'admin' 'key' 'move-server' 'prod' 'web1' 'stage'")
        expectEqual(s.installWhenReady, ["stage": "web1"])
        expectEqual(s.selection, "stage")
        expectContains(s.notes["prod"]?.text, "moved to stage")
    }

    await Tests.run("a key's only server moves only to a key that exists, and then the old key is deleted on this Mac") {
        let keys = [agentKey("solo", status: "unconfirmed", hosts: ["web9"]), agentKey("stage", status: "unconfirmed", hosts: ["db-2"])]
        let agent = try FakeAgent(["status": ["keys": keys], "key.delete": ["status": "deleted"]])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        await s.refresh()
        let key = try require(s.keys.first { $0.name == "solo" }, "a key")
        await s.moveServer(key, "web9", to: "web9", force: false)
        expectEqual(calls().count, 0)
        expectContains(s.notes["solo"]?.text, "use Rotate for a new key")
        expect(!agent.ops.contains("key.delete"), "nothing deleted")
        await s.moveServer(key, "web9", to: "stage", force: false)
        expectContains(calls().first?.script, "'admin' 'key' 'move-server' 'solo' 'web9' 'stage'")
        expect(agent.requests.contains { $0["op"] as? String == "key.delete" && $0["key"] as? String == "solo" }, "the old key is deleted")
        expectContains(s.notes["stage"]?.text, "had no other server and was deleted")
        expectEqual(s.installWhenReady, ["stage": "web9"])
    }

    await Tests.run("the old key of a moved server, and an access key, go through the administrator dialog when the agent says so") {
        let keys = [agentKey("solo", status: "unconfirmed", hosts: ["web9"], ["needs_admin": true]), agentKey("stage", status: "unconfirmed", hosts: ["db-2"])]
        let no: [String: Any] = ["error": "only an administrator", "needs_admin": true]
        let agent = try FakeAgent(["status": ["keys": keys], "key.delete": no, "cloud.remove": no])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        await s.refresh()
        await s.moveServer(try require(s.keys.first { $0.name == "solo" }, "a key"), "web9", to: "stage", force: false)
        expectEqual(calls().count, 1, "one dialog for the move and the delete")
        expectContains(calls().last?.script, "'admin' 'key' 'move-server' 'solo' 'web9' 'stage' 2>&1 && '")
        expectContains(calls().last?.script, "secondkey' 'agent-admin' 'delete' 'solo' 2>&1\" with prompt")
        expectContains(calls().last?.script, "and delete the key solo, which has no other server. It cannot be undone.")
        expect(!agent.ops.contains("key.delete"), "root deletes it: the agent is not asked as the person")
        expectContains(s.notes["stage"]?.text, "had no other server and was deleted")
        await s.forgetAccessKey("aws-prod")
        expectContains(calls().last?.script, "'agent-admin' 'forget-access-key' 'aws-prod'")
        expectContains(s.notes["aws-prod"]?.text, "It still works at AWS")
        s.asRoot = { _, _ in throw ProvisionError.cancelled }
        await s.forgetAccessKey("aws-prod")
        expectEqual(s.notes["aws-prod"]?.text, "Cancelled. Nothing was changed.")
    }

    await Tests.run("the administrator's step takes a checked name and one of three steps") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        for (step, name) in [("unlock", "prod"), ("delete", "prod'x"), ("delete", "--x"), ("delete", "a b")] {
            expect((try? s.agentAdmin(step, name)) == nil, "took \(step) \(name)")
        }
        expectEqual(calls().count, 0)
        for step in ["delete", "rotate", "forget-access-key"] { try s.agentAdmin(step, "prod-1.eu") }
        expectEqual(calls().count, 3)
    }

    await Tests.run("a move with a bad name, to the same key, or of a server added on the pages asks no administrator") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let s = store(agent)
        let calls = recording(s)
        let key = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("prod", status: "unconfirmed", hosts: ["web1", "db-1"], ["added": ["db-1"]])]])).keys?.first, "a key")
        await s.moveServer(key, "web1", to: "a;b", force: false)
        await s.moveServer(key, "web1", to: "prod", force: false)
        await s.moveServer(key, "web1;x", to: "web1", force: false)
        await s.moveServer(key, "db-1", to: "db-1", force: false)
        expectEqual(calls().count, 0)
        expectContains(s.notes["prod"]?.text, "was added on the approval site")
        expectEqual(s.installWhenReady, [:])
    }

    await Tests.run("the command for the administrator dialog refuses quotes, shell characters and odd prompts") {
        for bad in ["a'b", "a\"b", "a\\b", "$(id)", "a`b`", "a;b", "a\nb", "a|b", "a&b", "ключ", ""] {
            expect((try? Program.adminScript(["admin", "key", "remove", bad], prompt: "ok")) == nil, "takes argument \(String(reflecting: bad))")
        }
        for bad in ["say \"hi\"", "a\\b", "a\nb", "$(id)"] {
            expect((try? Program.adminScript(["admin"], prompt: bad)) == nil, "takes prompt \(String(reflecting: bad))")
        }
        expect((try? Program.adminScript(["admin"], prompt: "ok", program: "/tmp/x'y")) == nil, "takes a program path with a quote")
        let two = try Program.adminScript(steps: [["agent-admin", "delete", "prod"], ["admin", "key", "remove", "prod"]], prompt: "ok", program: "/p/secondkey")
        expectEqual(two, "do shell script \"'/p/secondkey' 'agent-admin' 'delete' 'prod' 2>&1 && '/p/secondkey' 'admin' 'key' 'remove' 'prod' 2>&1\" with prompt \"ok\" with administrator privileges",
                    "two steps of one action: the second only after the first worked")
        expect((try? Program.adminScript(steps: [], prompt: "ok")) == nil, "runs nothing")
        expect((try? Program.adminScript(steps: [["admin"], []], prompt: "ok")) == nil, "takes an empty step")
        expect((try? Program.adminScript(steps: [["admin"], ["key", "a;b"]], prompt: "ok")) == nil, "takes a shell character in the second step")
        let ok = try Program.adminScript(["admin", "key", "times", "prod", "--max-ttl", "60m"], prompt: "SecondKey wants to change the key's times.", program: "/p/secondkey")
        expectEqual(ok, "do shell script \"'/p/secondkey' 'admin' 'key' 'times' 'prod' '--max-ttl' '60m' 2>&1\" with prompt \"SecondKey wants to change the key's times.\" with administrator privileges")
    }

    await Tests.run("only a program that root alone can change is run as root") {
        let dir = try shortTempDir()
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let mine = dir + "/secondkey"
        FileManager.default.createFile(atPath: mine, contents: Data("#!/bin/sh\n".utf8))
        do { try Program.checkRootOwned(mine); expect(false, "a program of this user passed") } catch ProvisionError.unsafeProgram(let p) {
            expectEqual(p, mine)
        }
        do { try Program.checkRootOwned(dir + "/missing"); expect(false, "a missing program passed") } catch ProvisionError.notInstalled {}
        try Program.checkRootOwned("/bin/sh")
    }
}

// MARK: The installed program, as a fake

@MainActor
func programTests() async {
    // A stand-in for /Library/SecondKey/bin/secondkey that writes what it was given and says
    // what the test wants.
    func fakeProgram(_ say: String, exit code: Int32 = 0) throws -> (dir: String, log: String) {
        let dir = try shortTempDir()
        let log = dir + "/log"
        let script = """
            #!/bin/sh
            {
              for a in "$@"; do printf '%s|' "$a"; done; echo
              echo "sock=$SECONDKEY_AGENT_SOCK askpass=$SSH_ASKPASS_REQUIRE"
              echo "stdin=$(cat)"
            } >> '\(log)'
            printf '%s' '\(say)'
            exit \(code)
            """
        let path = dir + "/secondkey"
        try script.write(toFile: path, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: path)
        Program.installed = path
        return (dir, log)
    }
    func restore() { Program.installed = "/nonexistent/secondkey" }

    await Tests.run("a config that was read without ssh says so beside the servers chosen from it") {
        let (dir, log) = try fakeProgram(#"{"candidates": [{"alias": "web1", "address": "10.0.0.1", "port": 22, "user": "deploy"}], "note": "it was read as text"}"#)
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = AddState()
        s.config = "/tmp/their-config"
        s.candidates = try JSONDecoder().decode([ImportCandidate].self, from: Data(#"[{"alias": "web1", "address": "10.0.0.1", "port": 22, "user": "deploy"}]"#.utf8))
        s.chosen = ["web1"]
        let ok = await s.check(socket: dir + "/a.sock")
        expect(ok, "it goes on")
        expectEqual(s.checkNotes, ["it was read as text."])
        expectContains(try String(contentsOfFile: log, encoding: .utf8), "--config|/tmp/their-config|")
    }

    await Tests.run("the installed program runs with the app's socket, no askpass, and a secret only on standard input") {
        let (dir, log) = try fakeProgram("done")
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let r = await Program.run(["notify", "telegram-chat", "--json"], socket: dir + "/a.sock", timeout: 10, input: "123:secret\n")
        expect(r.ok, "it ran")
        expectEqual(r.output, "done")
        let said = try String(contentsOfFile: log, encoding: .utf8)
        expectContains(said, "notify|telegram-chat|--json|")
        expectContains(said, "sock=\(dir)/a.sock askpass=never")
        expectContains(said, "stdin=123:secret")
        expect(!said.components(separatedBy: "\n")[0].contains("secret"), "the secret is not an argument")
    }

    await Tests.run("a program that is not installed is said so, and nothing runs") {
        let r = await Program.run(["key", "create", "prod"], socket: "/nonexistent.sock", timeout: 5)
        expect(!r.ok, "not ok")
        expectContains(r.output, "SecondKey is not installed in /Library/SecondKey")
    }

    await Tests.run("making a key runs key create with its name and says to confirm it with a passkey") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let (dir, log) = try fakeProgram("made")
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.createKey("prod")
        expectContains(try String(contentsOfFile: log, encoding: .utf8), "key|create|prod|")
        expectEqual(s.notes["prod"]?.text, "Made in this Mac's Secure Enclave. Now confirm it with a passkey.")
    }

    await Tests.run("a key create that fails shows what the program said") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let (dir, _) = try fakeProgram("the chip said no", exit: 1)
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.createKey("prod")
        expectEqual(s.notes["prod"]?.text, "the chip said no")
        expectEqual(s.notes["prod"]?.kind, .problem)
    }

    await Tests.run("a delete refused for access offers the same command with --force") {
        let agent = try FakeAgent([:])
        defer { agent.stop() }
        let (dir, _) = try fakeProgram("web1: could not log in; run it again with --force to delete anyway", exit: 1)
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.removeAction("prod", ["key", "delete", "prod"], doing: "Deleting…", forceLabel: "Delete Anyway")
        let out = try require(s.outputs["prod"], "an output")
        expect(!out.ok, "failed")
        expectEqual(out.force, ["key", "delete", "prod", "--force"])
        expectEqual(out.forceLabel, "Delete Anyway")
    }

    await Tests.run("a key in use is deleted by the administrator's step, after the command has done the rest as you") {
        let agent = try FakeAgent(["status": ["keys": [agentKey("prod", ["needs_admin": true]), agentKey("new", status: "unconfirmed")]]])
        defer { agent.stop() }
        let (dir, log) = try fakeProgram("web1: line taken off")
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.refresh()
        var roots: [String] = []
        s.asRoot = { _, script in
            // By now the command has run, and without its last step.
            expectContains(try? String(contentsOfFile: log, encoding: .utf8), "key|delete|prod|--prepare|")
            roots.append(script)
            return ""
        }
        var then = false
        await s.removeAction("prod", ["key", "delete", "prod"], doing: "Deleting…", forceLabel: "Delete Anyway") { then = true }
        expectEqual(roots.count, 1)
        expectContains(roots.first, "'agent-admin' 'delete' 'prod'")
        expect(s.outputs["prod"]?.ok == true && then, "done")

        // A key that waits to be confirmed needs nobody.
        await s.removeAction("new", ["key", "delete", "new"], doing: "Deleting…", forceLabel: nil)
        expectEqual(roots.count, 1)
        expectContains(try String(contentsOfFile: log, encoding: .utf8), "key|delete|new|\n")
    }

    await Tests.run("a key in use is deleted with its settings behind one administrator dialog, and a failure says how far it got") {
        let agent = try FakeAgent(["status": ["keys": [agentKey("prod", ["needs_admin": true]), agentKey("other")]]])
        defer { agent.stop() }
        let (dir, _) = try fakeProgram("web1: line taken off")
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.refresh()
        var roots: [String] = []
        s.asRoot = { _, script in roots.append(script); return "" }
        s.selection = "prod"
        await s.removeAction("prod", ["key", "delete", "prod"], doing: "Deleting…", forceLabel: "Delete Anyway", alsoSettings: true)
        expectEqual(roots.count, 1, "asked once")
        expectContains(roots.first, "'agent-admin' 'delete' 'prod' 2>&1 && '")
        expectContains(roots.first, "secondkey' 'admin' 'key' 'remove' 'prod' 2>&1\" with prompt")
        expectContains(roots.first, "SecondKey wants to delete the key prod from this Mac and remove its settings. It cannot be undone.")
        expect(s.outputs["prod"] == nil, "nothing left to say on its page")
        expectEqual(s.selection, "other")

        // The key is still as it was (the fake agent's status does not change): the dialog failed before its first step.
        s.asRoot = { _, _ in throw ProvisionError.failed("could not reach the agent") }
        await s.removeAction("prod", ["key", "delete", "prod"], doing: "Deleting…", forceLabel: nil, alsoSettings: true)
        expectContains(s.outputs["prod"]?.text, "could not reach the agent The key prod is not deleted, but it is already off its servers")
        s.asRoot = { _, _ in throw ProvisionError.cancelled }
        await s.removeAction("prod", ["key", "delete", "prod"], doing: "Deleting…", forceLabel: nil, alsoSettings: true)
        expectContains(s.outputs["prod"]?.text, "Cancelled. The key prod is not deleted")
    }

    await Tests.run("a key deleted whose settings could not be removed says so") {
        // After the dialog the agent reports the key as never made: the first step worked.
        let agent = try FakeAgent(["status": ["keys": [agentKey("prod", status: "missing", ["needs_admin": true])]]])
        defer { agent.stop() }
        let (dir, _) = try fakeProgram("web1: line taken off")
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.refresh()
        s.asRoot = { _, _ in throw ProvisionError.failed("the policy could not be written") }
        await s.removeAction("prod", ["key", "delete", "prod"], doing: "Deleting…", forceLabel: nil, alsoSettings: true)
        expectContains(s.outputs["prod"]?.text, "the policy could not be written The key prod was deleted, but its settings are still here. Remove them with Remove Key… on its page.")
    }

    await Tests.run("an administrator dialog cancelled says whether the key is off its servers, and the policy keeps it") {
        let agent = try FakeAgent(["status": ["keys": [agentKey("prod", ["needs_admin": true])]]])
        defer { agent.stop() }
        let (dir, _) = try fakeProgram("web1: line taken off")
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.refresh()
        s.asRoot = { _, _ in throw ProvisionError.cancelled }
        var then = false
        await s.removeAction("prod", ["key", "delete", "prod"], doing: "Deleting…", forceLabel: nil) { then = true }
        let out = try require(s.outputs["prod"], "an output")
        expect(!out.ok && !then, "it went on")
        expectContains(out.text, "Cancelled. The key prod is not deleted, but it is already off its servers")
        expectContains(out.text, "Install on Servers")
        await s.removeAction("prod", ["key", "rotate", "prod"], doing: "Rotating…", forceLabel: nil)
        expectContains(s.outputs["prod"]?.text, "Cancelled. The key prod is as it was.")
    }

    await Tests.run("the administrator's step does not come when your own ssh could not log in") {
        let agent = try FakeAgent(["status": ["keys": [agentKey("prod", ["needs_admin": true])]]])
        defer { agent.stop() }
        let (dir, log) = try fakeProgram("web1: could not log in; run it again with --force", exit: 1)
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.refresh()
        await s.removeAction("prod", ["key", "delete", "prod"], doing: "Deleting…", forceLabel: "Delete Anyway")
        expectEqual(s.outputs["prod"]?.force, ["key", "delete", "prod", "--force"])
        expectContains(try String(contentsOfFile: log, encoding: .utf8), "--prepare")
    }

    await Tests.run("the app trusts an installed program to guard deletes only if its help says so") {
        let (dir, _) = try fakeProgram("usage: secondkey key uninstall NAME SERVER\n  secondkey key delete NAME [--force]")
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        expect(await Program.guardsRemoval(socket: "/x.sock"), "a new program")
        let (old, _) = try fakeProgram("usage: secondkey key delete NAME")
        defer { try? FileManager.default.removeItem(atPath: old) }
        expect(!(await Program.guardsRemoval(socket: "/x.sock")), "an old program")
    }

    // MARK: A key for an Azure tenant

    let tenant = "11111111-2222-3333-4444-555555555555"
    let state = "Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OQ"
    func signedIn(_ tenant: String) -> String {
        #"{"state":"\#(state)","tenant":"\#(tenant)","identity":"dana@contoso.com","subject":"s-1"}"#
    }
    func azureKey(_ extra: [String: Any] = [:], stored: Bool = true) -> [String: Any] {
        var k = agentKey("azure-work", hosts: ["azure-" + tenant], users: ["azure"],
                         ["cloud": ["cloud": "azure", "account": tenant, "stored": stored, "identity": "old@contoso.com"]])
        for (a, b) in extra { k[a] = b }
        return k
    }
    func rootCalls(_ s: Store) -> () -> [RootCall] {
        var calls: [RootCall] = []
        s.asRoot = { program, script in calls.append(RootCall(program: program, script: script)); return "" }
        return { calls }
    }

    await Tests.run("Sign In Again runs the sign-in for the key's own tenant and stores it by its name, with nothing of the sign-in itself") {
        let agent = try FakeAgent(["status": ["keys": [azureKey()]]])
        defer { agent.stop() }
        let (dir, log) = try fakeProgram(signedIn(tenant))
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.refresh()
        await s.signInAgain(try require(s.keys.first, "a key"))
        let said = try String(contentsOfFile: log, encoding: .utf8)
        expectContains(said, "azure|signin|--json|--tenant|\(tenant)|\n")
        expectContains(said, "sock=\(agent.path) askpass=never")
        let add = try require(agent.requests("cloud.add").first, "a cloud.add")
        expectEqual(Set(add.keys), ["op", "key", "state"], "the key and the sign-in's name, and no more")
        expectEqual(add["key"] as? String, "azure-work")
        expectEqual(add["state"] as? String, state)
        expectEqual(agent.requests("cloud.add").count, 1)
        expectEqual(s.notes["azure-work"]?.text, "The sign-in of dana@contoso.com is stored.")
        expectEqual(s.notes["azure-work"]?.kind, .done)
        expect(s.signingIn.isEmpty, "no longer signing in")
    }

    await Tests.run("a sign-in that came back in another tenant is not stored under the key") {
        let agent = try FakeAgent(["status": ["keys": [azureKey()]]])
        defer { agent.stop() }
        let (dir, _) = try fakeProgram(signedIn("99999999-2222-3333-4444-555555555555"))
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.refresh()
        await s.signInAgain(try require(s.keys.first, "a key"))
        expectEqual(agent.requests("cloud.add").count, 0)
        expectEqual(s.notes["azure-work"]?.kind, .problem)
        expectContains(s.notes["azure-work"]?.text, "Nothing was stored.")
    }

    await Tests.run("a sign-in that did not finish, or printed no tenant, stores nothing and says why") {
        let agent = try FakeAgent(["status": ["keys": [azureKey()]]])
        defer { agent.stop() }
        let (dir, _) = try fakeProgram("", exit: 1)
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        await s.refresh()
        let key = try require(s.keys.first, "a key")
        await s.signInAgain(key)
        expectEqual(s.notes["azure-work"]?.text, "The sign-in did not finish. Try again.")
        let (said, _) = try fakeProgram("Signed in.")
        defer { try? FileManager.default.removeItem(atPath: said) }
        await s.signInAgain(key)
        expectEqual(s.notes["azure-work"]?.text, "SecondKey did not report which Azure tenant the sign-in is in. Try again.")
        expectEqual(agent.requests("cloud.add").count, 0)
        // A key that is not for Azure, or whose tenant is no id, runs nothing.
        restore()
        let other = try require(AgentClient.decode(JSONSerialization.data(withJSONObject: ["keys": [agentKey("aws-prod", hosts: ["aws-111122223333"], users: ["aws"], ["cloud": ["cloud": "aws", "account": "111122223333"]])]])).keys?.first, "a key")
        await s.signInAgain(other)
        expectEqual(s.notes["aws-prod"]?.text, nil)
    }

    await Tests.run("another person's sign-in over the one kept goes through the administrator's step, which names a sign-in, and is stored after it") {
        let n = Counter()
        let status = try JSONSerialization.data(withJSONObject: ["keys": [azureKey(["needs_admin": true])]])
        let agent = try FakeAgent { op, _ in
            switch op {
            case "status": return .raw(status)
            case "cloud.add": return n.next() == 1 ? .json(["error": "only an administrator", "needs_admin": true]) : .json(["status": "ok"])
            default: return .json(["status": "ok"])
            }
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        let calls = rootCalls(s)
        expectEqual(await s.storeSignIn("azure-work", state: state), nil)
        expectEqual(calls().count, 1)
        expectContains(calls().last?.script, "'agent-admin' 'forget-access-key' 'azure-work'")
        expectContains(calls().last?.script, "SecondKey wants to forget the sign-in that azure-work keeps on this Mac.")
        expectEqual(agent.requests("cloud.add").count, 2)
        // An administrator who says no leaves it as it was, and the agent is not asked again.
        let refusing = try FakeAgent(["cloud.add": ["error": "only an administrator", "needs_admin": true]])
        defer { refusing.stop() }
        let s2 = store(refusing)
        s2.asRoot = { _, _ in throw ProvisionError.cancelled }
        expectEqual(await s2.storeSignIn("azure-work", state: state), ProvisionError.cancelled.localizedDescription)
        expectEqual(refusing.requests("cloud.add").count, 1)
        // A local agent from before Azure says so in words a person can act on.
        let old = try FakeAgent(["cloud.add": ["error": "unknown operation"]])
        defer { old.stop() }
        expectEqual(await store(old).storeSignIn("azure-work", state: state),
                    "The installed SecondKey is older than this app and cannot store a sign-in. Update SecondKey.")
    }

    await Tests.run("Forget for an Azure key sends cloud.remove and says Microsoft still accepts the sign-in") {
        let agent = try FakeAgent(["status": ["keys": [azureKey()]]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        await s.forgetAccessKey("azure-work")
        expectEqual(agent.requests("cloud.remove").first?["key"] as? String, "azure-work")
        expectContains(s.notes["azure-work"]?.text, "The sign-in was removed from this Mac.")
        expectContains(s.notes["azure-work"]?.text, "Microsoft accepts it until it ends")
    }

    await Tests.run("adding an Azure sign-in signs in, puts a key for that tenant in the settings as an administrator, has the key made and stores the sign-in") {
        // The agent lists the key once the sign-in is stored under it; before that it has none.
        let stored = Flag()
        let agent = try FakeAgent { op, _ in
            if op == "cloud.add" { stored.set() }
            return op == "status" && stored.isSet
                ? .json(["keys": [agentKey("azure", status: "unconfirmed", hosts: ["azure-" + tenant], users: ["azure"],
                                           ["cloud": ["cloud": "azure", "account": tenant, "stored": true, "identity": "dana@contoso.com"]])]])
                : .json(["status": "ok"])
        }
        defer { agent.stop() }
        let (dir, log) = try fakeProgram(signedIn(tenant))
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        let calls = rootCalls(s)
        let a = AddAzureState()
        a.planPath = dir + "/azure-plan.json"
        await a.add(s)
        expectEqual(calls().count, 0, "nothing is added before a sign-in")
        a.tenant = "contoso.onmicrosoft.com"
        await a.signIn(s)
        expectEqual(a.error, nil)
        expectEqual(a.signedIn, AzureSignedIn(state: state, tenant: tenant, identity: "dana@contoso.com", subject: "s-1"))
        expectContains(try String(contentsOfFile: log, encoding: .utf8), "azure|signin|--json|--tenant|contoso.onmicrosoft.com|\n")
        await a.add(s)
        expectEqual(a.error, nil)
        expectEqual(calls().count, 1, "one administrator dialog")
        expectContains(try String(contentsOfFile: log, encoding: .utf8), "import|--plan|\(dir)/azure-plan.json|--keys|\n")
        expectContains(calls().last?.script, "'admin' 'key' 'import' '\(dir)/azure-plan.json' '--sha256' '")
        expectContains(calls().last?.script, "SecondKey wants to add the key azure for Azure tenant \(tenant).")
        let plan = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: dir + "/azure-plan.json"))) as? [String: Any]
        let key = try require((plan?["keys"] as? [[String: Any]])?.first, "a key in the plan")
        expectEqual(key["name"] as? String, "azure")
        expectEqual(key["users"] as? [String], ["azure"])
        expectEqual(key["max_ttl"] as? String, "1h")
        let server = try require((key["servers"] as? [[String: Any]])?.first, "a server in the plan")
        expectEqual(server["name"] as? String, "azure-" + tenant)
        expectEqual(server["address"] as? String, "login.microsoftonline.com")
        expectEqual(server["port"] as? Int, 443)
        let text = try String(contentsOfFile: dir + "/azure-plan.json", encoding: .utf8)
        expect(!text.contains(state) && !text.contains("dana"), "the plan names nothing of the sign-in")
        expect(!(calls().last?.script.contains(state) ?? true), "nor does what root runs")
        let add = try require(agent.requests("cloud.add").first, "a cloud.add")
        expectEqual(Set(add.keys), ["op", "key", "state"])
        expectEqual(add["key"] as? String, "azure")
        expectEqual(add["state"] as? String, state)
        expectEqual(a.phase, .confirm, "a passkey confirms the key next")
    }

    await Tests.run("an Azure sign-in is not added under a key of another kind, or beside a key that is already for the tenant") {
        let agent = try FakeAgent(["status": ["keys": [agentKey("azure"), azureKey()]]])
        defer { agent.stop() }
        let (dir, _) = try fakeProgram(signedIn(tenant))
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        let calls = rootCalls(s)
        await s.refresh()
        let a = AddAzureState()
        a.planPath = dir + "/azure-plan.json"
        await a.signIn(s)
        await a.add(s)
        expectEqual(a.error, "A key named azure already exists and is not for Azure tenant \(tenant). Choose another name.")
        a.name = "azure-2"
        await a.add(s)
        expectEqual(a.error, "Key azure-work is already for Azure tenant \(tenant). To store this sign-in there, open that key and choose Sign In Again.")
        for bad in ["a b", "--x", "a'b", ""] {
            a.name = bad
            await a.add(s)
            expectEqual(a.error, "A key name can contain letters, digits, dots, dashes and underscores.", bad)
        }
        a.name = "azure-2"
        a.signedIn = nil
        a.tenant = "--tenant x"
        await a.signIn(s)
        expectEqual(a.error, "Enter the tenant's ID, or a domain such as contoso.onmicrosoft.com.")
        expectEqual(a.signedIn, nil)
        expectEqual(calls().count, 0, "no administrator dialog")
        expectEqual(agent.requests("cloud.add").count, 0)
        expect(!FileManager.default.fileExists(atPath: dir + "/azure-plan.json"), "no plan written")
    }

    // MARK: A key for a DigitalOcean team

    let team = "66666666-7777-8888-9999-aaaaaaaaaaaa"
    let token = "dop_v1_" + String(repeating: "a1", count: 32)
    let sealed = Data(token.utf8).base64EncodedString()
    let whose: [String: Any] = ["cloud": ["cloud": "digitalocean", "account": team, "identity": "dana@example.com, team Web Shop", "key_id": "0a1b2c3d4e5f"]]
    func oceanKey(_ extra: [String: Any] = [:], name: String = "do-shop", team t: String? = nil) -> [String: Any] {
        var k = agentKey(name, hosts: ["digitalocean-" + (t ?? team)], users: ["digitalocean"],
                         ["cloud": ["cloud": "digitalocean", "account": t ?? team, "stored": true, "identity": "old@example.com"]])
        for (a, b) in extra { k[a] = b }
        return k
    }

    await Tests.run("adding a DigitalOcean token asks whose it is, puts a key for that team in the settings as an administrator, has the key made and stores the token") {
        // The agent lists the key once the token is stored under it; before that it has none.
        let stored = Flag()
        let status = try JSONSerialization.data(withJSONObject: ["keys": [oceanKey(["status": "unconfirmed"], name: "digitalocean")]])
        let who = try JSONSerialization.data(withJSONObject: whose)
        let agent = try FakeAgent { op, _ in
            if op == "cloud.add" { stored.set() }
            if op == "cloud.who" { return .raw(who) }
            return op == "status" && stored.isSet ? .raw(status) : .json(["status": "ok"])
        }
        defer { agent.stop() }
        let (dir, log) = try fakeProgram("made")
        defer { restore(); try? FileManager.default.removeItem(atPath: dir) }
        let s = store(agent)
        let calls = rootCalls(s)
        let a = AddDigitalOceanState()
        a.planPath = dir + "/digitalocean-plan.json"
        a.token = "  " + token + "\n"
        await a.add(s)
        expectEqual(agent.requests.count, 0, "nothing is added before DigitalOcean said whose the token is")
        await a.check(s)
        expectEqual(a.error, nil)
        expect(a.checked, "checked")
        expectEqual(a.team, team)
        expectEqual(a.identity, "dana@example.com, team Web Shop")
        let asked = try require(agent.requests("cloud.who").first, "a cloud.who")
        expectEqual(Set(asked.keys), ["op", "cloud", "secret"])
        expectEqual(asked["cloud"] as? String, "digitalocean")
        expectEqual(asked["secret"] as? String, sealed, "the token as typed, without the spaces around it")
        await a.add(s)
        expectEqual(a.error, nil)
        expectEqual(calls().count, 1, "one administrator dialog")
        expectContains(calls().last?.script, "'admin' 'key' 'import' '\(dir)/digitalocean-plan.json' '--sha256' '")
        expectContains(calls().last?.script, "SecondKey wants to add the key digitalocean for DigitalOcean team \(team).")
        let plan = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: dir + "/digitalocean-plan.json"))) as? [String: Any]
        let key = try require((plan?["keys"] as? [[String: Any]])?.first, "a key in the plan")
        expectEqual(key["name"] as? String, "digitalocean")
        expectEqual(key["users"] as? [String], ["digitalocean"])
        expectEqual(key["max_ttl"] as? String, "1h")
        let server = try require((key["servers"] as? [[String: Any]])?.first, "a server in the plan")
        expectEqual(server["name"] as? String, "digitalocean-" + team)
        expectEqual(server["address"] as? String, "api.digitalocean.com")
        expectEqual(server["port"] as? Int, 443)
        // The token is in no file, no argument and nothing root runs: only on the agent's socket.
        let said = try String(contentsOfFile: log, encoding: .utf8)
        expectContains(said, "import|--plan|\(dir)/digitalocean-plan.json|--keys|\n")
        for text in [said, try String(contentsOfFile: dir + "/digitalocean-plan.json", encoding: .utf8), calls().last?.script ?? ""] {
            expect(!text.contains(token) && !text.contains(sealed), "the token is written where it must not be")
        }
        let add = try require(agent.requests("cloud.add").first, "a cloud.add")
        expectEqual(Set(add.keys), ["op", "key", "secret"])
        expectEqual(add["key"] as? String, "digitalocean")
        expectEqual(add["secret"] as? String, sealed)
        expectEqual(a.token, "", "cleared from the field once stored")
        expectEqual(a.phase, .confirm, "a passkey confirms the key next")
        expectEqual(a.identity, "dana@example.com, team Web Shop", "who it was is still said")
    }

    await Tests.run("another token typed after the check is asked about again before anything is added, and a token that is none is sent nowhere") {
        let who = try JSONSerialization.data(withJSONObject: whose)
        let agent = try FakeAgent { op, _ in op == "cloud.who" ? .raw(who) : .json(["status": "ok"]) }
        defer { agent.stop() }
        let s = store(agent)
        let calls = rootCalls(s)
        let a = AddDigitalOceanState()
        a.token = token
        await a.check(s)
        expect(a.checked, "checked")
        a.token = token + "b2"
        expect(!a.checked, "another token is not the one DigitalOcean was asked about")
        await a.add(s)
        expectEqual(calls().count, 0)
        expectEqual(agent.requests("cloud.add").count, 0)
        for bad in ["", "dop_v1_short", "has spaces " + token, token + "'; id"] {
            a.token = bad
            await a.check(s)
            expectEqual(a.error, "Enter a DigitalOcean API token. It is one line of letters and digits, and a new one begins with dop_v1_.", bad)
        }
        expectEqual(agent.requests("cloud.who").count, 1, "only the one good token was sent")
        a.token = token
        for bad in ["a b", "--x", "a'b", ""] {
            a.name = bad
            await a.check(s)
            expectEqual(a.error, "A key name can contain letters, digits, dots, dashes and underscores.", bad)
        }
        // Closing the sheet clears the field.
        a.forget()
        expectEqual(a.token, "")
    }

    await Tests.run("a DigitalOcean token is not added under a key of another kind, or beside a key that is already for the team, and a team that is no id adds nothing") {
        let who = try JSONSerialization.data(withJSONObject: whose)
        let status = try JSONSerialization.data(withJSONObject: ["keys": [agentKey("digitalocean"), oceanKey()]])
        let agent = try FakeAgent { op, _ in op == "cloud.who" ? .raw(who) : op == "status" ? .raw(status) : .json(["status": "ok"]) }
        defer { agent.stop() }
        let s = store(agent)
        let calls = rootCalls(s)
        await s.refresh()
        let a = AddDigitalOceanState()
        a.planPath = agent.dir + "/digitalocean-plan.json"
        a.token = token
        await a.check(s)
        await a.add(s)
        expectEqual(a.error, "A key named digitalocean already exists and is not for DigitalOcean team \(team). Choose another name.")
        a.name = "do-2"
        await a.add(s)
        expectEqual(a.error, "Key do-shop is already for DigitalOcean team \(team). To store this token there, open that key and choose Replace.")
        expectEqual(calls().count, 0, "no administrator dialog")
        expectEqual(agent.requests("cloud.add").count, 0)
        expect(!FileManager.default.fileExists(atPath: a.planPath), "no plan written")
        // What the agent says the team is goes into what root runs: only an id is taken.
        for answer: [String: Any] in [["cloud": ["cloud": "digitalocean", "account": "x' ; id ; '"]], ["cloud": ["cloud": "digitalocean", "account": team.uppercased()]],
                                      ["cloud": ["cloud": "aws", "account": "111122223333"]], ["status": "ok"], ["error": "enter a valid access key ID"]] {
            let odd = try FakeAgent(["cloud.who": answer])
            defer { odd.stop() }
            let s2 = store(odd)
            let none = rootCalls(s2)
            let b = AddDigitalOceanState()
            b.token = token
            await b.check(s2)
            expectEqual(b.error, DigitalOcean.older, "\(answer)")
            expect(!b.checked, "not checked")
            await b.add(s2)
            expectEqual(none().count, 0)
            expectEqual(odd.requests("cloud.add").count, 0)
        }
        let refusing = try FakeAgent(["cloud.who": ["error": "DigitalOcean does not know this API token. It may have been deleted, or have ended"]])
        defer { refusing.stop() }
        let c = AddDigitalOceanState()
        c.token = token
        await c.check(store(refusing))
        expectEqual(c.error, "DigitalOcean does not know this API token. It may have been deleted, or have ended")
    }

    await Tests.run("Replace stores another token under the key through the administrator's step, which names an API token, and refuses one for another team") {
        let n = Counter()
        let status = try JSONSerialization.data(withJSONObject: ["keys": [oceanKey(["needs_admin": true])]])
        let who = try JSONSerialization.data(withJSONObject: whose)
        let agent = try FakeAgent { op, _ in
            switch op {
            case "status": return .raw(status)
            case "cloud.who": return .raw(who)
            case "cloud.add": return n.next() == 1 ? .json(["error": "only an administrator", "needs_admin": true]) : .json(["status": "stored"])
            default: return .json(["status": "ok"])
            }
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        let calls = rootCalls(s)
        let a = AddDigitalOceanState()
        (a.presetKey, a.name, a.token) = ("do-shop", "do-shop", token)
        await a.check(s)
        await a.add(s)
        expectEqual(a.error, nil)
        expectEqual(calls().count, 1, "no key is added: only the old token is forgotten")
        expectContains(calls().last?.script, "'agent-admin' 'forget-access-key' 'do-shop'")
        expectContains(calls().last?.script, "SecondKey wants to forget the API token that do-shop keeps on this Mac.")
        expectEqual(agent.requests("cloud.add").count, 2)
        expectEqual(agent.requests("cloud.add").last?["key"] as? String, "do-shop")
        expectEqual(a.phase, .done)
        expectEqual(a.token, "")
        // A token for another team is said so before anything is stored.
        let elsewhere = try JSONSerialization.data(withJSONObject: ["keys": [oceanKey(team: "99999999-7777-8888-9999-aaaaaaaaaaaa")]])
        let other = try FakeAgent { op, _ in op == "status" ? .raw(elsewhere) : op == "cloud.who" ? .raw(who) : .json(["status": "ok"]) }
        defer { other.stop() }
        let s2 = store(other)
        await s2.refresh()
        let b = AddDigitalOceanState()
        (b.presetKey, b.name, b.token) = ("do-shop", "do-shop", token)
        await b.check(s2)
        expectEqual(b.error, "This token is for DigitalOcean team \(team), and do-shop is for team 99999999-7777-8888-9999-aaaaaaaaaaaa. Nothing was stored.")
        await b.add(s2)
        expectEqual(other.requests("cloud.add").count, 0)
    }

    await Tests.run("Forget for a DigitalOcean key sends cloud.remove and says the token still works at DigitalOcean") {
        let agent = try FakeAgent(["status": ["keys": [oceanKey()]]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        await s.forgetAccessKey("do-shop")
        expectEqual(agent.requests("cloud.remove").first?["key"] as? String, "do-shop")
        expectContains(s.notes["do-shop"]?.text, "The API token was removed from this Mac. It still works at DigitalOcean.")
        s.addDigitalOcean(to: "do-shop")
        expect(s.showAddDigitalOcean && s.addDigitalOceanKey == "do-shop", "Replace opens the sheet for that key")
    }
}

// MARK: Confirming a new key, in Safari on this Mac

@MainActor
func confirmTests() async {
    await Tests.run("a key that waits to be confirmed opens Safari at its own card on the approval site") {
        let agent = try FakeAgent(["status": ["site": "https://mac.example.ts.net", "keys": [agentKey("staging", status: "unconfirmed"), agentKey("prod")]]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        s.openConfirm("staging")
        expectEqual(TestRecord.inSafari.map(\.absoluteString), ["https://mac.example.ts.net/#k-staging"])
        expectEqual(TestRecord.opened.count, 1, "opened once, in Safari")
        // Opening the site is all the app does: the agent was only asked how things are.
        expect(Set(agent.ops).isSubset(of: ["status", "info"]), "the agent was asked \(agent.ops)")
    }

    await Tests.run("the confirm link is built only from an http or https site and a checked key name") {
        expectEqual(Store.confirmURL(site: "https://mac.example.ts.net:8443", key: "web-1.prod_a")?.absoluteString,
                    "https://mac.example.ts.net:8443/#k-web-1.prod_a")
        expectEqual(Store.confirmURL(site: "http://localhost:8446/", key: "staging")?.absoluteString, "http://localhost:8446/#k-staging")
        expectEqual(Store.confirmURL(site: "https://mac.example.ts.net/?x=1#old", key: "staging")?.absoluteString,
                    "https://mac.example.ts.net/#k-staging", "the site's own query and fragment go")
        for site in ["file:///etc/passwd", "javascript:alert(1)", "https://", "", "mac.example.ts.net"] {
            expect(Store.confirmURL(site: site, key: "staging") == nil, "a link from \(site)")
        }
        expect(Store.confirmURL(site: nil, key: "staging") == nil, "a link with no site")
        for name in ["", "../x", "a b", "a#b", "a?b", "-x", "a/b", "k%2Fx", String(repeating: "a", count: 65)] {
            expect(Store.confirmURL(site: "https://mac.example.ts.net", key: name) == nil, "a link for the name \(name)")
        }
        // The iPhone needs Tailscale for the site on the tailnet. On localhost no phone opens the
        // site, so there is no code to scan and nothing is said of one.
        expectContains(ConfirmGuide.phoneWords(site: "https://mac.example.ts.net") ?? "", "with Tailscale on")
        for local in ["http://localhost:8446", "http://127.0.0.1:8446", "http://[::1]:8446"] {
            expect(ConfirmGuide.phoneWords(site: local) == nil, "a code for the phone at \(local)")
            expect(!Phone.allowStep(siteOnThisMac: true).contains("scan"), "a code to scan for a site on this Mac")
        }
        expectContains(Phone.allowStep(siteOnThisMac: false), "scan the code")
        expectContains(Phone.allowStep(siteOnThisMac: true), "Allow with Passkey")
        expectEqual(TouchIDWords.leave, "Leave Waiting")
        // A bad site or name opens nothing and watches nothing.
        let agent = try FakeAgent(["status": ["site": "file:///etc/passwd", "keys": [agentKey("staging", status: "unconfirmed")]]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        s.openConfirm("staging")
        expectEqual(TestRecord.opened, [])
        expect(!s.watchingConfirm("staging"), "watching after nothing was opened")
    }

    await Tests.run("a key made in a terminal is told once in a notification, and its tap opens the key's page") {
        let reads = Counter()
        let agent = try FakeAgent { op, _ in
            guard op == "status" else { return .json(["status": "ok"]) }
            switch reads.next() {
            case 1: return .json(["keys": [agentKey("prod")]])
            case 2: return .json(["keys": [agentKey("prod"), agentKey("cli", status: "missing")]])
            default: return .json(["keys": [agentKey("prod"), agentKey("cli", status: "unconfirmed")]])
            }
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        await s.refresh()
        expectEqual(TestRecord.notifications, [], "nothing while the key is not made")
        await s.refresh()
        await s.refresh()
        await s.refresh()
        expectEqual(TestRecord.notifications, ["cli needs to be confirmed: Open SecondKey to compare its code and confirm it with a passkey."])
        expectEqual(TestRecord.notificationKeys, ["cli"])
        s.notifier.open("cli")
        expectEqual(s.selection, "cli")
        expectEqual(TestRecord.forward, 1, "the window came forward")
        s.notifier.open("../nothing")
        expectEqual(s.selection, "cli", "a name that is no key opens nothing")
    }

    await Tests.run("a key made in the app is not told in a notification: its own page or sheet leads the way") {
        let reads = Counter()
        let agent = try FakeAgent { op, _ in
            guard op == "status" else { return .json(["status": "ok"]) }
            return .json(["keys": reads.next() == 1 ? [agentKey("prod")] : [agentKey("prod"), agentKey("made", status: "unconfirmed")]])
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        s.makingKeys(["made"])
        await s.refresh()
        expectEqual(TestRecord.notifications, [])
    }

    await Tests.run("the app reads the status faster while a confirmation was opened and stops once the key is confirmed") {
        let confirmed = Flag()
        let agent = try FakeAgent { op, _ in
            guard op == "status" else { return .json(["status": "ok"]) }
            return .json(["site": "https://mac.example.ts.net", "keys": [agentKey("staging", status: confirmed.isSet ? "ready" : "unconfirmed")]])
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        expectEqual(s.readEvery, 10, "the usual pace before anything was opened")
        s.openConfirm("staging")
        expectEqual(s.readEvery, 3, "faster while the confirmation is open")
        await s.refresh()
        expectEqual(s.readEvery, 3, "still faster while the key waits")
        confirmed.set()
        await s.refresh()
        expectEqual(s.readEvery, 10, "the usual pace once it is confirmed")
        expect(!s.watchingConfirm("staging"), "still watching a confirmed key")
    }

    await Tests.run("a confirmed key closes the guide and says so, and the window comes forward only if the watch was set") {
        let confirmed = Flag()
        let agent = try FakeAgent { op, _ in
            guard op == "status" else { return .json(["status": "ok"]) }
            let st = confirmed.isSet ? "ready" : "unconfirmed"
            return .json(["site": "https://mac.example.ts.net", "keys": [agentKey("watched", status: st), agentKey("other", status: st)]])
        }
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        s.openConfirm("watched")
        confirmed.set()
        await s.refresh()
        expectEqual(s.notes["watched"]?.text, "Confirmed. It can now be unlocked.")
        expectEqual(s.notes["other"]?.text, "Confirmed. It can now be unlocked.")
        expectEqual(TestRecord.forward, 1, "forward once, for the key whose confirmation was opened here")
        expectEqual(s.unconfirmedKeys.map(\.name), [], "the menu has nothing left to confirm")
    }

    await Tests.run("the menu lists a key that waits to be confirmed") {
        let agent = try FakeAgent(["status": ["keys": [agentKey("staging", status: "unconfirmed"), agentKey("prod"), agentKey("gone", status: "missing")]]])
        defer { agent.stop() }
        let s = store(agent)
        await s.refresh()
        expectEqual(s.unconfirmedKeys.map(\.name), ["staging"])
    }

    await Tests.run("the app has no way to confirm a key: no agent call of that kind") {
        // Every op the app sends the local agent, read from its source: none confirms a key,
        // and a new one has to be added here on purpose.
        let dir = "app/macos"
        let files = try FileManager.default.contentsOfDirectory(atPath: dir).filter { $0.hasSuffix(".swift") }
        var ops = Set<String>()
        for f in files {
            let text = try String(contentsOfFile: dir + "/" + f, encoding: .utf8)
            let re = try NSRegularExpression(pattern: #"op: "([a-z.]+)""#)
            for m in re.matches(in: text, range: NSRange(text.startIndex..., in: text)) {
                ops.insert(String(text[Range(m.range(at: 1), in: text)!]))
            }
        }
        expect(!ops.isEmpty, "no op found in \(dir)")
        expect(!ops.contains { $0.contains("confirm") }, "an op that confirms: \(ops.sorted())")
        // "activity" reads this Mac's own history; the agent has no op under that name that changes anything.
        let known: Set<String> = ["activity", "cloud.remove", "info", "key.delete", "lock", "lock.all", "name.set", "notify.status", "notify.test",
                                  "presence", "status", "touchid.approve", "touchid.offer", "touchid.prompt", "touchid.remove", "touchid.test", "watch",
                                  // Unlock… asks for an unlock, as the command does, and hears how it ended. It
                                  // approves nothing: the request waits for a passkey, Touch ID or Face ID like any.
                                  "unlock", "wait",
                                  // Stores a sign-in to Microsoft that the local agent already holds, by the
                                  // name the agent gave it. It confirms no key and unlocks none.
                                  "cloud.add"]
        expectEqual(ops.subtracting(known).sorted(), [], "an op the app did not send before")
        let confirmSource = try String(contentsOfFile: dir + "/ConfirmKey.swift", encoding: .utf8)
        expect(!confirmSource.contains("AgentRequest") && !confirmSource.contains("Program.run") && !confirmSource.contains("runAsAdmin"),
               "ConfirmKey.swift talks to the agent or runs secondkey")
    }
}

// Set from the test, read on the fake agent's thread.
final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var on = false
    func set() { lock.lock(); on = true; lock.unlock() }
    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return on }
}
