import AppKit
import Foundation
import LocalAuthentication
import UserNotifications

// What the app knows, refreshed from the local agent. The agent is the only source: the app
// keeps nothing on disk and changes nothing in ~/.secondkey.
#if PROBE
// Set by the drawing tool (.claude/skills/app-ui) when the keys are made up: what the installed
// secondkey would say, by its arguments. While it is set nothing of this Mac is asked or read:
// no agent's socket, no installed command, no service, so that a picture shows nothing real.
nonisolated(unsafe) var probeMadeUp: [String: String]?
#endif

@MainActor
final class Store: ObservableObject {
    @Published private(set) var keys: [AgentKey] = []
    @Published private(set) var accepts: [AcceptedPasskey] = []
    // Requests of other Macs that wait, which Touch ID here may approve.
    @Published private(set) var others: [AgentOther] = []
    // The other Macs this one approves for, and what it approved for them.
    @Published private(set) var macs: [AgentMac] = []
    @Published private(set) var approved: [AgentApproved] = []
    @Published private(set) var site: String?
    // How you hear of a request: the phones, ntfy or Telegram, and whether a phone has stopped
    // showing its notifications. Read at the start, on the Settings page and now and then.
    @Published var notify: NotifyStatus?
    private var notifyRead = Date.distantPast
    @Published private(set) var agentName: String?
    // What you called this Mac, for your other Macs and this app; nil when it has no name.
    @Published private(set) var macName: String?
    @Published private(set) var broker: String?
    @Published private(set) var agentPubkey: String?
    @Published private(set) var problem: String?
    @Published private(set) var loaded = false
    // When `keys` was read, so the time left can count down between reads.
    @Published private(set) var readAt = Date()
    @Published var now = Date()
    // The last thing that happened to each key, in words: approved, denied, withdrawn.
    @Published var notes: [String: Note] = [:]
    @Published var busy: Set<String> = []
    // What `key install` or `key check` last said, per key.
    @Published var outputs: [String: Output] = [:]
    // A key a server moved to, and that server: its line goes on once the key is confirmed.
    var installWhenReady: [String: String] = [:]
    // What was typed in the search on the Servers page, kept while one of its servers is open,
    // so Back finds the list as it was left.
    private(set) var serverQuery = ""
    // The Add servers sheet; with a key named, to add servers to that key.
    @Published var showAdd = false
    @Published var showAddPasskey = false
    @Published var showAddPhone = false
    var addPresetKey: String?
    // The sheet opens on GitHub or GitLab.
    var addPresetGit = false
    // The sheet opens on the list from your ssh config.
    var addPresetConfig = false

    func addServers(to key: String? = nil, fromConfig: Bool = false) {
        addPresetKey = key
        addPresetGit = false
        addPresetConfig = fromConfig
        showAdd = true
    }

    func addGitHost() {
        addPresetKey = nil
        addPresetGit = true
        showAdd = true
    }

    // The sheet for an AWS account; with a key named, to give that key another access key.
    @Published var showAddAWS = false
    var addAWSKey: String?

    func addAWS(to key: String? = nil) {
        addAWSKey = key
        showAddAWS = true
    }

    // The sheet for a sign-in to Azure (AddAzure.swift), and the keys a sign-in is under way for.
    @Published var showAddAzure = false
    @Published var signingIn: Set<String> = []
    // Each sign-in that waits for the browser, to end it when the person gives up.
    var signInTasks: [String: Task<Void, Never>] = [:]
    // Reads in a row with no answer. After two, what is shown of the keys is old.
    @Published var failedReads = 0
    var lastRead = Date.distantPast
    var servicesRead = Date.distantPast

    func addAzure() { showAddAzure = true }

    // The sheet for a DigitalOcean API token (AddDigitalOcean.swift); with a key named, to give
    // that key another token.
    @Published var showAddDigitalOcean = false
    var addDigitalOceanKey: String?

    func addDigitalOcean(to key: String? = nil) {
        addDigitalOceanKey = key
        showAddDigitalOcean = true
    }

    // The sheet for a key that signs files (AddSign.swift).
    @Published var showAddSign = false

    func addSign() { showAddSign = true }

    // Names this Mac for your other Macs and this app, at its broker. Empty takes the name away.
    // A label only: the agent's name in the policy, which approvals name, stays.
    func setMacName(_ name: String) async -> String? {
        let n = name.trimmingCharacters(in: .whitespaces)
        if !n.isEmpty && (n.count > 40 || n.contains(where: { $0.isNewline || $0.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) } })) {
            return "The name must be one line of at most 40 characters."
        }
        let c = client
        let r = await offPool { Result { try c.call(AgentRequest(op: "name.set", name: n)) } }
        let failed: String? = switch r {
        case .success(let rep): rep.error.flatMap { $0.isEmpty ? nil : $0 }
        case .failure(let e): e.localizedDescription
        }
        if failed == nil { macName = n.isEmpty ? nil : n }
        await refresh()
        return failed
    }

    // Forgets what a key for a cloud keeps, as `secondkey aws remove`, `secondkey azure remove`
    // and `secondkey digitalocean remove`: an access key, a sign-in or an API token. The key
    // itself stays.
    func forgetAccessKey(_ key: String) async {
        busy.insert(key)
        defer { busy.remove(key) }
        let kind = keys.first { $0.name == key }?.cloudKind
        if let failed = await orAsAdmin(AgentRequest(op: "cloud.remove", key: key), "forget-access-key") {
            note(key, failed, .problem)
        } else if kind == .azure {
            note(key, "The sign-in was removed from this Mac. Microsoft accepts it until it ends or is signed out at mysignins.microsoft.com.", .done)
        } else if kind == .digitalOcean {
            note(key, "The API token was removed from this Mac. It still works at DigitalOcean. If nothing else uses it, delete it in the control panel, under API.", .done)
        } else {
            note(key, "The access key was removed from this Mac. It still works at AWS. If nothing else uses it, delete it in the IAM console.", .done)
        }
        await refresh()
    }
    // Whether the installed secondkey checks you keep a way in before deleting; nil until known.
    @Published var removalGuarded: Bool?
    // The services on this Mac, as launchd reports them; empty until read.
    @Published var services: [ServiceInfo] = []
    @Published var serviceNote: String?
    @Published var selection: String? {
        didSet {
            if let old = oldValue, Pane.lists.contains(old) { keyFrom = old }
            if oldValue == Pane.servers, Pane.serverName(selection) != nil {
                // A server opened from the Servers page: what was typed is kept for Back.
                serverQuery = query
                if !query.isEmpty { query = "" }
            } else if selection == Pane.servers, Pane.serverName(oldValue) != nil {
                if query != serverQuery { query = serverQuery }
                serverQuery = ""
            } else {
                // Going anywhere else ends a search: its results stand in place of the page.
                if !query.isEmpty { query = "" }
                serverQuery = ""
            }
        }
    }
    // What is typed in the window's search field, the one search there is. While it is not
    // empty the results show in place of the page; on the Servers page it narrows the list,
    // and what else it finds shows under it.
    @Published var query = ""
    // Setup was hidden from the sidebar; it comes back only while a step is needed.
    @Published var setupHidden = UserDefaults.standard.bool(forKey: Setup.hiddenPref)
    // The list last shown, which a key's page opened from it goes back to.
    private(set) var keyFrom: String?
    // The key the Unlock sheet is about; nil when it is closed.
    @Published var unlockAsk: String?
    // The Activity page: this Mac's requests as last read, what went wrong reading them, and
    // the key picked to show alone ("" for all).
    @Published private(set) var activity: AgentActivity?
    @Published private(set) var activityError: String?
    @Published private(set) var activityLoading = false
    @Published var activityKey = ""
    // The key the Activity shown was read for, and how many reads are on their way.
    private var activityRead = ""
    private var activityReads = 0
    // For the tests, which have no installed service: whether to act as if there were one.
    var serviceOverride: Bool?
    // Touch ID on this Mac, as the agent reports it; nil when it is off.
    @Published private(set) var touchID: AgentTouchID?
    @Published var touchIDError: String?
    @Published private(set) var touchIDSigning = false
    @Published private(set) var touchIDBusy = false
    private var touchIDWindow: TouchIDWindow?
    // The request the window is for: it closes when that request stops waiting.
    private var touchIDWindowID: String?
    // Requests the window already opened for by itself: each opens it once.
    private var prompted = Set<String>()
    // Where a request is approved first, and when the broker was last told whether you are here.
    @Published private(set) var approveOn = Prefs.approveOn
    private var presenceSent = Date.distantPast

    // Worked out again for each call, so an agent installed or restarted later is found.
    var client: AgentClient { fixedClient ?? AgentClient.resolve() }
    private let fixedClient: AgentClient?
    // The app's store reads by itself: every second, a watch on the agent, the services. One
    // that is not live (the tests in test/app) does only what it is asked.
    let isLive: Bool
    private var refreshing = false
    private var refreshAgain = false
    var nextRead = Date.distantPast
    // Keys whose confirmation was opened in Safari from here, until when the status is read
    // faster for them (ConfirmKey.swift).
    var confirmWatch: [String: Date] = [:]
    // Opens the main window when none is open; set by a view, which alone can.
    var openMain: (() -> Void)?

    let notifier = Notifier()

    // How Touch ID signs a prompt, and how a command runs as root. The app keeps these; the tests
    // put in their own, so they need no finger and show no administrator dialog.
    var touchIDSign: (TouchIDPrompt, LAContext, String) async throws -> TouchID.Approval = TouchID.approve(_:context:reason:)
    var asRoot: (_ program: String, _ appleScript: String) throws -> String = Program.runAsRoot

    init(client: AgentClient? = nil, live: Bool = true) {
        fixedClient = client
        isLive = live
        Prefs.register()
        notifier.onOpen = { [weak self] name in self?.showKey(name) }
        guard live else { return }
#if !PROBE
        notifier.askIfNeeded()
#endif
        Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.tick() }
        }
        Task { await refresh() }
        Task { await watch() }
        Task { await readInfo() }
        Task { removalGuarded = await Program.guardsRemoval(socket: self.client.path) }
    }

    // How often the time the views show moves on: each second while a time left is shown to the
    // second, which is for an unlock with under a day to go, and else once a minute. Every view
    // that reads the store is drawn again at each step, so a Mac with nothing unlocked, or
    // with a key unlocked for days, is not drawn again every second.
    static func shownEvery(lefts: [Int]) -> TimeInterval {
        lefts.contains { $0 < Day.seconds } ? 1 : 60
    }

    // The seconds left of everything unlocked, here and on the other Macs, at a time.
    private func lefts(at: Date) -> [Int] {
        let gone = Int(at.timeIntervalSince(readAt))
        return keys.flatMap { $0.allUnlocks.map { Int($0.left ?? 0) - gone } }
            + macs.flatMap { ($0.keys ?? []).filter(\.isUnlocked).map { Int($0.left ?? 0) - gone } }
    }

    private func tick() {
        let at = Date()
        let lefts = lefts(at: at)
        if at.timeIntervalSince(now) >= Self.shownEvery(lefts: lefts) { now = at }
        if at.timeIntervalSince(presenceSent) >= 30 { Task { await sendPresence() } }
        if at.timeIntervalSince(notifyRead) >= 300 { Task { await readNotify() } }
        let gone = Int(at.timeIntervalSince(readAt))
        notifier.update(keys) { Int($0.left ?? 0) - gone }
        // A key past its time is locked by the agent; read again rather than show 0:00.
        let expired = lefts.contains { $0 <= 0 }
        // Not every second: with the service stopped the answer does not change, and each
        // read is a connection and three programs run.
        if at >= nextRead || (expired && at.timeIntervalSince(lastRead) >= 5) { Task { await refresh() } }
    }

    func secondsLeft(_ k: AgentKey) -> Int {
        Int(k.left ?? 0) - Int(now.timeIntervalSince(readAt))
    }

    func secondsLeft(_ u: AgentUnlock) -> Int {
        Int(u.left ?? 0) - Int(now.timeIntervalSince(readAt))
    }

    func secondsLeft(_ k: AgentMacKey) -> Int {
        Int(k.left ?? 0) - Int(now.timeIntervalSince(readAt))
    }

    // The other Mac whose page is open, if one is.
    var selectedMac: AgentMac? { macs.first { Pane.otherMac($0.name) == selection } }

    // Every unlock and every waiting request, with its key, for the menu.
    var unlocks: [(key: AgentKey, unlock: AgentUnlock)] {
        keys.flatMap { k in k.allUnlocks.map { (key: k, unlock: $0) } }
    }
    var waitingRequests: [(key: AgentKey, request: AgentPending)] {
        keys.flatMap { k in k.allWaiting.map { (key: k, request: $0) } }
    }

    var unlockedKeys: [AgentKey] { keys.filter(\.isUnlocked) }
    // Some key stays unlocked until it is locked, past what any unlock by its time would last.
    var staysUnlocked: Bool { unlocks.contains { $0.key.staysUntilLocked(secondsLeft($0.unlock)) } }
    var pendingKeys: [AgentKey] { keys.filter(\.isPending) }

    // A status as the app keeps it: each name once, and nothing set that did not change, since
    // every view that reads the store is drawn again when something of it is set.
    private func take(_ rep: AgentReply) {
        func set<T: Equatable>(_ path: ReferenceWritableKeyPath<Store, T>, _ new: T) {
            if self[keyPath: path] != new { self[keyPath: path] = new }
        }
        set(\.keys, (rep.keys ?? []).once(by: \.name).sorted { $0.name < $1.name })
        set(\.accepts, (rep.accepts ?? []).once { $0 })
        set(\.others, (rep.others ?? []).once(by: \.id))
        set(\.macs, (rep.macs ?? []).once(by: \.name).map { m in
            var m = m
            m.keys = m.keys?.once(by: \.name)
            return m
        })
        set(\.approved, (rep.approved ?? []).once { $0 })
        set(\.site, rep.site)
        set(\.macName, rep.name)
        set(\.touchID, rep.touchId)
    }

#if PROBE
    // For drawing the views in a check, with keys the check makes up and no agent asked.
    private var probing = false
    func probe(_ rep: AgentReply) {
        probing = true
        take(rep)
        notify = rep.notify
        (agentName, broker, agentPubkey, problem, loaded, readAt) = (rep.agent, rep.broker, rep.pubkey, nil, true, Date())
    }
    func probeTouchID(_ t: AgentTouchID?) { touchID = t }
    func probeSite(_ s: String?) { site = s }
    func probeOthers(_ o: [AgentOther]) { others = o; keys = [] }
    func probeOthersOnly(_ o: [AgentOther]) { others = o }
    func probeMacs(_ m: [AgentMac], _ a: [AgentApproved]) { macs = m; approved = a }
    func probeNotify(_ n: NotifyStatus?) { notify = n }
    func probeActivity(_ a: AgentActivity?, error: String? = nil) { activity = a; activityError = error }
    // One key as a drawing needs it: say, one that keeps nothing yet.
    func probeKey(_ name: String, _ change: (inout AgentKey) -> Void) {
        if let i = keys.firstIndex(where: { $0.name == name }) { change(&keys[i]) }
    }
#endif

    // The Activity page asks through the agent for this Mac's requests, of one key when
    // activityKey names it. The answer is shown and nothing else is done with it.
    func readActivity() async {
#if PROBE
        if probing { return }
#endif
        let (c, key) = (client, activityKey)
        // What is shown was read for another key: gone, so that a read that fails does not
        // leave it under this key's name.
        if key != activityRead { (activity, activityError) = (nil, nil) }
        activityRead = key
        activityReads += 1
        activityLoading = true
        defer {
            activityReads -= 1
            activityLoading = activityReads > 0
        }
        let r: Result<AgentReply, Error> = await offPool {
            Result { try c.call(AgentRequest(op: "activity", key: key.isEmpty ? nil : key), timeout: 30) }
        }
        // A filter picked meanwhile has its own answer on the way.
        guard key == activityKey else { return }
        switch r {
        case .success(let rep):
            if let e = rep.error, !e.isEmpty {
                activityError = e
            } else if let a = rep.activity {
                (activity, activityError) = (a, nil)
            } else {
                activityError = "The installed SecondKey is older than this app and keeps no Activity for it. Update SecondKey."
            }
        case .failure(let e):
            activityError = e.localizedDescription
        }
    }

    // The approval site's Activity page, in the browser on this Mac: every Mac's requests.
    func openActivityPage() {
        guard let s = site, let u = URL(string: s + "/activity"), u.scheme == "https" || u.scheme == "http" else { return }
        openInBrowser(u)
    }

    // Asks the broker, through the agent, how notifications are set up.
    func readNotify() async {
#if PROBE
        if probing { return }
#endif
        notifyRead = Date()
        let c = client
        let r = await offPool { try? c.call(AgentRequest(op: "notify.status"), timeout: 20) }
        if let n = r?.notify { notify = n }
    }

    // What to warn about without anyone testing. Nil when all is well or nothing is known.
    var notifyWarning: Notice? { Notice.missed(notify) }

    func refresh() async {
#if PROBE
        if probing { return }
#endif
        // Asked for during a read: that read may be from before what was just done, so one more
        // follows it. Lock would else show the key unlocked until the next timer.
        guard !refreshing else { refreshAgain = true; return }
        refreshing = true
        defer {
            refreshing = false
            if refreshAgain {
                refreshAgain = false
                Task { await refresh() }
            }
        }
        let c = client
        let result = await offPool { Result { try c.call(AgentRequest(op: "status")) } }
        switch result {
        case .success(let rep):
            if let e = rep.error, !e.isEmpty {
                problem = e
            } else {
                problem = nil
                failedReads = 0
                var before: [String: String] = [:]
                for k in keys { before[k.name] = k.status ?? "" }
                take(rep)
                readAt = Date()
                now = readAt
                notifier.update(keys) { self.secondsLeft($0) }
                confirmedSince(before)
                for (k, server) in installWhenReady where keys.contains(where: { $0.name == k && $0.status == "ready" }) {
                    installWhenReady[k] = nil
                    Task { await runOnServers(k, install: true, only: server) }
                }
                if selection == nil || !keys.contains(where: { $0.name == selection }) && !Pane.fixed.contains(selection ?? "") && selectedMac == nil
                    && Pane.serverName(selection) == nil {
                    // A Mac with no key of its own opens on the Mac it approves for.
                    // And a Mac with nothing yet, on what is left to set up.
                    selection = keys.isEmpty && selection == nil ? macs.first.map { Pane.otherMac($0.name) } ?? Pane.setup : Pane.keys
                }
                if agentName == nil { Task { await readInfo() } }
                await promptIfWaiting()
            }
        case .failure(let err):
            problem = err.localizedDescription
            failedReads += 1
        }
        loaded = true
        lastRead = Date()
        // Also when the agent does not answer: that may be because it is stopped. Otherwise
        // once a minute: the Services page reads for itself when it is shown.
        if problem != nil || lastRead.timeIntervalSince(servicesRead) >= 60 {
            servicesRead = lastRead
            Task { await readServices() }
        }
        nextRead = Date().addingTimeInterval(readEvery)
    }

    // Faster while a request waits for the phone, or a confirmation was opened in Safari from
    // here, so the approval or the confirmation shows soon after the tap.
    var readEvery: TimeInterval {
        pendingKeys.isEmpty && !confirmWatch.keys.contains(where: watchingConfirm) ? 10 : 3
    }

    // A key the app itself is about to make: its page or sheet already says to confirm it, so it
    // gets no notification.
    func makingKeys(_ names: [String]) {
        for n in names { notifier.madeHere.insert(n) }
    }

    private func readInfo() async {
#if PROBE
        if probing { return }
#endif
        let c = client
        guard let rep = await offPool({ try? c.call(AgentRequest(op: "info")) }),
              rep.error == nil
        else { return }
        agentName = rep.agent
        broker = rep.broker
        agentPubkey = rep.pubkey
    }

    // Locks a key, or withdraws its request if it is still waiting: `secondkey lock NAME`.
    func lock(key: String) async {
        busy.insert(key)
        defer { busy.remove(key) }
        let wasPending = keys.first { $0.name == key }?.isPending ?? false
        let c = client
        let r = await offPool { Result { try c.call(AgentRequest(op: "lock", key: key)) } }
        switch r {
        case .success(let rep):
            if let e = rep.error, !e.isEmpty, rep.status != "locked" {
                note(key, e, .problem)
            } else if let w = rep.warning, !w.isEmpty {
                note(key, w.prefix(1).uppercased() + w.dropFirst(), .problem)
            } else {
                note(key, wasPending ? "The request was withdrawn." : "Locked.", .done)
            }
        case .failure(let err):
            note(key, err.localizedDescription, .problem)
        }
        await refresh()
    }

    // Locks one unlock, or withdraws one waiting request, by its id: the others of the key, for
    // other programs, stay as they are.
    func lock(key: String, id: String, wasPending: Bool) async {
        busy.insert(key)
        defer { busy.remove(key) }
        let c = client
        let r = await offPool { Result { try c.call(AgentRequest(op: "lock", id: id)) } }
        switch r {
        case .success(let rep):
            if let e = rep.error, !e.isEmpty, rep.status != "locked" {
                note(key, e, .problem)
            } else if let w = rep.warning, !w.isEmpty {
                note(key, w.prefix(1).uppercased() + w.dropFirst(), .problem)
            } else {
                note(key, wasPending ? "The request was withdrawn." : "Locked for that program.", .done)
            }
        case .failure(let err):
            note(key, err.localizedDescription, .problem)
        }
        await refresh()
    }

    // `secondkey lock all`: one operation in the local agent, which forgets every unlocked key
    // and withdraws every waiting request under its own lock, so a key unlocked since the
    // app last looked is not missed.
    func lockAll() async {
        let c = client
        let r = await offPool { Result { try c.call(AgentRequest(op: "lock.all")) } }
        switch r {
        case .success(let rep):
            for k in rep.keys ?? [] {
                note(k.name, k.isUnlocked ? "Locked." : "The request was withdrawn.", .done)
            }
            if let w = rep.warning, !w.isEmpty, let first = rep.keys?.first {
                note(first.name, w.prefix(1).uppercased() + w.dropFirst(), .problem)
            }
            if let e = rep.error, !e.isEmpty { problem = e }
        case .failure(let err):
            problem = err.localizedDescription
        }
        await refresh()
    }

    // MARK: Touch ID

    // Turning it on makes a new key in the chip and gives it to the agent, which offers it to
    // the broker. A passkey then allows it on the Passkeys page. Turning it off forgets it.
    func setTouchID(_ on: Bool) async {
        touchIDBusy = true
        defer { touchIDBusy = false }
        touchIDError = nil
        // It tells you when a key still needs the phone, and when Touch ID can take it over.
#if !TESTS
        if on { _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) }
#endif
        let c = client
        let r: Result<AgentReply, Error> = await offPool {
            Result {
                if on {
                    let k = try TouchID.make()
                    return try c.call(AgentRequest(op: "touchid.offer", publicKey: k.publicKey, blob: k.blob,
                                                   boxKey: k.boxKey, boxBlob: k.boxBlob))
                }
                return try c.call(AgentRequest(op: "touchid.remove"))
            }
        }
        switch r {
        case .success(let rep):
            if let e = rep.error, !e.isEmpty { touchIDError = e }
            else if let w = rep.warning, !w.isEmpty { touchIDError = w }
        case .failure(let err):
            touchIDError = err.localizedDescription
        }
        await refresh()
    }

    // Touch ID approves a key whose other half the broker keeps, or of which it holds a copy
    // for Touch ID. A key kept only with passkeys gets that copy at its next unlock.
    func touchIDCan(_ key: AgentKey) -> Bool {
        touchID?.allowed == true && key.touchId == "ready"
    }

    func setApproveOn(_ a: ApproveOn) {
        approveOn = a
        UserDefaults.standard.set(a.rawValue, forKey: "approveOn")
        Task { await sendPresence() }
    }

    // Whether you count as at this Mac: set by hand, or the screen unlocked and the keyboard or
    // mouse used in the last five minutes.
    var personHere: Bool {
        switch approveOn {
        case .mac: return true
        case .phone: return false
        case .auto:
            let session = CGSessionCopyCurrentDictionary() as? [String: Any]
            let locked = session?["CGSSessionScreenIsLocked"] as? Bool ?? false
            let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: ~0)!)
            return !locked && idle < 300
        }
    }

    // Keeps one call open to the local agent that answers as soon as a request starts or stops
    // waiting, so a new request's Touch ID window opens at once rather than at the next read.
    // The agent answers from its own memory; the broker is not asked.
    private func watch() async {
#if PROBE
        return
#else
        var since: Int64 = -1
        while true {
            let c = client
            let s = since
            let r = await offPool { try? c.call(AgentRequest(op: "watch", wait: 25, since: s), timeout: 35) }
            guard let rep = r, rep.error?.isEmpty ?? true else {
                // No agent, or one from before watch: the reads every few seconds still work.
                try? await Task.sleep(for: .seconds(10))
                continue
            }
            let first = since == -1
            since = rep.gen ?? 0
            // Answered on the phone, withdrawn or ended: its window has nothing left to approve.
            if let id = touchIDWindowID, !(rep.waiting ?? []).contains(where: { $0.id == id }) {
                touchIDWindow?.close()
            }
            if first { continue }
            for w in rep.waiting ?? [] where !prompted.contains(w.id) {
                if w.mac != nil {
                    // Another Mac's request: this Mac has no key of that name to go by.
                    if w.ready == true, touchID?.forOthers == true, personHere, touchIDWindow == nil {
                        prompted.insert(w.id)
                        await openTouchID(key: w.key, id: w.id, quiet: true)
                    }
                    continue
                }
                if let k = keys.first(where: { $0.name == w.key }), touchIDCan(k), personHere, touchIDWindow == nil {
                    prompted.insert(w.id)
                    await openTouchID(key: w.key, id: w.id, quiet: true)
                }
            }
            await refresh()
        }
#endif
    }

    // Tells the broker, through the agent, whether you are here, so that it holds the phone's
    // notification for a request Touch ID can approve. It approves nothing either way. A Mac
    // that approves only for other Macs says so too: their requests open a window here.
    private func sendPresence() async {
#if PROBE
        if probing { return }
#endif
        presenceSent = Date()
        guard touchID?.forOthers == true else { return }
        let here = personHere
        let c = client
        _ = await offPool { try? c.call(AgentRequest(op: "presence", here: here)) }
    }

    // A request that starts waiting opens the window by itself, once.
    private func promptIfWaiting() async {
        guard touchID?.allowed == true, personHere else { return }
        let waiting = waitingRequests
        prompted.formIntersection(waiting.map(\.request.id) + others.map(\.id))
        guard touchIDWindow == nil,
              let next = waiting.first(where: { !prompted.contains($0.request.id) && touchIDCan($0.key) }) else { return }
        prompted.insert(next.request.id)
        await openTouchID(key: next.key.name, id: next.request.id, quiet: true)
    }

    // quiet: opened by itself, so a request Touch ID cannot approve (a key kept only with
    // passkeys) just waits for the phone, with no complaint.
    func openTouchID(key: String, id: String, quiet: Bool = false) async {
        let c = client
        let r = await offPool { Result { try c.call(AgentRequest(op: "touchid.prompt", id: id)) } }
        guard case .success(let rep) = r, rep.error?.isEmpty ?? true, let prompt = rep.prompt else {
            if !quiet {
                switch r {
                case .success(let rep): note(key, rep.error ?? "Touch ID cannot approve this request.", .problem)
                case .failure(let err): note(key, err.localizedDescription, .problem)
                }
            }
            return
        }
        touchIDWindow?.close()
        touchIDError = nil
        let w = TouchIDWindow(store: self, prompt: prompt)
        w.onClose = { [weak self, weak w] in
            Task { @MainActor in
                if let self, self.touchIDWindow === w { self.touchIDWindow = nil; self.touchIDWindowID = nil }
            }
        }
        touchIDWindow = w
        touchIDWindowID = id
        w.show()
    }

    // A new prompt for the open window, for a shorter time than asked (nil: the time asked). The
    // agent gets a new text and nonce from the broker and checks them; the window shows and
    // signs only what comes back. The error is for the window to show.
    func touchIDPrompt(id: String, duration: String?) async -> (TouchIDPrompt?, String?) {
        let c = client
        let r = await offPool { Result { try c.call(AgentRequest(op: "touchid.prompt", id: id, duration: duration)) } }
        switch r {
        case .success(let rep):
            if let e = rep.error, !e.isEmpty { return (nil, e) }
            guard let p = rep.prompt, p.id == id else { return (nil, "SecondKey could not prepare the Touch ID request. Try again.") }
            return (p, nil)
        case .failure(let err):
            return (nil, err.localizedDescription)
        }
    }

    // True when Touch ID stopped waiting with nothing to say: the window closed, or macOS gave up
    // on a touch that did not come. The window, if still open, offers to wait again.
    @discardableResult
    func approveTouchID(_ p: TouchIDPrompt, context la: LAContext) async -> Bool {
        touchIDError = nil
        let reason = "approve unlocking \(p.key) for \(formatDuration(parseGoDuration(p.duration) ?? 0))"
        let approval: TouchID.Approval
        do {
            approval = try await touchIDSign(p, la, reason)
        } catch {
            // Cancelled: nothing to say; the request still waits unless Deny withdrew it.
            if TouchID.cancelled(error) { return true }
            touchIDError = error.localizedDescription
            return false
        }
        touchIDSigning = true
        defer { touchIDSigning = false }
        let c = client
        let r = await offPool {
            Result {
                try c.call(AgentRequest(op: "touchid.approve", id: p.id, intent: p.intent, nonce: p.nonce,
                                        signature: approval.signature, shared: approval.shared))
            }
        }
        switch r {
        case .success(let rep) where rep.error?.isEmpty ?? true:
            touchIDWindow?.close()
            note(p.key, "Approved with Touch ID.", .done)
            await refresh()
        case .success(let rep):
            touchIDError = rep.error
        case .failure(let err):
            touchIDError = err.localizedDescription
        }
        return false
    }

    // Leaving the window closes it; the request goes on waiting for the phone, or for the
    // other Mac when it is that Mac's.
    func leaveTouchID() { touchIDWindow?.close() }

    // Deny on the Mac withdraws the request, as Withdraw does.
    func denyTouchID(_ p: TouchIDPrompt) async {
        touchIDWindow?.close()
        // Another Mac's request is not this Mac's to withdraw: it goes on waiting.
        if p.mac != nil { return }
        await lock(key: p.key, id: p.id, wasPending: true)
    }

    // A note that something worked goes by itself after a while; a problem stays until closed.
    func note(_ key: String, _ text: String, _ kind: Note.Kind) {
        let n = Note(text: text, kind: kind)
        notes[key] = n
        guard kind == .done else { return }
        Task {
            try? await Task.sleep(for: .seconds(8))
            if notes[key]?.id == n.id { notes[key] = nil }
        }
    }

    // Opens another Mac's approval pages. The address is from this Mac's own config.toml.
    func openSite(of mac: AgentMac) {
        guard let s = mac.site, let u = URL(string: s), u.scheme == "https" || u.scheme == "http" else { return }
        openInBrowser(u)
    }

    func openSite() {
        guard let s = site, let u = URL(string: s), u.scheme == "https" || u.scheme == "http" else { return }
        openInBrowser(u)
    }

    // The approval site's Notifications page, in the browser on this Mac. The app only opens it:
    // what is done there takes a passkey.
    func openNotificationsPage() {
        guard let s = site, let u = URL(string: s + "/notifications"), u.scheme == "https" || u.scheme == "http" else { return }
        openInBrowser(u)
    }

    private func openInBrowser(_ u: URL) {
#if TESTS
        // The tests open no browser: they read the address.
        TestRecord.opened.append(u)
#else
        NSWorkspace.shared.open(u)
#endif
    }
}

struct Note: Identifiable, Equatable {
    // next: something left to do after a change, with its button. It stays until it is done
    // or closed.
    enum Kind { case done, problem, next }
    let id = UUID()
    let text: String
    let kind: Kind
}

enum Pane {
    static let passkeys = "__passkeys"
    static let mac = "__mac"
    // The app's own choices: the General page.
    static let settings = "__settings"
    static let notifications = "__notifications"
    // This Mac's requests and how each ended (Activity.swift).
    static let activity = "__activity"
    // What is left to set up; in the sidebar only while there is something.
    static let setup = "__setup"
    static let map = "__map"
    static let keys = "__keys"
    static let servers = "__servers"
    static let git = "__git"
    // Cloud accounts: AWS today, and any other cloud a key is made for later.
    static let cloud = "__cloud"
    static let signing = "__signing"
    static let fixed: Set<String> = [passkeys, mac, settings, notifications, activity, setup, map, keys, servers, git, cloud, signing]
    // Another Mac's page. A key's name has no colon, so it is never taken for one.
    static func otherMac(_ name: String) -> String { "__other:" + name }
    // A server's page. Its name is checked like every name from the broker, and has no colon.
    static func server(_ name: String) -> String { "__server:" + name }
    static func serverName(_ selection: String?) -> String? {
        guard let s = selection, s.hasPrefix("__server:") else { return nil }
        let name = String(s.dropFirst("__server:".count))
        return name.isEmpty ? nil : name
    }
}

func copyToPasteboard(_ s: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(s, forType: .string)
}

// A warning as the app says one: what is wrong, as a few words, and what follows from it, as
// one line. Where it is shown adds the button that leads to it.
struct Notice: Equatable {
    let title: String
    let detail: String

    // A phone with the approval site has stopped showing its notifications, and nothing else
    // announces a request: no iPhone with the app, neither ntfy nor Telegram. Rule 11: a
    // request may then wait unseen. With another way on there is nothing to warn of here; the
    // phone's row on the Notifications page still says what it missed.
    static func missed(_ notify: NotifyStatus?) -> Notice? {
        guard let n = notify, !n.hasBackup, (n.apps ?? []).isEmpty else { return nil }
        let phones = n.phones ?? []
        guard !phones.isEmpty, phones.allSatisfy({ ($0.missed ?? 0) > 0 }) else { return nil }
        // How many in a row every such phone has left unconfirmed.
        let count = phones.map { $0.missed ?? 0 }.min() ?? 1
        return Notice(title: "Approval site notifications not shown on phone",
                      detail: (count > 1 ? "Last \(count) missed. " : "Last notification missed. ") + "Requests may go unnoticed.")
    }
}
