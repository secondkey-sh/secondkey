// Touch ID approvals on this Mac.
//
// The app makes two keys in the Secure Enclave that the chip uses only after Touch ID: one signs,
// the other (the box key) opens copies of the halves of keys kept only with passkeys, which the
// local agent locks to it. The app hands the chip's wrapped keys to the agent, which keeps them
// where programs running as you cannot read them. They count for nothing until a passkey allows
// them on the Passkeys page. To approve a request, the agent gives them back to this app only
// (it checks the app's code with the kernel), with the request as the agent has it and the text
// that approves it. The app shows the request; one touch signs that text and, for a key kept
// with passkeys, exchanges with the copy's ephemeral key. The agent opens the copy itself: the
// app never sees a half.

import AppKit
import CryptoKit
import Foundation
import IOKit.ps
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

enum TouchID {
    struct NewKey {
        var publicKey: Data
        var blob: Data
        var boxKey: Data
        var boxBlob: Data
    }

    struct Approval {
        var signature: Data
        var shared: Data?
    }

    enum Failure: LocalizedError {
        case unavailable(String)
        var errorDescription: String? { if case .unavailable(let t) = self { return t }; return nil }
    }

    // New keys, in the chip, usable only with a fingerprint enrolled now: adding a finger
    // later makes them useless, and Touch ID has to be set up again.
    static func make() throws -> NewKey {
        guard SecureEnclave.isAvailable else { throw Failure.unavailable("This Mac has no Secure Enclave.") }
        var err: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &err
        ) else {
            throw Failure.unavailable(err?.takeRetainedValue().localizedDescription ?? "Touch ID cannot protect a key on this Mac.")
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
        let box = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        return NewKey(publicKey: key.publicKey.x963Representation, blob: key.dataRepresentation,
                      boxKey: box.publicKey.x963Representation, boxBlob: box.dataRepresentation)
    }

    // Whether the person dismissed the Touch ID sheet, which is no failure. The chip reports it
    // through LocalAuthentication or CryptoTokenKit.
    static func cancelled(_ e: Error) -> Bool {
        let ns = e as NSError
        return (ns.domain == LAErrorDomain && [LAError.userCancel.rawValue, LAError.systemCancel.rawValue, LAError.appCancel.rawValue].contains(ns.code))
            || (ns.domain == "CryptoTokenKit" && ns.code == -9)
    }

    // A context for one approval. No "Use Password" button: the chip's keys work only with a
    // finger, so a password could not approve anyway.
    static func newContext() -> LAContext {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = ""
        return ctx
    }

    // Waits for a finger on the sensor, then signs the prompt's text and, for a key kept with
    // passkeys, exchanges with the copy's ephemeral key. The window shows the context
    // (TouchIDGlyph), so macOS takes the touch there and shows no prompt of its own; both keys
    // use the one touch through it.
    static func approve(_ p: TouchIDPrompt, context ctx: LAContext, reason: String) async throws -> Approval {
        ctx.localizedReason = reason
        _ = try await ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: p.blob, authenticationContext: ctx)
        // wire.Challenge: SHA-256 of the nonce and the text. The chip signs its SHA-256 again,
        // which is what the agent and the signer check.
        var msg = p.nonce
        msg.append(Data(p.intent.utf8))
        let challenge = Data(SHA256.hash(data: msg))
        let signature = try key.signature(for: challenge).derRepresentation
        guard let eph = p.ephemeral, let boxBlob = p.boxBlob else { return Approval(signature: signature) }
        let box = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: boxBlob, authenticationContext: ctx)
        let secret = try box.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: eph))
        return Approval(signature: signature, shared: secret.withUnsafeBytes { Data($0) })
    }
}

// The window a waiting request opens on the Mac, as 1Password's does: what is asked, and the
// fingerprint, ready for a touch. It starts listening half a second after the fingerprint is in
// the window: started earlier, macOS would show its own prompt instead, and the wait means a
// touch already on its way when the window appeared does not count.
@MainActor
enum TouchIDWords {
    // The button that closes the window without an answer. The request stays waiting for
    // whatever else approves: the approval site, another Mac, an iPhone. Not "for the phone":
    // a set-up on this Mac only has none.
    static let leave = "Leave Waiting"
}

final class TouchIDWindow: NSWindowController, NSWindowDelegate {
    var onClose: (() -> Void)?
    // The touch the window waits for, to end it when the window closes.
    private(set) var attempt: TouchIDAttempt?

    convenience init(store: Store, prompt: TouchIDPrompt) {
        let attempt = TouchIDAttempt()
        self.init(content: TouchIDPromptView(prompt: prompt, attempt: attempt).environmentObject(store))
        self.attempt = attempt
    }

    init(content: some View) {
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 420, height: 360),
            styleMask: [.titled, .closable, .fullSizeContentView],
            backing: .buffered, defer: false
        )
        panel.title = "SecondKey"
        panel.titlebarAppearsTransparent = true
        panel.isFloatingPanel = true
        panel.level = .floating
        panel.hidesOnDeactivate = false
        let host = NSHostingView(rootView: content)
        panel.contentView = host
        // As tall as what it shows: a request for many servers is taller than one for two.
        panel.setContentSize(host.fittingSize)
        super.init(window: panel)
        panel.delegate = self
        panel.center()
    }

    required init?(coder: NSCoder) { fatalError("not from a coder") }

    func show() {
#if TESTS
        // The tests show no window: they count the ones that would have opened.
        TestRecord.touchIDWindows.append(self)
#else
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
#endif
    }

    // A closed window may be kept for a moment, and its view with it: the wait for a finger ends
    // here, so that no touch approves a request whose window is gone.
    func windowWillClose(_ notification: Notification) {
        attempt?.la.invalidate()
        onClose?()
    }
}

// The touch being waited for: a new context for each try. An object, not @State (see
// LoginItemState).
@MainActor
final class TouchIDAttempt: ObservableObject {
    @Published private(set) var la = TouchID.newContext()
    @Published private(set) var number = 0
    // The fingerprint in the window is waiting for a touch.
    @Published var listening = false
    // macOS stopped waiting for a touch, after a while with none or when the window lost the
    // keyboard. Nothing is wrong; the window waits again on Try again, or when clicked.
    @Published var stopped = false
    // The prompt for a time picked in the window, once the agent sent it; nil: the first one.
    @Published var prompt: TouchIDPrompt?
    // Asking the agent for the prompt of another time. Nothing listens for a finger meanwhile,
    // so a touch cannot sign one time while the window shows another.
    @Published var fetching: String?
    // That failed: the shown prompt's nonce may be gone at the broker, so Try again fetches its
    // text anew before listening.
    @Published var stale = false
    weak var glyph: TouchIDGlyphHost?

    func again() {
        la.invalidate()
        la = TouchID.newContext()
        listening = false
        stopped = false
        number += 1
    }

    // Stops listening, at once, for the prompt of another time.
    func fetch(_ time: String) {
        fetching = time
        again()
    }
}

#if PROBE
var probeTouchIDStopped = false
#endif

// The window: first the Mac that asks, large, so this Mac's requests and another Mac's differ
// at a glance; then what the request allows, every server of it, and the time, which may be
// made shorter; the agent's reason; the fingerprint. What it shows is what Touch ID signs.
struct TouchIDPromptView: View {
    @EnvironmentObject var store: Store
    // The prompt the window opened with, for the time asked. A shorter time is a new prompt,
    // in attempt.prompt; everything else in it is the same request.
    let first: TouchIDPrompt
    @StateObject private var attempt: TouchIDAttempt

    init(prompt: TouchIDPrompt, picked: TouchIDPrompt? = nil, attempt: TouchIDAttempt? = nil) {
        first = prompt
        let a = attempt ?? TouchIDAttempt()
        a.prompt = picked
        _attempt = StateObject(wrappedValue: a)
    }

    // What is shown and signed now.
    private var prompt: TouchIDPrompt { attempt.prompt ?? first }
    // The times on offer, the time asked first: from the agent, which takes no other.
    private var times: [String] { first.times ?? [first.duration] }

    private var other: Bool { prompt.mac != nil }
    private var tint: Color { other ? .purple : .accentColor }
    // The servers a request names, or none when it is for all of the key's.
    private var servers: [String] { prompt.servers ?? [] }
    // The accounts at a cloud a request is for: from the signed users and servers, as the
    // approval pages read them. A request that names no servers is for all of the key's, which
    // this Mac knows for its own keys.
    private var cloudAccounts: (kind: CloudKind, accounts: [String])? {
        var names = servers
        if names.isEmpty, !other, let k = store.keys.first(where: { $0.name == prompt.key }), k.isCloud { names = k.hostNames }
        guard let kind = CloudKind.of(users: [prompt.users], servers: names) else { return nil }
        return (kind, names.compactMap(kind.account))
    }

    // What a key that signs files is asked to sign as: from the signed users and servers, as
    // the approval pages read them. A request that names no servers is for all of the key's:
    // this Mac knows them for its own keys, and for another Mac's it says "all" and no more.
    private var signNamespaces: [String]? {
        guard prompt.users == Sign.user else { return nil }
        if !servers.isEmpty { return Sign.places(servers) ? servers.map(Sign.namespace) : nil }
        if other {
            let theirs = store.macs.first { $0.name == prompt.mac || $0.shown == prompt.mac }?.keys?.first { $0.name == prompt.key }
            return theirs?.isSign == true ? ["everything the key signs as"] : nil
        }
        guard let k = store.keys.first(where: { $0.name == prompt.key }), k.isSign else { return nil }
        return k.signNamespaces
    }

    var body: some View {
        VStack(spacing: 12) {
            hero
            if times.count > 1 { timeChoice }
            if prompt.anyProgram == true { anyProgram }
            facts
            if let r = prompt.reason, !r.isEmpty { reason(r) }
            Divider().padding(.top, 2)
            touch
            if let e = store.touchIDError {
                Text(e).font(.callout).foregroundStyle(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
            }
            buttons
        }
        .padding(.horizontal, 20).padding(.top, 8).padding(.bottom, 18)
        .frame(width: 420)
        .task(id: attempt.number) {
            // No finger is waited for while the text to sign is being fetched, or may be gone.
            if attempt.fetching != nil || attempt.stale { return }
#if PROBE
            // A drawing check asks no finger; it shows the window waiting for one, or given up.
            if probeTouchIDStopped { attempt.stopped = true } else { attempt.listening = true }
            return
#endif
            for _ in 0..<30 where attempt.glyph?.la.window == nil {
                do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
            }
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            attempt.listening = true
            let stopped = await store.approveTouchID(prompt, context: attempt.la)
            // A try that Try again or the window's closing replaced says nothing of the new one.
            if Task.isCancelled { return }
            attempt.listening = false
            attempt.stopped = stopped
        }
        // Clicking the window after Touch ID stopped waits for a touch again.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { n in
            if attempt.stopped, let w = n.object as? NSWindow, w === attempt.glyph?.window { attempt.again() }
        }
        .onDisappear { attempt.la.invalidate() }
    }

    private var hero: some View {
        VStack(spacing: 3) {
            Image(systemName: macSymbol(other ? prompt.mac : nil))
                .font(.system(size: 44, weight: .light)).symbolRenderingMode(.hierarchical)
                .foregroundStyle(tint).frame(height: 50).accessibilityHidden(true)
            Text(prompt.mac ?? "This Mac").font(.callout.weight(.semibold)).foregroundStyle(tint)
            Text("wants to unlock \(prompt.key)").font(.title3.weight(.semibold))
            Text(prompt.for).font(.callout).foregroundStyle(.secondary)
                .lineLimit(2).truncationMode(.middle)
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }

    // An unlock that is not tied to a program opens the key to all of them: said apart from the
    // line under the name, as the approval page does, so it is not taken for one program's.
    private var anyProgram: some View {
        Label("**Any program** on \(prompt.mac.map { "the Mac \($0)" } ?? "this Mac") can use the key, not only the one that requested it.",
              systemImage: "exclamationmark.triangle")
            .font(.callout).foregroundStyle(.orange)
            .frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
            .padding(8).background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.1)))
    }

    // A time in words. Seven days is the time a key stays unlocked until it is locked, here and
    // on another Mac, and no other request is for longer than a day: said as the key's page
    // says it, so that it is not read as one more length of time.
    static func timeWords(_ duration: String) -> String {
        let seconds = parseGoDuration(duration) ?? 0
        return seconds == Day.untilLocked ? "Until locked, up to 7 days" : formatDuration(seconds)
    }

    // The time, as a chip among the facts when there is no choice.
    @ViewBuilder private var time: some View {
        if times.count <= 1 {
            Chip(icon: "clock", text: Self.timeWords(prompt.duration), bold: true)
        }
    }

    // A choice of the time asked, picked first, and shorter ones, as on the phone; on a row of
    // its own, so a time to pick is not taken for a fact of the request.
    private var timeChoice: some View {
        HStack(spacing: 6) {
            Text("For").font(.callout).foregroundStyle(.secondary)
            ForEach(times, id: \.self) { t in
                let on = (attempt.fetching ?? prompt.duration) == t
                Button { pick(t) } label: {
                    Chip(icon: on ? "clock" : nil, text: Self.timeWords(t), bold: on, tint: on ? tint : nil)
                }
                .buttonStyle(.plain)
                .disabled(store.touchIDSigning || attempt.fetching != nil)
                .help(t == times.first ? "The requested time" : "Approve for a shorter time")
                .accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .frame(maxWidth: .infinity)
    }

    // Another time: the window stops listening, the agent asks the broker for that time's text
    // and checks it, and only then does the window wait for a finger again, over the new text.
    private func pick(_ t: String) {
        guard t != prompt.duration || attempt.stale, attempt.fetching == nil, !store.touchIDSigning else { return }
        store.touchIDError = nil
        attempt.fetch(t)
        Task { await fetch(t) }
    }

    private func fetch(_ t: String) async {
        let (p, err) = await store.touchIDPrompt(id: first.id, duration: t == times.first ? nil : t)
        attempt.fetching = nil
        if let p, p.duration == t || parseGoDuration(p.duration) == parseGoDuration(t) {
            attempt.prompt = p
            attempt.stale = false
        } else {
            attempt.stale = true
            store.touchIDError = "Could not prepare an approval for \(formatDuration(parseGoDuration(t) ?? 0)): \(err ?? "SecondKey returned a different time"). Click Try Again for \(formatDuration(parseGoDuration(prompt.duration) ?? 0)), or pick another time."
        }
        attempt.again()
    }

    @ViewBuilder private var facts: some View {
        if let cloud = cloudAccounts {
            // A key for accounts at a cloud: what the signed users and servers mean, in words.
            Flow {
                time
                ForEach(TouchIDPromptView.cloudChips(cloud.kind, cloud.accounts), id: \.self) { Chip(icon: "cloud", text: $0, bold: true) }
            }
            Text(TouchIDPromptView.cloudGives(cloud.kind))
                .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Label(TouchIDPromptView.cloudCopies(cloud.kind), systemImage: "exclamationmark.triangle")
                .font(.callout).foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
                .padding(8).background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.1)))
        } else if let namespaces = signNamespaces {
            // A key that signs files: what the signed users and servers mean, in words.
            Flow {
                time
                ForEach(namespaces, id: \.self) { Chip(icon: "signature", text: "sign files as \($0)", bold: true) }
            }
            Label(Sign.allows(namespaces), systemImage: "exclamationmark.triangle")
                .font(.callout).foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
                .padding(8).background(RoundedRectangle(cornerRadius: 8).fill(Color.orange.opacity(0.1)))
        } else if prompt.users == "git" {
            // A key for git hosts: what the signed users mean, in words.
            Flow {
                time
                if servers.isEmpty { Chip(icon: "arrow.triangle.branch", text: "all of the key's git hosts") }
                ForEach(servers, id: \.self) { Chip(icon: "arrow.triangle.branch", text: $0) }
            }
            Text("Push and pull access to every repository the account can reach.")
                .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
        } else {
            Flow {
                time
                Chip(icon: "person", text: prompt.users, bold: true)
                if servers.isEmpty {
                    Chip(icon: "server.rack", text: allServers, bold: true)
                } else if servers.count > Self.chipsUpTo {
                    Chip(icon: "server.rack", text: "\(servers.count) servers", bold: true)
                }
            }
            if !servers.isEmpty && servers.count <= Self.chipsUpTo {
                Flow { ForEach(servers, id: \.self) { Chip(icon: "server.rack", text: $0) } }
            } else if servers.count > Self.chipsUpTo {
                RequestServers(names: servers)
            }
        }
    }

    // The accounts of a request, one chip each: "AWS account 111122223333". An id too long for
    // one chip with the cloud's words has the cloud first and then "Team 6666…", so that the
    // id, which is what is approved, is never cut short.
    static func cloudChips(_ kind: CloudKind, _ accounts: [String]) -> [String] {
        guard accounts.contains(where: { $0.count > 20 }) else { return accounts.map { kind.word + " " + $0 } }
        let word = kind.word.split(separator: " ").last.map(String.init) ?? "account"
        return [kind.name] + accounts.map { word.prefix(1).uppercased() + word.dropFirst() + " " + $0 }
    }

    // What an approval for a cloud gives, and what a lock does not take back (rule 13).
    static func cloudGives(_ kind: CloudKind) -> String {
        kind == .digitalOcean
            ? "DigitalOcean API for this team: everything the API token may do there."
            : kind == .azure
            ? "Azure tokens for the az command, for everything the signed-in person may do in this tenant."
            : "Credentials for the aws command, for everything the access key may do there."
    }
    static func cloudCopies(_ kind: CloudKind) -> String { Caveat.of(kind) }

    // Up to this many servers each get a chip; more go in a list.
    static let chipsUpTo = 6

    // How many servers "all" is, where this Mac knows: for its own keys.
    private var allServers: String {
        if !other, let n = store.keys.first(where: { $0.name == prompt.key })?.hosts?.count, n > 0 {
            return n == 1 ? "the key's only server" : "all \(n) of the key's servers"
        }
        return "all of the key's servers"
    }

    private func reason(_ r: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("REASON GIVEN · NOT VERIFIED").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            Text("“\(r)”").italic().lineLimit(5).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.secondary.opacity(0.08)))
    }

    private var touch: some View {
        HStack(spacing: 14) {
            TouchIDMark(la: attempt.la, made: { attempt.glyph = $0 }).id(attempt.number)
            VStack(alignment: .leading, spacing: 2) {
                Text(store.touchIDSigning ? "Approving…" : attempt.listening ? "Touch ID to approve"
                     : attempt.fetching.map { "Asking for \(formatDuration(parseGoDuration($0) ?? 0))…" }
                     ?? (attempt.stopped ? "Touch ID timed out" : attempt.stale ? "Touch ID is paused" : "Getting ready…"))
                    .font(.headline)
                Text(attempt.stopped || attempt.stale ? "Click Try Again" : "Place a finger on the sensor")
                    .font(.caption).foregroundStyle(.secondary)
                    .opacity((attempt.listening || attempt.stopped || attempt.stale) && !store.touchIDSigning ? 1 : 0)
            }
        }
        .frame(maxWidth: .infinity)
    }

    private var buttons: some View {
        HStack {
            // Another Mac's request is not this Mac's to withdraw.
            if !other {
                Button(role: .destructive) { Task { await store.denyTouchID(prompt) } } label: { Text("Deny").foregroundStyle(.red) }
            }
            Spacer()
            if store.touchIDError != nil || attempt.stopped || attempt.stale {
                Button("Try Again") {
                    store.touchIDError = nil
                    // After a failed fetch the shown text is fetched anew before a finger counts.
                    if attempt.stale { pick(prompt.duration) } else { attempt.again() }
                }
                .disabled(attempt.fetching != nil)
                .keyboardShortcut(.defaultAction)
            }
            Button(TouchIDWords.leave) { store.leaveTouchID() }
                .keyboardShortcut(.cancelAction)
        }
    }
}

// The picture of the Mac that asks. This Mac's comes from whether it has a battery. Of another
// Mac this one knows only the name it was given, so its picture is a guess from that name: a
// picture, which approves nothing.
func macSymbol(_ otherName: String?) -> String {
    guard let name = otherName?.lowercased() else { return thisMacIsLaptop ? "laptopcomputer" : "desktopcomputer" }
    if name.contains("mini") { return "macmini" }
    if name.contains("studio") { return "macstudio" }
    if ["book", "air", "laptop"].contains(where: name.contains) { return "laptopcomputer" }
    return "desktopcomputer"
}

let thisMacIsLaptop: Bool = {
    guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
          let list = IOPSCopyPowerSourcesList(info)?.takeRetainedValue() as? [CFTypeRef] else { return false }
    return list.contains { source in
        let d = IOPSGetPowerSourceDescription(info, source)?.takeUnretainedValue() as? [String: Any]
        return d?[kIOPSTypeKey] as? String == kIOPSInternalBatteryType
    }
}()

// One fact of a request, in a capsule.
struct Chip: View {
    let icon: String?
    let text: String
    var bold = false
    // A chip picked among others, as the time in the Touch ID window: drawn in this colour.
    var tint: Color? = nil

    var body: some View {
        HStack(spacing: 4) {
            if let icon { Image(systemName: icon).imageScale(.small).foregroundStyle(tint ?? .secondary) }
            Text(text).fontWeight(bold ? .semibold : .regular).lineLimit(1).truncationMode(.middle)
                .foregroundStyle(tint ?? .primary)
        }
        .font(.callout)
        .padding(.horizontal, 9).padding(.vertical, 3)
        .background(Capsule().fill(tint.map { $0.opacity(0.15) } ?? Color(nsColor: .controlBackgroundColor)))
        .overlay(Capsule().strokeBorder(tint ?? Color.primary.opacity(0.1), lineWidth: tint == nil ? 1 : 1.5))
        .help(text)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(spoken)
    }
}

extension Chip {
    // What the picture says, in a word, for whoever hears the chip and does not see it.
    fileprivate var spoken: String {
        switch icon {
        case "person": return "User " + text
        case "clock": return "For " + text
        default: return text
        }
    }
}

// Chips in rows, each row centred, wrapping as text does. leading: rows start at the left,
// as a sentence with links in it does.
struct Flow: SwiftUI.Layout {
    var leading = false
    private let spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? 380
        let all = rows(subviews, width: width)
        var h: CGFloat = 0
        for (i, r) in all.enumerated() { h += r.height + (i > 0 ? spacing : 0) }
        return CGSize(width: width, height: h)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for row in rows(subviews, width: bounds.width) {
            var x = bounds.minX + (leading ? 0 : (bounds.width - row.width) / 2)
            for (i, size) in zip(row.items, row.sizes) {
                subviews[i].place(at: CGPoint(x: x, y: y + (row.height - size.height) / 2), proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }

    private struct Row { var items: [Int] = []; var sizes: [CGSize] = []; var width: CGFloat = 0; var height: CGFloat = 0 }

    // A chip wider than the row is cut in the middle, not let out of the window.
    private func rows(_ subviews: Subviews, width: CGFloat) -> [Row] {
        var rows: [Row] = [], row = Row()
        for (i, v) in subviews.enumerated() {
            var size = v.sizeThatFits(.unspecified)
            if size.width > width { size = v.sizeThatFits(ProposedViewSize(width: width, height: nil)); size.width = min(size.width, width) }
            if !row.items.isEmpty, row.width + spacing + size.width > width { rows.append(row); row = Row() }
            row.width += (row.items.isEmpty ? 0 : spacing) + size.width
            row.height = max(row.height, size.height)
            row.items.append(i)
            row.sizes.append(size)
        }
        if !row.items.isEmpty { rows.append(row) }
        return rows
    }
}

// Many servers, every one of them: numbered names as ranges, the rest as they are. A list
// taller than a few lines scrolls inside the window rather than growing it.
struct RequestServers: View {
    let names: [String]

    var body: some View {
        let groups = groupServers(names)
        let lines = groups.map { $0.prefix.isEmpty ? ($0.parts.count + 2) / 3 : 1 + $0.parts.count / 6 }.reduce(0, +)
        Group {
            if lines > 7 {
                ScrollView { content(groups).padding(.trailing, 8) }.frame(height: 140)
            } else {
                content(groups)
            }
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.primary.opacity(0.1)))
    }

    private func content(_ groups: [ServerGroup]) -> some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 10, verticalSpacing: 4) {
            ForEach(groups, id: \.self) { g in
                GridRow {
                    Text(g.prefix.isEmpty ? (groups.count == 1 ? "" : "others") : g.prefix)
                        .fontWeight(.semibold).gridColumnAlignment(.trailing)
                    Text(g.parts.joined(separator: ", ")).foregroundStyle(g.prefix.isEmpty ? .primary : .secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .font(.system(.callout, design: .monospaced))
        .textSelection(.enabled)
    }
}

// Servers named alike. web1 to web16 become one range only when every number between is
// asked for, so a range never hides a gap; a range is three or more. Names that end in no
// number, or are the only one with their prefix, are listed whole under no prefix.
struct ServerGroup: Hashable {
    var prefix: String
    var parts: [String]
}

func groupServers(_ names: [String]) -> [ServerGroup] {
    var numbered: [String: [(value: Int, digits: String)]] = [:]
    var order: [String] = []
    var whole: [String] = []
    for n in names {
        let digits = String(n.reversed().prefix(while: { $0.isASCII && $0.isNumber }).reversed())
        let prefix = String(n.dropLast(digits.count))
        guard !digits.isEmpty, !prefix.isEmpty, digits.count <= 9, let v = Int(digits) else { whole.append(n); continue }
        if numbered[prefix] == nil { order.append(prefix) }
        numbered[prefix, default: []].append((v, digits))
    }
    var groups: [ServerGroup] = []
    for p in order {
        let items = numbered[p]!.sorted { $0.value < $1.value }
        if items.count == 1 { whole.append(p + items[0].digits); continue }
        var parts: [String] = []
        var i = 0
        while i < items.count {
            var j = i
            while j + 1 < items.count, items[j + 1].value == items[j].value + 1 { j += 1 }
            if j - i >= 2 { parts.append("\(items[i].digits)–\(items[j].digits)") } else { parts += items[i...j].map(\.digits) }
            i = j + 1
        }
        groups.append(ServerGroup(prefix: p, parts: parts))
    }
    if !whole.isEmpty { groups.append(ServerGroup(prefix: "", parts: whole)) }
    return groups
}
