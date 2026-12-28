// A trial of the fingerprint inside the window, as 1Password shows it, before a request relies
// on it. Run a local build with
//   open -n dist/SecondKey.app --args --touchid-trial
// It opens the window a request opens, with a made-up request, and listens for a touch in the
// window. No key is used, the local agent is not asked, and nothing is approved. Below the
// fingerprint it says whether the app is in front, whether the window has the keyboard, and how
// big Apple's view is and wants to be: the two things that went wrong in 0.7.20, when the view
// drew outside its box and took no touch. Closing the window quits the trial.

import AppKit
import Combine
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

// The fingerprint in the window. While its context is being evaluated, macOS takes the touch
// here instead of showing its own Touch ID prompt.
struct TouchIDGlyph: NSViewRepresentable {
    let la: LAContext
    var size: NSControl.ControlSize = .regular
    // Told the view once it is made, so the caller can wait for it to be in a window.
    var made: ((TouchIDGlyphHost) -> Void)?

    func makeNSView(context: Context) -> TouchIDGlyphHost {
        let h = TouchIDGlyphHost(context: la, size: size)
        if let made { Task { @MainActor in made(h) } }
        return h
    }
    func updateNSView(_ view: TouchIDGlyphHost, context: Context) {}
    // Apple's view has a size of its own; asking it, rather than squeezing it into a box, is
    // what keeps it inside its frame.
    func sizeThatFits(_ proposal: ProposedViewSize, nsView: TouchIDGlyphHost, context: Context) -> CGSize? {
        nsView.wants
    }
}

// The fingerprint where a window shows it. In the app that is Apple's view, always.
// DRAWING TOOL ONLY (-D PROBE, .claude/skills/app-ui and the view tests): Apple's view draws
// nothing offscreen, so a picture gets the system's fingerprint symbol in its place. It takes no
// touch and is in no build of the app.
struct TouchIDMark: View {
    let la: LAContext
    var size: NSControl.ControlSize = .regular
    var made: ((TouchIDGlyphHost) -> Void)?

    var body: some View {
#if PROBE
        Image(systemName: "touchid")
            .font(.system(size: size == .small ? 22 : 34, weight: .light))
            .foregroundStyle(Color(nsColor: .systemPink))
            .accessibilityHidden(true)
#else
        TouchIDGlyph(la: la, size: size, made: made)
#endif
    }
}

final class TouchIDGlyphHost: NSView {
    let la: LAAuthenticationView

    init(context: LAContext, size: NSControl.ControlSize) {
        la = LAAuthenticationView(context: context, controlSize: size)
        super.init(frame: .zero)
        la.translatesAutoresizingMaskIntoConstraints = false
        addSubview(la)
        NSLayoutConstraint.activate([
            la.centerXAnchor.constraint(equalTo: centerXAnchor),
            la.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
    }

    required init?(coder: NSCoder) { fatalError("not from a coder") }

    var wants: CGSize {
        let i = la.intrinsicContentSize
        let f = la.fittingSize
        let w = max(i.width > 0 ? i.width : 0, f.width), h = max(i.height > 0 ? i.height : 0, f.height)
        return CGSize(width: w > 0 ? w : 48, height: h > 0 ? h : 48)
    }
}

@MainActor
enum TouchIDTrial {
    private static var window: TouchIDWindow?

    static func openIfAsked() {
        guard CommandLine.arguments.contains("--touchid-trial") else { return }
        open()
    }

    private static func open() {
        let w = TouchIDWindow(content: TouchIDTrialView())
        w.onClose = { NSApp.terminate(nil) }
        window = w
        w.show()
    }

    // As a request that arrives while you are in another app: the window goes, and comes back
    // by itself in five seconds, opened the way a request opens it.
    static func reopenLater() {
        window?.onClose = nil
        window?.close()
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { open() }
    }
}

@MainActor
final class TouchIDTrialState: ObservableObject {
    @Published var la = TouchID.newContext()
    @Published var number = 0
    @Published var size: NSControl.ControlSize = .regular
    @Published var said = "Waiting for the window"
    @Published var facts = ""
    weak var host: TouchIDGlyphHost?

    func again() {
        la.invalidate()
        la = TouchID.newContext()
        number += 1
    }

    func look(_ window: NSWindow?) {
        var parts = ["app in front: \(NSApp.isActive ? "yes" : "no")",
                     "window has the keyboard: \(window?.isKeyWindow == true ? "yes" : "no")"]
        if let h = host {
            let f = h.la.frame, b = h.bounds, wants = h.wants
            parts.append("fingerprint \(Int(f.width))×\(Int(f.height)) in a \(Int(b.width))×\(Int(b.height)) box, wants \(Int(wants.width))×\(Int(wants.height))")
            parts.append("in a window: \(h.la.window != nil ? "yes" : "no")")
        }
        facts = parts.joined(separator: " · ")
    }
}

struct TouchIDTrialView: View {
    @StateObject private var t = TouchIDTrialState()
    private let tick = Timer.publish(every: 0.5, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Touch ID trial").font(.title3.weight(.semibold))
            Text("A sample request. No key is used and nothing is approved. Touch the sensor when the fingerprint appears.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 14) {
                TouchIDMark(la: t.la, size: t.size, made: { t.host = $0 }).id(t.number)
                    .border(Color.red.opacity(0.4))
                VStack(alignment: .leading, spacing: 2) {
                    Text(t.said).font(.headline).fixedSize(horizontal: false, vertical: true)
                    Text("Deny rejects the request. Closing this window leaves it waiting.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.08)))
            Text(t.facts).font(.caption.monospaced()).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            HStack {
                Picker("Size", selection: $t.size) {
                    Text("Small").tag(NSControl.ControlSize.small)
                    Text("Regular").tag(NSControl.ControlSize.regular)
                    Text("Large").tag(NSControl.ControlSize.large)
                }
                .pickerStyle(.segmented).frame(width: 220)
                .onChange(of: t.size) { t.again() }
                Spacer()
                Button("Reopen in 5 s") { TouchIDTrial.reopenLater() }
                    .help("Switch to another app before the window returns, as when a request arrives during other work")
                Button("Try Again") { t.again() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 420)
        .onReceive(tick) { _ in t.look(t.host?.window) }
        .task(id: t.number) {
            t.said = "Getting ready"
            // Listen only once Apple's view is on screen in the window: started earlier, macOS
            // shows its own prompt instead.
            for _ in 0..<30 where t.host?.la.window == nil {
                do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
            }
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            t.look(t.host?.window)
            t.said = "Touch the sensor to approve"
            do {
                _ = try await t.la.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                                                  localizedReason: "try the fingerprint in the window")
                t.said = "Touch accepted. It works."
            } catch {
                let ns = error as NSError
                t.said = "Not accepted: \(error.localizedDescription) (\(ns.domain) \(ns.code))"
            }
        }
        .onDisappear { t.la.invalidate() }
    }
}
