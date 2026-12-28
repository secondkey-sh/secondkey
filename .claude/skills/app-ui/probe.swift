// Draws the menu bar app's views offscreen and writes each as a PNG, for shoot.sh. Compiled with
// app/macos/*.swift, panes.swift (the views by name) and -D PROBE, which leaves out the app's
// @main and gives Store.probe().
//
//   probe OUT WIDTH HEIGHT FIXTURE|- WAIT light|dark PANE...
//
// Nothing is clicked and nothing is asked of the phone. With "-" for the fixture the keys come
// from the local agent's status, as the app reads them; with a file, from that file, and then
// nothing of this Mac is asked or read at all: no agent's socket, no installed secondkey, no
// service, no ssh config. What the installed secondkey would say comes from fixture-commands.json
// beside the fixture. shoot.sh gives such a run an empty home folder of its own as well.

import AppKit
import SwiftUI

private let args = Swift.CommandLine.arguments

private func fail(_ why: String) -> Never {
    FileHandle.standardError.write(Data("probe: \(why)\n".utf8))
    exit(1)
}

@MainActor
private func shot(_ view: some View, size: CGSize?, wait: Double, to path: String) async {
    let content = view.background(Color(nsColor: .windowBackgroundColor))
    let host: NSView
    if let size {
        host = NSHostingView(rootView: content.frame(width: size.width, height: size.height, alignment: .topLeading))
        host.frame.size = size
    } else {
        // A view that sizes itself, like the menu bar panel.
        let h = NSHostingView(rootView: content)
        h.frame.size = h.fittingSize
        host = h
    }
    let win = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
    win.contentView = host
    // Far off every screen: the window must be on a screen list to draw, not in the way.
    win.setFrameOrigin(NSPoint(x: -20000, y: -20000))
    win.orderFrontRegardless()
    try? await Task.sleep(for: .seconds(wait))
    // SK_UI_SCALE=2 draws at Retina sharpness, for pictures shown on the site.
    let scale = Double(ProcessInfo.processInfo.environment["SK_UI_SCALE"] ?? "") ?? 1
    let made: NSBitmapImageRep?
    if scale > 1 {
        made = NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: Int(host.bounds.width * scale), pixelsHigh: Int(host.bounds.height * scale),
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
            bytesPerRow: 0, bitsPerPixel: 0)
        made?.size = host.bounds.size
    } else {
        made = host.bitmapImageRepForCachingDisplay(in: host.bounds)
    }
    guard let rep = made else { fail("could not draw \(path)") }
    host.cacheDisplay(in: host.bounds, to: rep)
    guard let png = rep.representation(using: .png, properties: [:]) else { fail("could not encode \(path)") }
    do { try png.write(to: URL(fileURLWithPath: path)) } catch { fail("\(path): \(error.localizedDescription)") }
    win.orderOut(nil)
    print(path)
}

@MainActor
private func shoot() async {
    guard args.count >= 8, let w = Double(args[2]), let h = Double(args[3]), let wait = Double(args[5]) else {
        fail("usage: probe OUT WIDTH HEIGHT FIXTURE|- WAIT light|dark PANE...")
    }
    let out = args[1]
    let window = CGSize(width: w, height: h)
    NSApp.appearance = NSAppearance(named: args[6] == "dark" ? .darkAqua : .aqua)

    // With made-up keys each view gets a store of its own, as in the tests: some views change
    // the store they are drawn from, and the next would show what the one before left.
    func madeUp() -> Store {
        let store = Store(client: AgentClient(path: AgentClient.systemSocket))
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        do {
            store.probe(try dec.decode(AgentReply.self, from: Data(contentsOf: URL(fileURLWithPath: args[4]))))
        } catch { fail("\(args[4]): \(error)") }
        return store
    }
    var live: Store?
    if args[4] != "-" {
        // Before any store is made: it reads as soon as it is.
        guard let answers = probeMadeUpAnswers(beside: args[4]) else { fail("fixture-commands.json beside \(args[4]): not there, or not JSON") }
        probeMadeUp = answers
    } else {
        let store = Store()
        // The store reads the agent when it is made; give the answer time to come.
        try? await Task.sleep(for: .seconds(3))
        if store.keys.isEmpty { FileHandle.standardError.write(Data("probe: the local agent gave no keys\(store.problem.map { ": \($0)" } ?? ""); the pictures show that\n".utf8)) }
        live = store
    }

    for name in args[7...] {
        let store = live ?? madeUp()
        let file = out + "/" + name.replacingOccurrences(of: ":", with: "-") + ".png"
        if let why = await probePane(name, store: store, window: window, wait: wait, draw: { view, size, wait in
            await shot(view, size: size, wait: wait, to: file)
        }) {
            fail(why)
        }
    }
    exit(0)
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
Task { await shoot() }
app.run()
