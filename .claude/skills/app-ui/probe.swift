// Draws the menu bar app's views offscreen and writes each as a PNG, for shoot.sh. Compiled with
// app/macos/*.swift, panes.swift (the views by name) and -D PROBE, which leaves out the app's
// @main and gives Store.probe().
//
//   probe OUT WIDTH HEIGHT FIXTURE|- WAIT light|dark PANE...
//
// Nothing is clicked and nothing is asked of the phone. With "-" for the fixture the keys come
// from the local agent's status, as the app reads them; with a file, from that file.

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
    guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fail("could not draw \(path)") }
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

    let store = Store()
    if args[4] != "-" {
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        do {
            store.probe(try dec.decode(AgentReply.self, from: Data(contentsOf: URL(fileURLWithPath: args[4]))))
        } catch { fail("\(args[4]): \(error)") }
    } else {
        // The store reads the agent when it is made; give the answer time to come.
        try? await Task.sleep(for: .seconds(3))
        if store.keys.isEmpty { FileHandle.standardError.write(Data("probe: the local agent gave no keys\(store.problem.map { ": \($0)" } ?? ""); the pictures show that\n".utf8)) }
    }

    for name in args[7...] {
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
