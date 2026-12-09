// Every view the app-ui skill can draw (.claude/skills/app-ui/panes.swift) draws here too,
// offscreen, from the made-up state in its fixture.json: it must not crash and must not be
// blank. The pictures are not compared with saved ones; those would break with each macOS.

import AppKit
import SwiftUI

// Draws a view into a bitmap in a window that is never shown, and says how much of it is not
// the background.
@MainActor
func drawOffscreen(_ view: AnyView, size: CGSize?) -> (size: CGSize, inked: Double)? {
    let content = view.background(Color(nsColor: .windowBackgroundColor))
    let host: NSView
    if let size {
        host = NSHostingView(rootView: content.frame(width: size.width, height: size.height, alignment: .topLeading))
        host.frame.size = size
    } else {
        let h = NSHostingView(rootView: content)
        h.frame.size = h.fittingSize
        host = h
    }
    guard host.bounds.width >= 1, host.bounds.height >= 1 else { return nil }
    let win = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: true)
    win.contentView = host
    host.layoutSubtreeIfNeeded()
    guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return nil }
    host.cacheDisplay(in: host.bounds, to: rep)
    win.contentView = nil
    // The share of pixels that differ from the top left corner's, which is background.
    guard rep.bitsPerSample == 8, rep.samplesPerPixel >= 3, !rep.isPlanar, let data = rep.bitmapData else { return nil }
    let row = rep.bytesPerRow, px = rep.bitsPerPixel / 8
    var differ = 0, total = 0
    for y in stride(from: 0, to: rep.pixelsHigh, by: 2) {
        for x in stride(from: 0, to: rep.pixelsWide, by: 2) {
            total += 1
            let p = y * row + x * px
            if abs(Int(data[p]) - Int(data[0])) + abs(Int(data[p + 1]) - Int(data[1])) + abs(Int(data[p + 2]) - Int(data[2])) > 20 {
                differ += 1
            }
        }
    }
    return (host.bounds.size, Double(differ) / Double(max(total, 1)))
}

@MainActor
func viewTests() async {
    guard let path = ProcessInfo.processInfo.environment["SK_FIXTURE"] else {
        await Tests.run("every view draws") { throw Stop(description: "SK_FIXTURE unset; run test/app/run.sh") }
        return
    }
    await Tests.run("a view that draws nothing is found blank, so the checks below can fail") {
        let blank = try require(drawOffscreen(AnyView(Color.clear), size: CGSize(width: 400, height: 300)), "it drew")
        expect(blank.inked < 0.001, "inked \(blank.inked)")
        let text = try require(drawOffscreen(AnyView(Text("SecondKey").font(.largeTitle).padding()), size: CGSize(width: 400, height: 300)), "it drew")
        expect(text.inked > 0.005, "a word is ink: \(text.inked)")
    }
    for look in ["light", "dark"] {
        NSApp.appearance = NSAppearance(named: look == "dark" ? .darkAqua : .aqua)
        for name in probePaneNames {
            await Tests.run("the view \(name) draws, \(look), and is not blank") {
                // Its own store each time: some views change the store they are drawn from.
                let dir = try shortTempDir()
                defer { try? FileManager.default.removeItem(atPath: dir) }
                let s = Store(client: AgentClient(path: dir + "/none.sock"), live: false)
                s.probe(try AgentClient.decode(Data(contentsOf: URL(fileURLWithPath: path))))
                var drawn = 0
                let why = await probePane(name, store: s, window: CGSize(width: 980, height: 640), wait: 0) { view, size, _ in
                    drawn += 1
                    guard let d = drawOffscreen(view, size: size) else {
                        expect(false, "it did not draw")
                        return
                    }
                    expect(d.size.width >= 200 && d.size.height >= 100, "too small: \(d.size)")
                    expect(d.inked > 0.005, "blank: only \(String(format: "%.2f", d.inked * 100))% of it is not background")
                }
                expectEqual(why, nil)
                expectEqual(drawn, 1)
            }
        }
    }
    NSApp.appearance = nil
}
