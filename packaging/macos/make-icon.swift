// Draws the Mac app's icon and writes app/macos/AppIcon.icns:
//
//   swift packaging/macos/make-icon.swift
//
// The picture is the approval pages' own (internal/frontend/assets/icon.svg): a key, and the
// dot for the second key that is on your phone. Here it sits on the rounded square every Mac
// app icon has, with the margin and the shadow macOS expects. The .icns is checked in, so a
// build does not need to draw it; run this again only to change the picture.
import AppKit

let teal = (top: NSColor(srgbRed: 0.090, green: 0.471, blue: 0.435, alpha: 1), bottom: NSColor(srgbRed: 0.043, green: 0.290, blue: 0.267, alpha: 1))
let dot = NSColor(srgbRed: 0.949, green: 0.757, blue: 0.306, alpha: 1)

func draw(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let g = NSGraphicsContext.current!.cgContext
    // Everything below is in the 1024-point square Apple's icon grid is drawn in.
    g.scaleBy(x: CGFloat(px) / 1024, y: CGFloat(px) / 1024)

    // The rounded square: 824 points wide, 100 from each edge, with the system's corner.
    let plate = CGRect(x: 100, y: 100, width: 824, height: 824)
    let shape = CGPath(roundedRect: plate, cornerWidth: 185, cornerHeight: 185, transform: nil)
    g.saveGState()
    g.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: NSColor.black.withAlphaComponent(0.32).cgColor)
    g.addPath(shape)
    g.setFillColor(teal.bottom.cgColor)
    g.fillPath()
    g.restoreGState()
    g.saveGState()
    g.addPath(shape)
    g.clip()
    let gradient = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB), colors: [teal.top.cgColor, teal.bottom.cgColor] as CFArray, locations: [0, 1])!
    g.drawLinearGradient(gradient, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
    g.restoreGState()

    // The key and the dot, from the pages' icon: drawn there in a 512 square with y downwards.
    g.saveGState()
    g.translateBy(x: 100, y: 924)
    g.scaleBy(x: 824.0 / 512, y: -824.0 / 512)
    g.translateBy(x: -10, y: 22)   // the drawing sits a little high and right of centre
    g.setStrokeColor(NSColor.white.cgColor)
    g.setLineWidth(40)
    g.setLineCap(.round)
    g.setLineJoin(.round)
    g.strokeEllipse(in: CGRect(x: 186 - 78, y: 256 - 78, width: 156, height: 156))
    g.move(to: CGPoint(x: 264, y: 256)); g.addLine(to: CGPoint(x: 424, y: 256))
    g.move(to: CGPoint(x: 364, y: 256)); g.addLine(to: CGPoint(x: 364, y: 318))
    g.move(to: CGPoint(x: 424, y: 256)); g.addLine(to: CGPoint(x: 424, y: 304))
    g.strokePath()
    g.setFillColor(dot.cgColor)
    g.fillEllipse(in: CGRect(x: 356 - 34, y: 150 - 34, width: 68, height: 68))
    g.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let out = "app/macos/AppIcon.icns"
let set = NSTemporaryDirectory() + "SecondKey.iconset"
try? FileManager.default.removeItem(atPath: set)
try FileManager.default.createDirectory(atPath: set, withIntermediateDirectories: true)
for (points, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
    let name = "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
    try draw(points * scale).write(to: URL(fileURLWithPath: set + "/" + name))
}
let tool = Process()
tool.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
tool.arguments = ["-c", "icns", set, "-o", out]
try tool.run()
tool.waitUntilExit()
guard tool.terminationStatus == 0 else { fatalError("iconutil could not make \(out)") }
// One large copy to look at.
if CommandLine.arguments.count > 1 { try draw(1024).write(to: URL(fileURLWithPath: CommandLine.arguments[1])) }
print("wrote \(out)")
