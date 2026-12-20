// A small test runner for the menu bar app, built with plain swiftc as the app is: this Mac has
// the Command Line Tools and no Xcode, so no XCTest. Each test is a sentence about behaviour; the
// runner prints one line for each, as test/e2e/enclave.sh does, and the count at the end.

import AppKit
import Foundation

// What the app would have done outside itself, which a test build records instead (the
// `#if TESTS` lines in app/macos): no terminal window, no Touch ID window, no notification, no
// browser.
// Written only on the main thread, as the app does.
enum TestRecord {
    nonisolated(unsafe) static var terminalScripts: [String] = []
    nonisolated(unsafe) static var touchIDWindows: [TouchIDWindow] = []
    nonisolated(unsafe) static var notifications: [String] = []
    nonisolated(unsafe) static var opened: [URL] = []
    // What was opened in Safari itself, not the default browser.
    nonisolated(unsafe) static var inSafari: [URL] = []
    // The key a notification's tap would open, for each notification that has one.
    nonisolated(unsafe) static var notificationKeys: [String] = []
    // How many times the main window was brought forward.
    nonisolated(unsafe) static var forward = 0

    static func clear() {
        terminalScripts = []
        touchIDWindows = []
        notifications = []
        opened = []
        inSafari = []
        notificationKeys = []
        forward = 0
    }
}

@MainActor
enum Tests {
    static var passed = 0
    static var failed = 0
    fileprivate static var problems: [String] = []
    // run.sh NAME...: only the tests whose name holds one of these words.
    static let only = Array(CommandLine.arguments.dropFirst())

    static func run(_ name: String, _ body: () async throws -> Void) async {
        guard only.isEmpty || only.contains(where: { name.localizedCaseInsensitiveContains($0) }) else { return }
        problems = []
        TestRecord.clear()
        do { try await body() } catch { problems.append("stopped by an error: \(error)") }
        if problems.isEmpty {
            print("  ok    \(name)")
            passed += 1
        } else {
            print("  FAIL  \(name)")
            for p in problems { print("          " + p.replacingOccurrences(of: "\n", with: "\n          ")) }
            failed += 1
        }
        fflush(stdout)
    }
}

@MainActor
func expect(_ ok: Bool, _ what: @autoclosure () -> String, file: StaticString = #fileID, line: UInt = #line) {
    if !ok { Tests.problems.append("\(file):\(line): \(what())") }
}

@MainActor
func expectEqual<T: Equatable>(_ got: T, _ want: T, _ what: String = "", file: StaticString = #fileID, line: UInt = #line) {
    if got != want {
        Tests.problems.append("\(file):\(line): \(what.isEmpty ? "" : what + ": ")got \(String(reflecting: got)), want \(String(reflecting: want))")
    }
}

@MainActor
func expectContains(_ text: String?, _ part: String, file: StaticString = #fileID, line: UInt = #line) {
    if !(text ?? "").contains(part) {
        Tests.problems.append("\(file):\(line): \(String(reflecting: text)) does not say \(String(reflecting: part))")
    }
}

// Fails the test now: what follows needs this.
struct Stop: Error, CustomStringConvertible {
    let description: String
}

func require<T>(_ v: T?, _ what: String, file: StaticString = #fileID, line: UInt = #line) throws -> T {
    guard let v else { throw Stop(description: "\(file):\(line): \(what)") }
    return v
}

// A short folder of its own: a Unix socket's path holds about 100 bytes on macOS.
func shortTempDir() throws -> String {
    for base in [NSTemporaryDirectory(), "/tmp/"] {
        var template = Array((base + "ska.XXXXXX").utf8CString)
        if let p = mkdtemp(&template) {
            let dir = String(cString: p)
            if dir.utf8.count < 70 { return dir }
            try? FileManager.default.removeItem(atPath: dir)
        }
    }
    throw Stop(description: "no short temporary folder for a socket")
}
