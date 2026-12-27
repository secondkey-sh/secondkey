// The menu bar app's tests: test/app/run.sh builds app/macos/*.swift with these files and
// -D PROBE -D TESTS (no @main of the app's own, Store.probe, and recorders in place of a
// terminal, a window, a notification, a browser and the administrator dialog), then runs this.

import AppKit

let app = NSApplication.shared
// No Dock icon and no menu: nothing of the tests is ever on screen.
app.setActivationPolicy(.prohibited)

// The app's settings live in this program's own preferences, never the app's, and go at the end.
let domain = Bundle.main.bundleIdentifier ?? ProcessInfo.processInfo.processName
UserDefaults.standard.removePersistentDomain(forName: domain)

Task { @MainActor in
    await Tests.run("the tests run in a home folder of their own, not the person's") {
        let real = String(cString: getpwuid(getuid()).pointee.pw_dir)
        expect(NSHomeDirectory() != real, "NSHomeDirectory() is \(real): run the tests with test/app/run.sh")
        expect(!AgentClient.resolve().path.hasPrefix(real), "the agent's socket would be \(AgentClient.resolve().path)")
    }
    if let program = ProcessInfo.processInfo.environment["SK_CONTRACT"] {
        do { GoAgent.shared = try GoAgent(program: program) } catch { print("  could not start test/app/contract: \(error)") }
    }
    await contractTests()
    await storeTests()
    await stabilityTests()
    await logicTests()
    await updateTests()
    await viewTests()
    GoAgent.shared?.stop()
    UserDefaults.standard.removePersistentDomain(forName: domain)
    print()
    print("\(Tests.passed) passed, \(Tests.failed) failed")
    exit(Tests.failed == 0 && Tests.passed > 0 ? 0 : 1)
}
app.run()
