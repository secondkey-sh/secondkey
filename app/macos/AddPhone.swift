// Pairing an iPhone whose Face ID approves unlocks, with the SecondKey app on the phone.
//
// The app here only opens `sudo secondkey admin phone add NAME` in a terminal and says what to
// do. The pairing code is shown, and the phone's code compared, in the root process there; a
// passkey then allows the phone on the Passkeys page. So nothing running as you, this app
// included, can pair a phone or make this Mac accept one.

import SwiftUI

enum Phone {
    // A phone's name as the command takes it: up to 32 letters, digits, dots, dashes and
    // underscores.
    static func validName(_ s: String) -> Bool {
        Check.whole(s, "^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
    }

    // Step 4 of the sheet: a passkey allows the phone on the Passkeys page. On localhost that
    // page opens on this Mac alone, so the step names the button and no code to scan.
    static func allowStep(siteOnThisMac: Bool) -> String {
        (siteOnThisMac
            ? "On the approval site's Passkeys page (Open on This Mac), find the iPhone with the same code and choose Allow with Passkey. "
            : "On the approval site's Passkeys page (scan the code on the right, or open it on this Mac), find the iPhone with the same code and choose Allow with Passkey. ")
            + "Terminal confirms that the iPhone is added."
    }

    // The command that pairs a phone called name, as root, in a terminal. Once the Mac accepts
    // the phone, `secondkey phone ready` follows there as you: for each key kept only with
    // passkeys it asks a one-minute unlock, during which the local agent makes the phone's copy.
    static func pair(_ name: String) throws {
        guard validName(name) else {
            throw ProvisionError.badInput("Enter a name of up to 32 letters, digits, dots and dashes, such as my-iphone.")
        }
        try Program.openInTerminal([["admin", "phone", "add", name]], sudo: true, then: [["phone", "ready"]])
    }

    // `secondkey phone ready` alone, for a phone that is paired already.
    static func makeReady() throws {
        try Program.openInTerminal([["phone", "ready"]], holdOnFailure: true)
    }
}

final class AddPhoneState: ObservableObject {
    @Published var name = "iphone"
    @Published var opened = false
    @Published var error: String?
}

struct AddPhoneSheet: View {
    @EnvironmentObject var store: Store
    @StateObject private var s = AddPhoneState()

    private var name: String { s.name.trimmingCharacters(in: .whitespaces) }
    // A phone this Mac accepts already has that name on the list.
    private var taken: Bool { store.accepts.contains { $0.approver == "Face ID on " + name } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add an iPhone").font(.title3.weight(.semibold))
            if store.accepts.isEmpty {
                Label("Add a passkey first: one is needed to allow an iPhone. "
                    + "In Terminal: sudo /Library/SecondKey/setup.sh add-passkey",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            } else {
                Text("Approve unlocks with Face ID in the SecondKey app. "
                    + "Requires the app on the iPhone, an existing passkey and the administrator password.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Text("Name").foregroundStyle(.secondary)
                    TextField("iphone", text: $s.name).frame(width: 200).disabled(s.opened).accessibilityLabel("iPhone name")
                    if !name.isEmpty && !Phone.validName(name) {
                        Text("Use letters, digits, dots and dashes").font(.caption).foregroundStyle(.orange)
                    } else if taken {
                        Text("An iPhone with this name is already added").font(.caption).foregroundStyle(.orange)
                    }
                }
                HStack(alignment: .top, spacing: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        Step(n: 1) {
                            Text("Open Terminal and enter the administrator password there. The window shows a code to scan. Leave it open.")
                            Button(s.opened ? "Open Terminal Again" : "Open Terminal") { open() }
                                .buttonStyle(.borderedProminent)
                                .disabled(!Phone.validName(name) || taken)
                        }
                        Step(n: 2) { Text("On the iPhone, open the SecondKey app and scan the code in the Terminal window.") }
                        Step(n: 3) {
                            Text("Terminal and the app each show a five-group code. If the codes match, answer y.")
                        }
                        Step(n: 4) {
                            Text(Phone.allowStep(siteOnThisMac: store.siteOnThisMac))
                        }
                        Step(n: 5) {
                            Text("For each key kept only with passkeys, Terminal requests a one-minute unlock. "
                                + "Approve each with a passkey so the iPhone can approve that key from then on.")
                        }
                    }
                    if let site = store.site {
                        // Not the code the app scans: that one is in the Terminal window, and
                        // holds the pairing's secret. This one is only the page's address.
                        VStack(spacing: 6) {
                            Text("For step 4").font(.caption.weight(.semibold))
                            // On localhost no phone opens the page: it is opened here.
                            if !ConfirmGuide.isLocal(site) {
                                QRCode(text: site + "/passkeys").accessibilityLabel("QR code for the Passkeys page of the approval site")
                                Text("The Passkeys page. Scan with the iPhone's Camera, not the SecondKey app.")
                                    .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                                    .fixedSize(horizontal: false, vertical: true).frame(width: 150)
                            } else {
                                Text("The Passkeys page").font(.caption).foregroundStyle(.secondary)
                            }
                            Button("Open on This Mac") { store.openSite() }.controlSize(.small)
                        }
                    }
                }
                More("Anyone who can unlock that iPhone with Face ID can approve an unlock of any key on this Mac.", points: [
                    "The iPhone can approve a request as it is, for a shorter time, or for fewer servers. Everything else requires a passkey.",
                    "If step 5 is skipped, the iPhone can approve a key kept only with passkeys after that key's next unlock with a passkey. "
                        + "To run the step later: secondkey phone ready",
                    "The iPhone app is not open source and is trusted to show the request being approved. This Mac checks every approval "
                        + "against its own request, so the app cannot unlock anything by itself.",
                    "To remove an iPhone: sudo secondkey admin phone remove NAME",
                ])
            }
            if let e = s.error {
                Label(e, systemImage: "exclamationmark.triangle.fill").font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Done") { store.showAddPhone = false }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 560)
    }

    private func open() {
        do {
            try Phone.pair(name)
            (s.opened, s.error) = (true, nil)
        } catch {
            s.error = error.localizedDescription
        }
    }
}
