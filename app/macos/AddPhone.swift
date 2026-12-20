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

    // The command that pairs a phone called name, as root, in a terminal. Once the Mac accepts
    // the phone, `secondkey phone ready` follows there as you: for each key kept only with
    // passkeys it asks a one-minute unlock, during which the local agent makes the phone's copy.
    static func pair(_ name: String) throws {
        guard validName(name) else {
            throw ProvisionError.badInput("A phone's name is up to 32 letters, digits, dots and dashes, such as ivans-iphone.")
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
                Label("This Mac accepts no passkey yet, and a phone is allowed with a passkey you already have. "
                    + "The first one comes from the set-up: sudo /Library/SecondKey/setup.sh add-phone",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            } else {
                Text("Face ID in the SecondKey app on the iPhone then approves an unlock, beside your passkeys. "
                    + "You need the app on the phone, a passkey you already have, and your Mac password.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Text("Name").foregroundStyle(.secondary)
                    TextField("iphone", text: $s.name).frame(width: 200).disabled(s.opened)
                    if !name.isEmpty && !Phone.validName(name) {
                        Text("letters, digits, dots and dashes").font(.caption).foregroundStyle(.orange)
                    } else if taken {
                        Text("this Mac accepts a phone of that name already").font(.caption).foregroundStyle(.orange)
                    }
                }
                HStack(alignment: .top, spacing: 14) {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("1. Open Terminal here. It asks for your Mac password and shows the code to scan, in that window. Leave it open.")
                        Button(s.opened ? "Open Terminal again" : "Open Terminal") { open() }
                            .buttonStyle(.borderedProminent)
                            .disabled(!Phone.validName(name) || taken)
                        Text("2. On the iPhone, open the SecondKey app and scan the code in the Terminal window. The phone must be able to reach this Mac.")
                        Text("3. The Terminal window and the app now each show a code of five groups. If they are the same, answer y. If the app shows only three groups, answer n and update the app first.")
                        Text("4. On the Passkeys page (the code on the right leads there), find the iPhone with that same code and tap Allow with passkey. "
                            + "The Terminal window then says this Mac accepts the phone.")
                        Text("5. For each key kept only with your passkeys, the window then asks a one-minute unlock. Approve each with your passkey: "
                            + "the phone gets its copy of the key, and the key is locked again.")
                    }
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                    if let site = store.site {
                        // Not the code the app scans: that one is in the Terminal window, and
                        // holds the pairing's secret. This one is only the page's address.
                        VStack(spacing: 6) {
                            Text("For step 4").font(.caption.weight(.semibold))
                            QRCode(text: site + "/passkeys")
                            Text("The Passkeys page. Scan it with the iPhone's Camera, not in the SecondKey app.")
                                .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                                .fixedSize(horizontal: false, vertical: true).frame(width: 150)
                            Button("Open it on this Mac") { store.openSite() }.controlSize(.small)
                        }
                    }
                }
                More("Anyone whose face opens that phone can then approve an unlock of any key here, as asked.",
                     "The phone approves for the time asked or a shorter one, on all the servers asked for. Fewer servers, and anything else, still need a passkey. "
                     + "The phone cannot approve a key kept only with passkeys until it has its copy, which the Mac can make only while the key is unlocked: "
                     + "that is what step 5 is for. Skip it, and the phone gets the copy at the key's next unlock approved with a passkey, "
                     + "or run it later: secondkey phone ready. "
                     + "The iPhone app is not open source. It is trusted to show the request it signs; this Mac still checks every approval "
                     + "against the request it made, so the app can refuse an unlock and cannot cause one. "
                     + "To take a phone away: sudo secondkey admin phone remove NAME")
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
