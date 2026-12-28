# SecondKey — enclave keys on a Mac

**Status:** working prototype, 2026-11-20. Tested on one Mac (Apple M5 Pro, macOS 27.2) with
approvals from an iPhone. Not reviewed, not for production.
**Related:** [requirements](enclave-keys-requirements.md) (what it should do, with requirement
numbers), [spike results and prototype status](enclave-keys-prototype.md) (what was measured and
what is not built), [first-version spec](spec-v1.md) (the broker, passkeys, policy, audit log).

---

## The idea

The SSH key lives in the Mac's Secure Enclave and cannot be copied off the machine. The chip
refuses to use the key without a password, and the password is in two halves. Whatever holds the
key holds only one half. A separate service, the broker, keeps the other and hands it over only
after you approve with a passkey on your phone, for a set time. The broker runs under its own
accounts on the same Mac, or on another machine.

So the local agent always has the key and can never use it by itself. An AI agent on the Mac works with
plain `ssh`, and only while you have the key unlocked.

The local agent does not take the broker's word that you approved. The broker hands it your
passkey's signature, and the agent checks that signature itself, against its own list of
passkeys, before it unlocks. A broker that has been taken over can refuse to unlock a key. It
cannot unlock one.

Nothing changes on the hosts except one line in `authorized_keys`. That is the point of this
mode: it works with anything that accepts an SSH public key, including appliances that cannot use
the certificates the rest of SecondKey issues.

![Enclave key architecture](enclave-architecture.drawio.png)

The diagram opens for editing in draw.io.

## The parts

| Part | Where | What it holds | What it cannot do |
|---|---|---|---|
| **Passkey and approval page** | Your phone | Your passkey, behind Face ID | — |
| **Front end** (`secondkey serve`) | Its own account, on the Mac or another machine; faces the network | Nothing secret | Read a password, forge an approval or a request |
| **Signer** (`secondkey signer`) | Its own account, on the Mac or another machine; no network | The broker's half of each password (or only copies locked to passkeys), approvers' public keys, policy, audit log | Use a key: its half does nothing without the other half, the wrapped key and the chip. Unlock a key: the local agent wants a passkey signature it can check itself |
| **Local agent** (`secondkey agent`) | The Mac, as a system service under its own account `_secondkey` | The enrolment key, the wrapped SSH keys, its half of each password, its own list of the passkeys it accepts, the Touch ID key if you turned it on, the host keys of the servers it has seen, and a whole password in memory while a grant is live | Unlock a key without an approval signed by a passkey on its list, or by a Touch ID key one of those passkeys allowed |
| **Chip helper** (`secondkey-enclave`) | The Mac, run by the local agent | Nothing | — |
| **Secure Enclave** | The Mac's chip | The SSH private keys | Sign without the password |
| **Your account** | The Mac | The public key and an `ssh_config` file | Read the agent's files or memory |
| **Hosts** | Anywhere | The public key in `authorized_keys` | — |

**Where the broker runs.** It can run on the same Mac, as two more services under their own
accounts, or on another machine. On the same Mac it is just as far out of reach of your own
programs. Another machine adds two things: malware with root on the Mac then has to wait for you
to approve once before it can capture a password, where on one machine it reads the passwords
directly; and a stolen Mac then holds no password at all. Root on the Mac is an accepted risk for
now, so the single-Mac set-up is the default. The signer, the front end and the local agent stay
three accounts either way: a fault in the part that faces the network must not reach the
passwords, and neither may reach the one process that holds a live password.

## What happens on an unlock

1. **Request.** The local agent asks the broker to unlock a key for a set time. It attaches a
   one-time encryption key that it has just made and keeps only in memory. The request is signed
   with the agent's enrolment key.
2. **Notification.** The front end sends a notification that carries a link and nothing else.
   It goes first to each phone that has the approval site on its Home Screen with notifications
   turned on (below). The phone says when it has shown it; if none does within 15 seconds, or
   Apple refuses the message, it goes through ntfy or Telegram instead. With no such phone it
   goes through ntfy or Telegram at once. With Touch ID on and you at the Mac, it waits 30
   seconds first, for Touch ID (see "Where you are").
3. **Approval.** The approver opens the page and approves with a passkey. The passkey signs that
   exact request: everything the page shows, including the agent's reason, the servers, the
   users and the time, and also the key's name and fingerprint and the one-time key. The signer
   checks the signature itself. If you turned on Touch ID, you can approve at the Mac instead,
   with the same signed text (see "Approving on the Mac with Touch ID").
4. **Half.** The signer encrypts the broker's half of the password to the one-time key and
   returns it, together with the passkey signature. The front end carries both and cannot read
   the half. For a key kept only with passkeys, your browser does this step instead (below).
5. **The agent's own check.** Before it opens anything, the local agent checks the signature
   against its own list of passkeys (next section), and checks that what was signed is the
   request it made: the same id, key, reason, servers, users and one-time key. An approval for a
   longer time or for more servers than it asked for is refused. If the check fails, the key
   stays locked, the agent tells the broker why with one fixed word, and Activity shows it.
6. **New halves.** The local agent puts the two halves together, checks with the chip that they
   open the key, and holds the password in memory, in pages that are never written to the swap
   file; if the Mac cannot promise that, the key stays locked. Straight away it picks new
   halves, keeps its new one and gives the broker the other. The password itself stays the same.
7. **Signing.** When `ssh` connects to a host, it asks the local agent for a signature. The
   agent signs only an SSH login, and only as one of the users the approval names. It gives the
   chip the password and the login to sign, and the chip returns the signature.
8. **Login.** The host sees an ordinary SSH key login.

How long the key stays unlocked, for which servers and for which users all come from the text
the passkey signed. The broker can end an unlock early. It cannot stretch one.

The grant ends when its time is up, when the approver revokes it, or when `secondkey lock` is run
on the Mac. The local agent then erases the password and the chip refuses again. The agent asks
the broker every five seconds whether its grants are still live, which is how a revoke reaches it.

The approver can also start from their side: **Unlock** in the key's row opens a
grant, and the local agent picks it up within seconds without making a request. There is then no
request of the agent's to compare with, so the signed text says which agent and key it is for
and when it was made, and the agent refuses one that is older than the unlock is long. This is
the one place the agent relies on the Mac's own clock.

## The Mac's own list of passkeys

The local agent keeps a list of the passkeys whose approvals it unlocks on: `approvers.json` in
its home, `/var/db/secondkey` for the service. The broker cannot change it. Only root or the
agent's own account can. A passkey gets on it when a person at the Mac has compared its short
code with the code the phone shows:

- **At set-up**, the step that enrols your passkey asks you to compare that code, and then puts
  the passkey on the list.
- **Adding a passkey later**: `sudo secondkey admin approver code NAME` prints the code for the
  Passkeys page, as before. Leave it running: when the new passkey exists it shows the passkey's
  code and asks whether the page shows the same. Your yes puts it on the list.
- **By hand**: `sudo secondkey trust add` asks about each passkey the broker has that the Mac
  does not accept yet, and about each other Mac whose Touch ID a passkey allowed (see "Approving
  from another Mac with Touch ID"). `secondkey trust list` shows the list, and `sudo secondkey trust remove
  CODE` takes one off.
- **With the broker on another machine**: `secondkey admin approver export > passkeys.json`
  there, bring the file to the Mac, and `sudo secondkey trust add < passkeys.json`.
- **After an upgrade** from a version without the list, `setup.sh` asks you to compare the codes
  of the passkeys you have.

With no list, or with a passkey that is not on it, the agent unlocks nothing and says which
command to run. The Passkeys page shows, beside each passkey, whether the Mac accepts it. That
line is what the Mac reported; it is there to tell you, and changes nothing.

Removing a passkey on the Passkeys page does not take it off the Mac's list. The page then
shows its code under "Passkey accepted by the Mac, not on this page"; finish with `sudo
secondkey trust remove CODE`.

## Approving on the Mac with Touch ID

When you work at the Mac, you can approve an unlock there instead of on your phone: a window
shows the request and one touch approves it, as 1Password does. It is off until you turn it on.

**Turning it on.** In the menu bar app, on the Approvers page, turn on the switch in the **This Mac**
row. The app makes two new keys in the Secure Enclave that the chip uses only after Touch
ID, with the fingers enrolled now, and shows a short code: one signs approvals, the other (the
box key) opens copies of password halves (see below). It hands both to the local agent, which
offers them to the broker. Then open the **Passkeys** page of the approval site, on your phone
or in Safari on the Mac (**Open Approval Site** in the sheet): it shows
"Touch ID on the Mac" with a code. If it is the code the app shows, choose **Allow with Passkey**.
Nothing approves with the key until then.

Your passkey signs a text that names the agent and both whole keys. The signer keeps that
signature, and the local agent checks it against its own list of passkeys before it accepts the
keys, so the broker cannot turn Touch ID on by itself, and a program on the Mac cannot either. If
the passkey that allowed it later leaves the Mac's list, Touch ID stops too.

**Approving.** When a request starts waiting, the app opens a window with the key, the program
it is for, how long, the servers, the users and the agent's reason, as the local agent has them.
It hears of the request at once: it keeps one call open to the local agent, which answers when a
request starts waiting, from its own memory. The window holds the fingerprint
itself, as 1Password's does (Apple's `LAAuthenticationView`), with no macOS prompt over it and no
password to type instead: the chip's keys work only with a finger. It starts listening half a
second after the fingerprint is on screen, so a touch already on its way does not count; then one
touch approves. To try the window without a request, a key or the local agent, run a local build
with `open -n dist/SecondKey.app --args --touchid-trial`: it says whether the app is in front,
whether the window has the keyboard, and the fingerprint's size, and whether a touch was taken. The window closes by itself when the request is answered on the phone or ends. The chip then signs the same text a passkey signs to approve, with a one-time nonce the signer
issued for that request and takes back at first use. The signer checks the signature against
the key the passkey allowed, the local agent checks it again, and the unlock goes on as in "What
happens on an unlock". The window starts with a picture of the Mac that asks, in blue for this
Mac and in purple, with its name, for another Mac, so the two cannot be taken for each other. It
lists every server the request names: up to six one by one, more as ranges of numbered names
(`web 1–16`, only when every number between is asked for, so a range never hides a gap), in a
box that scrolls when long. The time is a row of up to four choices, as on the phone: the time
asked for, picked at first, and shorter ones (24 h, 12 h, 8 h, 4 h, 2 h, 1 h, 30 min, 15 min,
below it), never a longer one. So a request for seven days, as for a key that stays unlocked
until it is locked, can be approved for a day or half a day; the chip for seven days reads
**Until locked, up to 7 days**, as the key's page says it. The iPhone app is told with its list which shorter times the Mac takes
(`times`), and offers only those: a Mac from before names none and is offered eight hours at
most, which is all it would accept. A request for 15 minutes or less has only its own time. Picking another time
stops the wait for a finger; the local agent asks the signer for that time's text, with a new
nonce, and checks it is this request for exactly that time; only then does the window wait for a
finger again, over the new text. The app never writes a text itself. The signer issues a text
only for the time asked or one of those shorter times, and a new one takes back the one before,
so a touch over the old time's text approves nothing. The local agent, at the unlock, refuses a
text for longer than its request asked, whoever approved. If fetching the new text fails, the
window says so and waits for no finger until you pick a time again or click **Try Again**.
**Deny** withdraws the request. **Leave Waiting**, or closing
the window, leaves it waiting for the approval site or the iPhone app. macOS stops waiting for a finger after a while, or when the
window loses the keyboard; the window then says so, and waits again on **Try Again** or when
clicked. The picture of another Mac is a guess from its name, which is all
this Mac knows of it; the name under it is what counts. The menu and the key's page also have a
Touch ID button beside each waiting request.

**Keys kept only with your passkeys.** For a key whose other half the signer keeps, a Touch ID
approval releases that half, as a passkey's does. For a key kept only with your passkeys the
broker cannot open the half, so the local agent makes one more copy of it: at each unlock, when
it picks new halves, it locks the broker's new half to each passkey and, if a passkey on its own
list allowed Touch ID, to the Mac's box key too. The broker keeps that copy beside the passkeys'
and cannot open it either. A Touch ID approval releases the copy, after the signer has checked
the signature and written it to the audit log. Under the same touch the chip works out the
secret that opens it; the app passes that secret to the local agent, which opens the copy and
makes the password with its own half. The app never sees the copy or the half, and the broker
never sees the secret. So such a key needs your phone once after Touch ID is turned on, at its
next unlock, which makes the copy; until then the key's page says so, and its request waits for
your phone. Turning Touch ID off, or making new keys, removes every copy at the broker.

**What Touch ID cannot do.** It approves every server a request asks for: fewer servers is for
the iPhone app or the approval pages. A shorter time it can do (see above). It cannot start an unlock, approve a
certificate, or change anything on the pages.

**Where the keys are.** The local agent keeps the chip's wrapped copies of the keys in its own
home (`touchid.json`), where programs running as you cannot read them. The chip ties the keys to
your login session, so the agent cannot use them either. The agent gives them back only to the
installed app: it asks the kernel for the code hash of the program that connected and compares it with the
one the installer wrote to `/Library/SecondKey/app.cdhash`, which only root can change, and
wants the hardened runtime, so nothing else was loaded into the app. It asks about the program as
it was when it connected, by the name the kernel gave it then (its audit token), not by its
process number: a program could connect, hand the connection to another, and then turn into
the app, and its process number would stay the same. So Touch ID works only with
the app installed from the package, not with one built in `dist/`.

On a Mac with the service installed, the app talks to the service's socket and to no other. A
setting that names another socket, for trying the app against a test agent, counts only where
no service is installed: any of your programs could set it, and would then be sent an access
key or a token typed into the app.

**Where you are.** With Touch ID on, the app tells the broker, through the local agent, whether
you are at the Mac: the screen unlocked and the keyboard or mouse used in the last five minutes.
**Approve first on** in the menu and on the Notifications page sets it by hand: Automatic, This Mac or Phone.
While you are at the Mac, a new request that Touch ID can approve opens its window there, and
the phone is notified only if the request still waits after 30 seconds. Away, the phone is
notified at once and no window opens by itself. Being at another Mac of yours that can approve
the request counts the same (see "Approving from another Mac with Touch ID"). The broker forgets it two minutes after the app
last said so, so a Mac that sleeps or an app that quit counts as away. Only the installed app
can say it, and it approves nothing either way: the worst a wrong word does is delay a
notification by 30 seconds.

If the phone was notified and the request then ends on the Mac (approved with Touch ID, or
withdrawn) or by itself, the front end replaces the phone's notification with how it ended, in
fixed words, and clears the one ntfy showed. One decided on the pages is left alone. The phone
shows the replacement quietly; iOS has no way to take a notification away without a push.

**Which keys, now.** The terminal, the key's page and the Approvers page say for each key whether Touch ID
can approve it now, or only after its next approval on the phone. A notification on the Mac says
so when such a request starts waiting, and again when Touch ID can take the key over.

Touch ID set up with version 0.7.17 had no box key. The local agent drops those keys; turn
Touch ID on again in the app and allow it once more on the Passkeys page.

**Turning it off** in the app removes the keys from the agent and tells the broker. **Remove with
passkey** on the Passkeys page stops it at the broker at once; turn it off in the app too.

## Approving from another Mac with Touch ID

A second Mac of yours can approve the first one's unlocks: a window opens there with the
request, and one touch approves it, as on the Mac that asked. The second Mac holds none of the
first one's keys and never sees a half of a password.

**What it takes.** Both Macs run this version. The Mac that approves needs the SecondKey app,
its local agent and Touch ID turned on on the app's Approvers page, which makes its two keys in its
own chip. Three things then have to agree, and each is yours to do:

1. **The broker takes that Mac as an agent.** If the approving Mac has a broker of its own (its
   own keys and passkey), link it first, there: `sudo secondkey approve-for add URL NAME`, with
   the other Mac's approval page address and a name for this Mac. It prints the line to run on
   the Mac with the broker: `sudo secondkey admin agent add NAME 'ssh-ed25519 ...'`. The link
   uses the enrolment key that Mac already has, and leaves its own broker and keys alone. A Mac
   with no broker of its own is set up with `service.sh install --broker URL --name NAME`.
2. **A passkey allows its Touch ID keys.** On the phone, the Passkeys page of the Mac that asks
   shows "Touch ID on the Mac" with the approving Mac's name and a code. If the app there shows
   the same code on the Approvers page, tap **Allow with Passkey**. This is the signer's side: a Mac's
   Touch ID keys, once a passkey allowed them, may approve a request of any Mac of that broker.
3. **The Mac that asks accepts them.** At that Mac: `sudo secondkey trust add`. It shows the
   same code and asks whether the other Mac's app shows it. Your yes puts those keys on this
   Mac's own list. Without it the local agent refuses such an approval, whatever the broker
   says. The entry counts only while the passkey signature of step 2 checks against a passkey
   still on the list, so removing that passkey ends it. `secondkey trust list` shows the Macs,
   and `sudo secondkey trust remove CODE` takes one off.

**Approving.** The approving Mac's local agent keeps one call open to the broker, which answers
when a request of another Mac starts or stops waiting. An unlock that any program on that Mac
may use is marked as that in the window, as on the approval page. The app opens the window when you use
that Mac, and its menu lists the request with a Touch ID button. The approving Mac has no
record of the request, so its agent works the request's hash out again from what the broker
showed, and has Touch ID sign only a text that names that hash: what the window shows is what
is signed. The signer checks the signature against the keys a passkey allowed, and the Mac that
asked checks it again against its own list, with the request as it made it. The window offers
the same shorter times as for this Mac's own requests, but only those the broker of the Mac
that asked takes: that broker says them with its list of waiting requests (`times`), and one
from before it said any is offered eight hours at most, which is all it would accept. They
work the same way: a new text from the signer
for the time picked, which the approving Mac's agent checks against the request the broker
showed, and which the Mac that asked refuses if it is for longer than it asked. Fewer servers
is for the phone here too. **Leave Waiting** leaves the request waiting; only the Mac that
asked can withdraw it.

**The phone waits for this Mac too.** While its app says you are at the approving Mac (see
"Where you are"), the phone is notified of a request this Mac can approve only if it still waits
after 30 seconds, as when you are at the Mac that asked. The approving Mac's local agent tells
the other Mac's broker so, every half minute, once a passkey there has allowed its Touch ID.
For a key this Mac cannot approve yet, the phone is notified at once.

**What the approving Mac shows.** Its app has a page for each Mac it approves for, under
**Other Macs**: whether a passkey there has allowed it, the requests that wait, with a Touch ID
button, that Mac's keys with their servers and whether each is unlocked, for how long and for
which program, and what this Mac approved since its agent last started. The Map draws the same
below this Mac's own keys. The keys come with the answer to the call the agent already keeps
open: the signer lists the confirmed keys of the other Macs to a Mac whose Touch ID a passkey
allowed, with the names of their servers and users, never an address, a host key or anything
of a password. The agent checks every name before it keeps it and counts an unlock's time down
by its own clock, so a key is not shown unlocked past its time when the broker is out of reach.
This is for showing only. The page cannot lock a key or unlock one with no request waiting:
both stay on the approval pages, with a passkey.

**Adding a key to the other Mac.** The page's **Add Key** (an AWS account, GitHub,
GitLab, or servers from that Mac's ssh config) opens a terminal window that logs in to that Mac
with your own ssh and runs the installed `secondkey` there as you: `aws add`, `git add github`,
`git add gitlab` or `import`. It is the same as adding the key at that Mac. Its local agent makes
the key in its own chip, its `sudo` asks for its password in the window, and your phone confirms
the key. This Mac only types the command; nothing new is trusted, and neither broker takes part
beyond the usual confirmation. The app asks once how to reach that Mac (`user@address`, or a
name from your ssh config) and remembers it; that Mac needs Remote Login on. An AWS access key
typed in that window is in the clear in this Mac's terminal as you type it, and goes inside ssh
to the command on that Mac; no broker sees it. If the command there fails, the window says
with what status and waits for Return before it closes. Servers typed in by hand are not offered
there: add them at that Mac, or in its ssh config first.

**Keys kept only with your passkeys.** At each change of halves, the Mac that asks locks one
more copy of the broker's half to the box key of each Mac on its list. So such a key needs your
phone, or its own Mac's Touch ID, once after the other Mac was added; until then the menu there
says to approve with a passkey once. On an approval the approving Mac's chip works out, under
the same touch, what its agent needs to make the key of one copy: the copy for the Mac and the
SSH key the window names. That key opens no other copy. The agent locks it to the request's
one-time key before it sends it, and the chip's own answer does not leave the Mac. The broker
passes the copy and its key on and can open neither; the Mac that asked opens them with its
one-time key, and makes the password with its own half.

A Mac or an iPhone app with an older SecondKey sends its chip's bare answer instead, which is not
tied to the key shown. The Mac that asks still takes that, so update them too. The other way
round nothing weaker is sent: when the Mac that asked is the older one, the approval fails and
says to update it, and a passkey still approves.

**What this does not protect.**

- **Anyone with a finger enrolled on the approving Mac can approve any key of the other Mac**,
  for as long as asked, on all the servers asked for. That Mac is a second place where one
  touch is enough.
- **Malware with root on the approving Mac** can take the wrapped Touch ID keys from its local
  agent and spend one touch of yours on a request that waits. It still takes something on the
  Mac that asks to make the request.
- **A broker that has been taken over can learn its half of one key, at the cost of one touch.**
  It can show the approving Mac a request with a one-time key of its own. The signature that
  touch makes is refused by the Mac that asked, but what comes with it, locked to the broker's
  key, opens the broker's copy of the half of the key the window named, and of no other. A half
  does nothing without the other half,
  the wrapped key and the chip, and the phone's page has the same weakness (see the table
  below). A Mac whose half the signer keeps anyway loses nothing by it.
- **The approving Mac is told what the other Mac's keys are and when they are unlocked**: key
  names, the names of their servers, the users, which program an unlock is for and how long is
  left. Whoever reads that Mac's local agent, or has taken over its enrolment key, learns the
  same. It is told this from the moment a passkey allows its Touch ID, before the other Mac has
  put it on its own list.
- **What that page shows is the broker's word.** The approving Mac cannot check it. A broker
  that has been taken over can show a key as locked that is unlocked, or leave it out. An
  approval does not rest on it: Touch ID signs the request's own facts.
- **The approving Mac approves only while its app runs**, it is awake and it can reach the
  broker. Nothing wakes it.
- **The other Mac's broker is told whether you are at the approving Mac**: screen unlocked and
  in use, or as you set **Approve first on** there. It uses that only to hold the phone's
  notification for 30 seconds. A Mac that says you are there when you are not delays the phone
  by that much, for requests it could approve itself.

## Approving on an iPhone with Face ID

The SecondKey iPhone app approves an unlock with Face ID, with no passkey prompt and no web
page. It is one more way to approve, beside your passkeys and a Mac's Touch ID. It replaces
neither: nothing is synced to it, and a lost phone locks you out of nothing.

**Where this stands.** The signer's side, the Mac's side, the command that pairs a phone, the
Passkeys page and the protocol are built and tested, against a software phone
(`internal/phone/softphone`). The app has four tabs: Requests, Keys and Activity (build 14) and
Settings (build 21, not on a real iPhone yet), and
Keys has a button that locks a key. With several requests waiting it shows one at a time, and
the buttons are always those of the request shown. On the author's own Mac and iPhone, with TestFlight
builds, it has paired with its keys behind Face ID, approved an unlock, approved one through the
relay on Cloudflare with Tailscale off, and been shown a notification by the deployed relay.
Denying and unpairing were seen in the iPhone simulator, which has no chip and no Face ID. On
2026-12-20 it approved an unlock for fewer servers (package 0.10.1.10, app build 12), and Face ID
approved the first unlock of a key just handed to the passkeys. The Keys tab was seen on 2026-12-20 on the owner's iPhone, showing the keys of both his Macs
(package 0.10.1.14, app build 14); whether it read them through the relay on Cloudflare or
straight to the Mac is not known. Reading the Activity and locking a key with a tap are tested
here against the software phone and the relay's code in Node; neither has been seen on a real
iPhone yet, nor through the relay on Cloudflare. The app is in the
[App Store](https://apps.apple.com/us/app/secondkey-secrets-for-agents/id6849417520), which can
be a build behind what is described here: see the [README](../README.md#the-iphone-app).

**The app is not open source.** What it speaks and what it signs are open: the sealed frames
(`internal/channel`), the calls (`internal/wire/phone.go`), and the Swift package the app is
built on (`swift/SecondKeyProtocol`), which a test runs against the signer. The app is trusted
for one thing: to show the request it signs. It cannot widen a request, and every approval it
sends is checked by the signer and again by the Mac that asked, against the request that Mac
made. So the app can refuse an unlock and cannot cause one that was not asked for.

**The phone's keys.** The app makes three keys in the phone's chip. Two need Face ID, with the
faces enrolled when they were made and no passcode in its place: one signs approvals, and the
box key opens the phone's copies of halves. (The app's demo Mac, below, has keys of its own that
take Face ID or the passcode. They never touch a real Mac.) Add a face later and both keys are gone, and the
phone has to be paired again. The third, the device key, needs no face. It signs the phone's
calls, so the signer knows which phone is calling; it reads, and it locks a key with a tap, and
approves nothing.

**The demo Mac.** The app can pair with a pretend Mac inside itself ("Try a demo Mac"), so that
someone with no Mac, Apple's reviewer first, can see it work. Its pretend signer runs in the app
and answers the app's real sealed calls, checking the phone's real signature, but it has no key, no
policy and no audit log, and nothing it "unlocks" exists. It sends nothing over any network.
Its keys are its own and take Face ID or the passcode. It is no part of what protects a real Mac:
it shows the app and proves nothing about a Mac. It must change with `internal/signer/phones.go`.

**Pairing.** A passkey comes first. A phone approves only after one of your passkeys allowed
it, and only while that passkey stays, so a broker with no passkey gives no pairing code and
says to enrol one. Then three things have to agree, as for another Mac, and each is yours to do:

1. **At the Mac, as root:** `sudo secondkey admin phone add NAME` (or **Add an iPhone…** in the
   menu bar app, which opens that command in a terminal). It shows a code to scan. The code
   holds the signer's channel key, the address the phone reaches the Mac at, and a token that
   works once, for ten minutes. The app scans it and sends its three public keys. The terminal
   and the app then each show a code of five groups, made from the phone's keys. Compare all
   five and answer y. An app that shows only three is an older one: answer n, update it, and
   pair it then.
2. **A passkey allows the phone's keys.** The Passkeys page shows "Face ID on the iPhone" with
   the phone's name and the same code. Tap **Allow with Passkey**. The passkey signs a text
   that names the phone and both its keys.
3. **The Mac accepts them.** The command of step 1 waits for the passkey, checks its signature
   against the Mac's own list of passkeys, and puts the phone on that list. On another Mac of
   the same broker: `sudo secondkey trust add`, which shows the code and asks. The entry counts
   only while the passkey's signature checks against a passkey still on the list.

`secondkey admin phone list` shows the paired phones. `sudo secondkey admin phone remove NAME`
takes one away, and so does **Remove with Passkey** on the Passkeys page, or the app itself.
`sudo secondkey trust remove CODE` takes it off a Mac's own list.

**Several Macs.** One iPhone can be paired with several Macs that each run a SecondKey of
their own: in the app's Settings, **Pair with another Mac…**, then the same three steps at that
Mac. The app makes new keys for each Mac, so what it signs for one is of no use at another, and
no Mac is told of another. A request is approved at the Mac it waits at, with the keys made for
that Mac; with several Macs paired, the app says over each Mac's requests which Mac it asked,
by the address it was paired at. That line is the phone's own and no part of what is signed.
Every paired Mac is given the same address for notifications, so the relay can tell that those
Macs have a phone in common. Two Macs that share one broker need one pairing, as in step 3.

**What the phone can do.** Less than a passkey. It is told of the unlocks of keys that wait,
with exactly the facts the request's hash covers and nothing else. It can approve one, on all
the servers asked for or fewer of them, for the time asked or one of the shorter times the
pages offer, never longer. It can deny one, as a whole. It can lock a key, with a tap and no
Face ID (below). It starts no unlock, approves no certificate, confirms no key, and changes
nothing else. The servers you choose are written into
the text Face ID signs, as the approval pages write them, and the Mac reads them from there.
A Mac whose SecondKey is older than this refuses fewer servers from a phone: the app then
says to update SecondKey on the Mac, and all the servers, or the approval site, still work.
A phone that no passkey has allowed is
told of no request, no key and no Activity. Beside the unlocks it is told three numbers, and
nothing more of any of them: how many new keys wait to be confirmed, how many certificate
requests wait (modes session and command, which only a passkey approves), and how many logins
without an unlock stand that nobody has dismissed. It answers none of them. The app says so and
leads to the approval site, where you compare a key's code with the Mac's and confirm it, answer
the request, or look at the login and dismiss it.

**What the phone reads.** The app shows the keys and the Activity itself, through the relay
too, so a phone with no Tailscale sees them. Reading needs no Face ID: the device key reads, as
it reads the waiting requests, and the broker writes no audit entry for a read. A phone a
passkey allowed is told:

- **each key** of every Mac of the broker: locked or unlocked, until when, for which programs,
  who approved it, its servers and users by name, whether it was unlocked on the approval site
  and the Mac has not taken it up yet, when it was last unlocked, whether the Mac is answering,
  and whether this phone can approve it now. A key that waits to be confirmed is shown as
  waiting, with no code: the phone confirms no key, so it has nothing to compare.
- **the Activity**, the same stories the approval site's Activity page tells, newest first, as
  many as fit in one sealed answer (about 48 KB), never a story cut in the middle; the app says
  when older ones are only on the site. Of one key or of one Mac if the app asks. Each story
  lacks only what the phone must not have: the certificates' serial numbers and the key's
  fingerprint, and it holds the last five of its logins, with the count of all. An unlock that
  was approved for fewer servers than it asked for names the servers it was given for
  (`limited`), as the approval site does.

It is told names only: no server's address or port, no host key, no line for `authorized_keys`,
no fingerprint or code, and nothing that unlocks. Nothing it reads is part of an approval: the
request it approves is shown from the request's own facts, which the request hash covers. The
calls a phone may make are a closed list in the signer, which a test holds: it can read, approve
or deny a waiting unlock, lock a key, and look after its own pairing and notifications. It
cannot hand a key over, add a server or change a passkey.

**Locking a key from the phone.** A key that is unlocked can be locked from the app with a tap,
and no Face ID, through the relay too. It is like the console, where taking access away needs no
passkey: a lock only ends access, it never gives any. The app's call names the Mac and the key,
and the signer ends every unlock of that one key on that Mac, the one started on the approval
site and not taken up by the Mac yet included, and no other key's. A request that waits is not
touched: deny it with Face ID. Only a phone a passkey allowed may lock; any other is refused.

The audit log has a `phone_lock` entry before the answer goes back: the phone's name and code,
the Mac, the key, the unlocks it ends, `"face_id": false`, and the call as the phone's device key
signed it, with that signature, so anyone can check which phone asked. Each unlock ended is
logged as ended by "a tap on" the phone, never as Face ID or a passkey, and the Activity says
"revoked by a tap on iphone". For example:

```
{"event":"phone_lock","data":{"agent":"mac","code":"1a2b-3c4d-5e6f-7a8b-9c0d","device":{"body":"{\"agent\":\"mac\",\"key\":\"fleet\"}","device_key":"BP…","nonce":"9f…","op":"lock","reply":"q8…","signature":"ME…","ts":1798000000},"face_id":false,"grants":["4c1d…"],"key":"fleet","phone":"iphone"}}
{"event":"released","data":{"by":"a tap on iphone","grant":"4c1d…","phone":"iphone"}}
```

The Mac does not take the phone's word: it locks when the broker no longer lists the unlock,
which it asks every five seconds. In the end-to-end test the Mac had locked the key within ten
seconds of the tap.

**The approval site, from the app.** For everything else the app opens the Mac's approval site
in Safari's own sheet: **Approve with Passkey** on a request the phone cannot approve yet,
and the whole site from **Approval Site** at the top of Requests (app build 21; in builds 15 to
20 **Site** in the bar at the bottom, up to build 14 a row under the requests). With several
Macs paired it lists them first and says of each whether its site can be reached from the phone
now. So a phone with the app need not keep the site on its Home Screen. The sheet is Safari
and not a view of the app's: the passkey belongs to the site, an app's own web view would be
offered none, and the app is told nothing of what happens there. It learns that a request was
answered as it learns anything, from the Mac's list, and closes the sheet then. The site is at
the Mac's own address, so the sheet needs the Mac's network or Tailscale on the phone: the
pages do not go through the relay. The sheet keeps its own sign-in, apart from Safari's.

**An approval.** The app asks the signer what to sign for the request on its screen. Before
Face ID, it works the request's hash out again from what it shows and takes the text only if
it is the one it would write itself: the same text a passkey signs. The signer issues a nonce
for that request and that phone, good for two minutes and for one try. The signer checks the
signature against the keys a passkey allowed, writes the approval to the audit log with the
phone's name, its code and the signature, and releases the half to the request's one-time key.
The Mac that asked checks the signature again, against its own list and the request as it made
it, and refuses an approval for longer than it asked or for a server it did not ask for. For
fewer servers the text names them, so the unlock and the audit log are for those only.

**Keys kept only with your passkeys.** At each change of halves the Mac locks one more copy of
the broker's half to the box key of each phone on its list. So such a key needs your passkey
once after the phone was added; until then the app says the request is not ready for it, and
that the passkey step needs the Mac's network. A phone gets its copy in one of three ways:

- A key that is handed to your passkeys while the phone is already allowed, at its
  confirmation, on its card later, or when it replaces a key kept that way: the signer still
  holds the half at that moment, and locks a copy to each allowed phone in the same step, before
  it drops its own. So a key made after the phone was added needs no passkey for the phone, not
  even for its first unlock. Nobody learns anything by it: the signer has the half then, and a
  copy for a phone that is not on the Mac's own list opens nothing there.
- A key that is unlocked when the phone comes onto the Mac's list gets the copy within seconds,
  with no new approval: the local agent holds its password, and picks new halves as at an
  unlock.
- For the others, which are the keys that were with your passkeys before the phone came, the
  Mac can make the copy only while it has the half, which is while the key is unlocked.
  `secondkey phone ready`, run as you, goes through the keys the phone cannot approve yet. For each it asks an unlock for one minute that only the command itself can use,
  waits for your passkey (or the Mac's Touch ID, where that already works for the key), waits
  for the copy, and locks the key again. Each of these is an unlock like any other: asked,
  approved and in the audit log, with the reason "secondkey phone ready". The Mac app's Add an
  iPhone window runs it straight after pairing, and its Approvers page has **Make Keys Ready…** for
  later. `sudo secondkey admin phone list`, `secondkey status` and the key's page in the app
  say which keys a phone cannot approve yet. A key that only the approval pages may unlock is
  skipped: open it there once.

It is one passkey approval for each key, and not one for all: each key has its own password,
and your passkey has a separate secret for each key's copy, so that a page that tricked one
approval out of you gets one key's half and not every key's. On an
approval the app makes, from what the phone's chip works out under the same Face ID, the key of
one copy: the one for the Mac and the SSH key on the screen. It locks that key to the request's
one-time key. The broker passes the copy and its key on and can open neither. The phone never
holds a half. An older app or an older Mac: see "Keys kept only with your passkeys" under
[Approving from another Mac](#approving-from-another-mac-with-touch-id).

**How the phone reaches the Mac.** Every call is one sealed frame, posted to `/v1/phone` on
the front end, and the answer is one sealed frame. A call is sealed to the signer's channel
key, from the pairing code, and signed by the phone's device key. The answer is sealed to a
one-time key that was inside the call, so only the signer can have made it. The front end, and
anything else on the way, can read neither and can make neither; a frame is taken once.

There are two ways for a frame. **The Mac's own address**: the approval pages' address, which
the phone reaches over Tailscale, or another address given with `--url` when pairing. And
**through the relay**, for a phone that cannot reach that address: one with no Tailscale, or
with Tailscale off.

**Through the relay.** The Mac's front end keeps one connection open, outwards, to the relay:
to a mailbox there that only this Mac can listen on. The app posts the same sealed frame to
that mailbox, the relay passes it down the connection, the front end hands it to the signer as
it does one posted to it, and the sealed answer goes back the same way. Nothing new listens on
the Mac, and nothing is stored at the relay: with no Mac connected, the app is told so at once.

- **The app tries the Mac's own address first.** It asks that address a question that carries
  nothing; on the Mac's network or with Tailscale on, the answer comes in a fraction of a second
  and the app goes there, where the Mac holds a call open and a new request shows at once.
  Without an answer in a third of a second it goes through the relay, and asks the Mac again
  every few seconds while the app is on the screen. It finds out again when the phone changes
  network. A frame goes one way only, never both.
- **The mailbox is named after a key the signer holds**, and listening takes a pass signed with
  that key, good for a few minutes (`internal/mailbox`). So nobody else can listen on your Mac's
  mailbox and swallow the phone's calls. The front end is given passes, never the key. The key
  approves nothing.
- **The pairing code names the relay and the mailbox**, so a phone with no Tailscale can pair
  too. A phone paired before learns of them the next time it reaches the Mac at its own
  address: the signer says them in its sealed answer to the app's first call.
- **It is on once an iPhone is paired**, and while a pairing code is out. With no phone the Mac
  does not connect to the relay. `sudo secondkey admin phone reach off` turns it off, and so
  does the **SecondKey's server** switch on the menu bar app's Approvers page (the app calls
  the relay that, as the iPhone app does); `on` turns
  it on again. In the policy file it is `[broker] mailbox = "off"`. `relay = "off"` turns it off
  together with the app's notifications. `secondkey admin phone list` says whether the Mac is
  connected.
- **The passkey step still needs the approval pages.** Allowing a new phone on the Passkeys page
  is done with a passkey, in a browser that reaches those pages: Safari on the Mac, or a phone
  with Tailscale. The relay carries the app's calls and nothing else.

**Notifications.** The app is told of everything the approval site on a Home Screen is told
of: an unlock that waits, a certificate request that waits, a new key that waits to be
confirmed, a login without an unlock, and a test. You turn that on in the app, under
its settings. Apple then gives the app an address for notifications on that phone, and the app
sends the address to the signer in a sealed call. When an unlock of a key waits, the front end
hands the address to **the relay**, and the relay asks Apple to show a notification. A tap
opens the app, which asks the Mac what waits.

The others are announced the same way, each with words of its own. Keys made within a minute
of each other are announced once. Logins without an unlock found together are announced once.

**A notification is taken back.** Once nothing of its sort waits any more, the front end asks
the relay to replace the app's notification of an unlock, a certificate request or a new key
with "The request was answered, withdrawn or expired." (for a new key: "The new key was confirmed or deleted."), quietly: no sound, and the screen does not light up. Apple lets
nobody take a notification back, only replace it, and the replacement must say something; it
says what became of what waited, so that it does not read as news of its own. It
does not matter how the last one ended: approved or denied in the app, on the site or at the
Mac, given up, expired, or a key confirmed or deleted. While others of the same sort still
wait, the notification stays. Apple replaces a notification that has the same collapse id, and
for a phone that was off it keeps only the newest of the two. A login without an unlock is
news, not something that waits, and is never taken back. To know when nothing waits, the front
end asks the signer every three seconds how many of each sort wait, as numbers only, for up to
a day after the last notification of that sort.

The relay exists for notifications because of one key. Apple takes notifications for an app only from a sender
that holds that app's push key. There is one such key for the SecondKey app, and it cannot be
on every Mac that runs a broker. So it is on one small public service, a Cloudflare Worker that
the app's author runs. Its code is in `relay/`. `[broker] relay` in the policy file names it;
left out, it is `wire.DefaultRelay`. With `relay = "off"` the front end calls no relay and the
app is told of nothing.

The relay is not trusted, and is told as little as there is:

- **It is told a push address and a kind, and nothing else.** Not the key, the servers, the
  agent, the reason, the request's id, the phone's name or the broker's address. A test in
  `internal/frontend` fails if any of them is sent.
- **It writes every word of a notification itself.** These are all it can say:
  "A request is waiting for your approval." (an unlock), "A request is waiting. Approve it on
  the approval site." (a certificate request), "A new key is waiting to be confirmed. Compare its
  code at the Mac.", "A key was used when it was not unlocked. Open SecondKey to see.", the
  quiet "The request was answered, withdrawn or expired." and "The new key was confirmed or deleted." that replace the first three, and a test. A call that
  carries anything more is refused. So a broker that
  was taken over cannot say anything of its own to your phone through it. This is stricter than
  the other notifications, which name the agent and the key.
- **A notification approves nothing, and the app reads nothing from it.** What waits is what the
  signer seals to the phone.

While you are at the Mac and Touch ID there can approve, the app is told only if the request
still waits after 30 seconds, as the other notifications are.

The app's notification stands beside the others and replaces none. Apple says that it took a
notification, never that the phone showed it, so the home-screen app, ntfy and Telegram go on
as before. A phone with both the app and the approval site on its Home Screen gets two
notifications for one request; turn one of them off. `secondkey notify` lists the phones whose
app is told, `secondkey notify test phone` sends them the test text, and the menu bar app's
settings show and test the same.

**What this does not protect.**

- **Anyone whose face opens the phone's Face ID can approve any key of a Mac that accepts the
  phone**, for as long as asked, on all the servers asked for. The phone is one more place where
  one look is enough. The passcode alone does not approve. Only the app's demo Mac accepts it, and that unlocks nothing.
- **A dishonest build of the app could approve all the servers asked when you chose fewer.**
  The text Face ID signs names the servers, and the app is trusted to sign the ones you chose.
  It cannot make the Mac unlock a server the Mac did not ask for: the Mac checks every server
  in the text against its own request.
- **The app is closed.** You cannot read what it does. A dishonest or broken build could show
  one request and sign another that also waits, or approve a waiting request without asking,
  in the moments after Face ID. It could not approve what no Mac asked for, nor for longer or
  for other servers or users than were asked: the Mac checks that itself.
- **Nothing here proves that the phone's keys are in its chip, behind Face ID.** Neither the
  signer nor the Mac can tell such a key from one that a program keeps: a public key looks the
  same either way, and the code you compare says only that it is the app's. A build that was
  dishonest when you paired it could approve what a Mac asks at any time, with no face and
  without you, until you remove the phone. Pair only an app you got from its author, through
  Apple. Activity shows every approval; to stop a phone, remove it at the broker and from each
  Mac's list. The same holds for another Mac's Touch ID: its keys are what the app there says
  they are.
- **A broker that has been taken over can learn its half of one key, at the cost of one Face
  ID,** for a key kept only with passkeys, as with another Mac's Touch ID: it can show the phone
  a request with a one-time key of its own. The Mac refuses that signature. It is the half of
  the key the app showed and of no other, unless the app is an older one. A half does nothing
  without the other half, the wrapped key and the Mac's chip.
- **The phone is told what waits**: key names, the names of the servers, the users, the reason
  the agent gave and the program an unlock is for. It is told from the moment a passkey allows
  it, before any Mac has put it on its list.
- **Whoever carries the frames sees when the phone calls, from where, and how long each frame
  is.** Not what is in them. Through the relay that is the relay and Cloudflare: they see the
  internet addresses of the phone and of the Mac, that the two talk, and when. The Mac's
  connection to the relay is open all the time a phone is paired, so the relay also knows
  when the Mac is on.
- **The relay can stop the app from working away from the Mac's network, and nothing more.**
  It can drop a call, answer in the Mac's place with an error, or keep a frame and send it
  again. The first two stop an approval. The third gets it nothing: the signer takes a frame
  once and only within a minute of when it was made, and the app takes no answer the signer
  did not seal for the call it made. Somebody who learns a mailbox's name can post to it, and
  so make the Mac's front end and signer look at frames they then refuse; the relay and the
  front end both limit how many.
- **A front end that was taken over can listen at the relay for as long as the signer gives it
  passes**, as it can read the frames posted to it today. It can read none of them.
- **The relay and Apple learn when a request waits, and when it no longer does.** With
  notifications on in the app, each thing that waits makes one call from your Mac to the relay
  and one notification through Apple, and so does the end of the last one of its sort. Both learn that this phone has the app and when something waits for it, and the relay
  sees the internet address your Mac calls from. Neither learns what the request is.
- **A notification can be false, and can be held back.** Whoever runs the relay, takes it over,
  or learns the phone's push address (the phone, its broker and the relay have it) can make the
  phone show "A request is waiting" when none is. The app then shows no request. The relay, or
  a broker that was taken over, can also hold a true one back. Neither unlocks anything.
- **The relay is one service for everyone who uses the app, run by one person, on Cloudflare's
  free plan.** When it is down, or its daily number of calls is used up, the app is told of
  nothing and reaches the Mac only at the Mac's own address. The other notifications still
  work, and so does opening the app where the phone reaches the Mac.
- **A stranger can make the relay refuse everyone for a while.** The relay limits each caller
  (an IPv6 address by its first 64 bits), each phone and each mailbox, and also the whole
  relay's notifications and calls. A caller who is over their own limit never uses up the
  whole relay's number. One who sends from very many addresses can still fill it: the relay
  then answers "too many" to the Mac's notifications and the phone's calls for the rest of
  the minute, until they stop. That is a delay, and nothing gets through that should not. A
  mailbox whose Mac has never answered a call is held only a few seconds, and a caller may
  open only a few listening connections a minute. The limits are in `relay/wrangler.toml`;
  the owner deploys them. A relay that has no such limit set (a copy that was made
  without them) limits nothing.
- **The phone's route and the pages guard themselves against a web page.** The front end takes
  the phone's frames only as `application/octet-stream`, which a web page cannot post to
  another site without being asked first, and keeps three separate allowances: posts to the
  front end, calls through the relay, and calls the signer accepted from a paired phone. A
  program on your own network can still use up the first two, and then the phone's calls wait.
  The pages answer only to the name in `public_url`, to an address, and to `localhost`, so a web
  page that points its own name at your Mac gets nothing. A page reached by another name (the
  Mac's local name, say) is refused: use the address in `public_url`.
- **A front end connects to a relay over https**, or to one on this Mac over plain http. The
  policy refuses a relay at any other http address, and the front end does not dial one.
- **A notification can stay on the phone after nothing waits any more.** The front end takes it
  back only while it watches: for a day after the last notification of that sort. A key that
  waits longer than that to be confirmed keeps its notification. A front end that restarts
  forgets what it told the app, so a notification sent before the restart stays until you open
  the app or clear it. One that cannot reach the relay or Apple at that moment cannot take it
  back either. And between the signer's answer and the relay's call a new request can come; the
  front end then sends the new notification after the "nothing waits" one, never before it.
- **A login without an unlock is not taken back.** Its notification stays after you dismiss it.
- **A relay deployed before these kinds refuses them.** The owner of the relay deploys it again
  (`npx wrangler deploy` in `relay/`). Until then the app is not told of a new key, a
  certificate request or a login without an unlock, and its notifications are not taken back.
  The front end only logs the refusal: the phone is not forgotten, and the other ways of telling
  go on as before.
- **A phone taken off the Passkeys page stays on a Mac's own list** until `sudo secondkey trust
  remove CODE`, as a passkey does. The signer no longer takes its approvals, so it unlocks
  nothing; the list still names it.
- **The device key needs no face.** Malware on the phone that can use the app's keys could read
  the list of waiting requests, the keys and the Activity, lock keys, and unpair the phone. It
  could not approve.
- **Anyone who holds the unlocked phone can lock every key**, with a tap and no Face ID. That
  stops work until you unlock again, and gives nobody access. The audit log says which phone
  did it.
- **A lock from the phone is the broker's word.** The Mac locks when the broker no longer lists
  the unlock, as for a lock on the approval pages. A broker that was taken over can hold the
  lock back, and the key stays unlocked until the unlock's own time is up. `secondkey lock NAME`
  at the Mac is sure.
- **Whoever carries the frames can drop a lock, or hold it back for up to a minute.** The signer
  takes a call only within a minute of when the phone made it, and only once. A lock held back
  ends whatever unlock of that key is live when it arrives, even one approved after the tap.
  That too only takes access away. The signer remembers the calls it took in memory only, so
  right after the signer restarts, a call captured in the minute before can be taken once more:
  a lock then locks again, and a read is answered again.
- **The phone is shown every key, its servers by name, who unlocked it and when, and the
  Activity history, from the moment a passkey allows it.** Malware on the phone that can use the
  app's device key could read all of it. It reads no address, host key or fingerprint.
- **A broker that was taken over can show the phone wrong key states and a wrong Activity**, as
  it can on the approval pages. The phone cannot check them. The Mac's menu bar app and
  `secondkey status`, which read the Mac's own local agent, are the witnesses.

## The pages

- **Home** shows each key as one row with an icon: locked, unlocked with the time left, unlocking
  while the Mac has not picked it up yet, new, or not created yet. A waiting request is a card of
  facts, each with its icon: what may run and where, which programs may use the key, what the
  agent says, and for how long. Every button that signs carries the passkey icon; only
  **Approve with Passkey** spells it out. What explains rather than tells (the two halves, what
  locking does) is said once, under **How it works** at the foot of the page; what changes a
  decision stays on the card. A key not created yet can be removed
  there with a passkey signature: nothing of it is in the chip or on a server, so the signer
  takes it out of the policy file. A key that exists is removed at the Mac (`setup.sh
  remove-key`), which alone can delete it from the chip and take its line off the servers. One unlock is one card with one button, whether you
  started it or the Mac asked. The card says whether the Mac is answering; the broker hears from
  the local agent every five seconds.
- **Servers** lists what each key opens. **Check Now** has the local agent ask every server
  whether it would accept the key for each user. SSH lets a client ask that before it signs
  anything, so the chip is not involved and nothing is unlocked. The server logs it as one login
  that was started and dropped, which is why it runs when you ask and not on a timer. Servers
  can be added by pasting a list; that is a change, so it takes a passkey signature. Servers
  named in the policy file are changed there. Each server shows every key on it, with the user
  it logs in as there and what the last check said; adding servers and adding a passkey are
  folded behind their names.
- **Passkeys** lists yours by name and short code, which keys each holds a copy for, and
  whether the Mac accepts it. Under **Face ID on the iPhone** it lists each paired phone with its
  code: **Allow with Passkey** for one that waits, **Remove with Passkey** for one that was
  allowed (see "Approving on an iPhone with Face ID"). Adding one takes two things: a code from the Mac (`sudo secondkey
  admin approver code NAME`, which works once, for ten minutes) and a signature from a passkey
  you already have. Then you get a link that works once. The same command then asks you to
  compare the new passkey's code, which is what lets the Mac unlock on its approvals. Removing
  one signs out whoever used it. The console (`sudo secondkey admin approver add NAME`, or
  `setup.sh add-passkey`) remains for the first passkey and for when all are lost.
- **The Notifications page**, a tab of its own on the approval site, lets the site notify the phone
  itself once it is on the Home Screen (Safari, Share, Add to Home Screen). A tap on such a
  notification opens the site's own app, where a link from ntfy opens Safari. Turning it on
  takes two taps: one to allow notifications, which iOS asks only in answer to a tap, and one
  passkey signature for that device. It is Web Push: the signer keeps the key that identifies
  the site to Apple's push service and gives the front end, for each device, a token Apple
  accepts for an hour. The message is the same fixed text and link as on ntfy, encrypted to the
  phone, so Apple carries it without reading it. Apple does see that the site sent something,
  and its address. Apple only says it took the message, not that the phone showed it, so the
  phone says so itself: the message carries a one-time code, and the page's service worker
  sends it back once the notification is on screen. ntfy and Telegram then stay quiet.
  Each phone gets a code of its own, and the signer keeps, for each phone, when it last said so
  and how many notifications in a row it has not. A phone that was off and shows one later,
  within the ten minutes Apple keeps it, still counts as showing it. The page shows that under the device, with
  **Send Test**: a fixed test text to that phone, which needs a sign-in and no passkey
  signature, since it changes nothing. A phone can stop showing notifications while Apple
  still takes them; then the page says to tap **Stop with Passkey** and turn them on again.
  A new key that waits to be confirmed is announced the same way, as "A new key waits": the
  words name the Mac's agent and no key, and say to compare its code at the Mac. Keys made within a minute of each other are announced once.
  With the iPhone app, none of this is needed: the app opens these pages itself and is told of
  everything this is. The Home Screen way stays for a phone without the app, an Android phone
  for example.
- **Activity** is the audit log told as one story per request, with each login the Mac reported.
  An unlock the Mac refused says so, and why. Each line says, without being opened, which
  program the unlock was for, which servers, for how long and who approved. An unlock approved
  for fewer servers than it asked for says so, from the `approved` entry's servers: "web1 of 2
  servers" on the line, and "Approved for web1 only, of 2 servers asked" under its servers. An
  entry from before approvals for fewer servers names none and reads as for all of them. When the
  log is too long for one page, the page shows the newest part and says that there is more;
  the log itself, in the broker's folder, has all of it.
- **The first page** puts what waits for you at the top: requests, then keys just made. Each key's
  card can be opened by its name in the address, `/#k-NAME`, as the menu bar app does to lead
  you through confirming a new key in Safari on the Mac; the page marks that card and brings it
  into view. A link that names a card (`#k-NAME`, or `#r-ID` for a request) still points at it
  after a sign-in, also when the page finds its sign-in has ended while it is open. Below
  them the keys in use come first: unlocked now, then the ones unlocked most recently. A locked
  key is one short line (what it opens, when it was last unlocked) that opens to unlock it from
  the phone. Whether the Mac answers is said once, at the top.

Opened from the Home Screen, the site has no reload button, so it takes a pull down from the top
of a page, and it reloads by itself when you come back to it after more than 30 seconds away
(not while a passkey prompt is open or a field holds what you typed).

A key has a short code, five groups of four hex digits such as `5099-b5bc-5ef7-91d0-4c2e`,
which is the start of its fingerprint. The pages and `secondkey status` both show it, so
confirming a new key is comparing two short codes. Passkeys, another Mac's Touch ID keys and an
iPhone's keys have codes of the same form.

Compare all five groups. Codes had three groups before, and an older app, page or Mac still shows
only those: they are the first three of the five. That is too few to vouch for a key by, because
somebody with time can make another key whose code starts the same. So where a code is compared,
update the older side first. What was allowed and accepted before stays so; `sudo secondkey trust
list` shows the whole codes, if you want to compare them once more. To take something off the
Mac's list, the first three groups still name it, as long as they name one thing.

What the Mac reports (logins, and the answers to a check) is that machine's own account of
itself. A Mac that has been taken over can stay silent or lie; the servers' own logs are the
witness that counts.

## Where the password is kept

The chip's password is 32 random bytes, split in two halves. Either half alone is random noise:
the chip needs both. The local agent keeps one beside the wrapped key, in its own account
(`keys/NAME.half`). The broker keeps the other, one of two ways per key.

You choose which when you confirm a new key. Under "Other half of its password" the page
offers **Only my passkeys**, chosen as it opens, and **Approval service**, with a warning
under each choice. The choice is in the text the passkey signs, and the audit log records it.
A key made by an older local agent, whose password is not split yet, starts with the signer and
gets no choice.

**With the signer.** The signer stores its half and releases it when it has verified your
approval. The page in your browser only carries your signature and never sees a password. The
page warns that this is less secure: anyone who takes over the Mac with admin rights can use the
key without you. You can still hand the key over later ("Keep Only with My Passkeys"
on its card).

**Only with your passkeys.** A passkey made with a current SecondKey can derive a secret that
nothing else can (the WebAuthn PRF extension). The page turns that secret into a key pair, one
for each SSH key. When you confirm a new key this way, or hand one over later, your passkey
derives its key pair for that SSH key in the same tap, and the signer locks its half to the
public half and drops its own copy. A passkey that cannot derive a secret confirms nothing: the
page says so, and you choose the signer or confirm with another passkey. The page warns that a
lost passkey means making all such keys again; with only one passkey, it says to add a second
and let it hold a copy. From then on:

- To approve an unlock, your browser opens the copy locked to your passkey and locks it again for
  the local agent's one-time key. The signer carries both boxes and can open neither. The page
  locks only to the one-time key named in what the passkey signs; it refuses otherwise.
- The local agent, not the page, makes the copies for your passkeys. At each unlock it locks its
  new broker half to every passkey that holds the key.
- Another passkey gets a copy by asking on the key's card ("Let This Passkey Hold a Copy", one
  tap). The local agent locks a copy to it at the key's next unlock, approved with a passkey that
  has one. A passkey that holds the only copy cannot be removed.
- The passkey is asked for its secret only when it is needed: to confirm a key for the
  passkeys or hand one over, to ask for a copy, and to approve an unlock of a key kept with passkeys. Never at sign-in.
- To start an unlock from the page, the browser has to know where the agent wants the password.
  The agent announces a fresh one-time key whenever it is running. After the Mac restarts, an
  unlock started before the restart no longer fits, and you approve again.

**Why two halves.** Whatever leaks through the broker, its front end or the page is half a
password. To use it, someone also needs the local agent's half, which is in another account on
the Mac, and the chip. And the halves change at every unlock, so a broker half that leaked is
worth nothing after the next one, with nothing to change on any server.

**What root, or the local agent's own account, still gets.** The same as before the split. The
agent's half is in the same folder as the wrapped key. During an unlock the whole password is in
the agent's memory. So code that runs as root, or as `_secondkey`, can keep the password after
one real approval and use the key on this Mac until it is rotated. That is the accepted risk
described below.

What handing over buys: someone who reads the signer's files, or steals the Mac, gets copies they
cannot open. A signer that has been taken over cannot release anything by adding a passkey of
its own.

What it costs: the page in your browser handles the broker's half for a moment at each unlock,
and the front end serves that page. A page that was tampered with could copy that half, which is
useless without the agent's half. There is no way back in: if every passkey that holds a key's
copy is lost, the key has to be replaced on its servers.

Which passkeys can do it: one created with a SecondKey that asks for the ability. A passkey
created earlier cannot be given the ability; add a new one.

What was tried, on 2026-12-20, on the owner's devices (macOS 27.2.1 with Safari 27.2, an iPhone
17 Pro, a passkey made on the iPhone and kept in iCloud Keychain): a throwaway key was
confirmed in Safari on the Mac with **Only my passkeys**; an unlock of it was then approved with
that passkey in Safari on the iPhone, and another in Safari on the Mac. All three worked, and the
Mac opened its own site by its Tailscale name. So that passkey gave the same secret on both
devices.

Not tested: a passkey that lives only on the phone, used in Safari on the Mac through the QR
code Safari shows for a passkey on another device; and password managers other than iCloud
Keychain. There are reports on Apple's developer forums that a passkey's secret came out
differently on another device, or over that QR code way, on some system versions. They were not
checked here. If it happens, an approval on the other device fails: the page says the passkey
"does not hold the password of this key", or the browser cannot open the copy and the page shows
its error. The key is not lost: it still unlocks where it
was confirmed, in the same browser on the same device, and with Face ID in the iPhone app once
that phone is allowed. To approve it elsewhere, replace the key (Rotate on its page) and confirm
the new one on the device you will use.

### Keys from before the split

An older SecondKey kept a key's whole password: with the signer, or locked to a passkey with one
fixed input for every key. Both still unlock after an upgrade. At that unlock the local agent
finds it has no half, so it splits the password, keeps its half, and gives the broker the other:

- A key the signer kept whole: approve one unlock as usual. The signer then holds only a half.
- A key handed to a passkey the older way: approve one unlock with that passkey. This once the
  page handles the whole password, as before. In the same tap the passkey derives its new key for
  this SSH key, and the agent locks its new half to it. The old copy is gone afterwards.

Until that unlock the card says "The approval service still holds this key's whole password". Nothing
changes on the servers.

## Unlocking for some servers only

An unlock can cover all of a key's servers or a chosen few. The Mac can ask for few
(`secondkey unlock fleet --hosts web1,web2`), the approver can untick servers when approving, on
the approval pages or in the iPhone app, and an unlock started from the page has the same
choice. What is granted is what the passkey or Face ID signed: the text names the servers, and
the Mac takes them from there, never from the broker, and refuses any it did not ask for. Touch
ID on a Mac approves all the servers asked: its window has no list to untick.

The local agent then signs a login only if it is to one of those servers, and it does not take
`ssh`'s word for which server that is. During the SSH key exchange the server signs the session
with its host key. `ssh` passes that signature to the agent; the agent checks it against the host
keys it has seen for itself, and checks that the login it is asked to sign is for that same
session. So a login to one server cannot be passed off as a login to another. This needs OpenSSH
8.9 or later on the Mac. Without it, an unlock for some servers signs nothing.

## Different users on different servers

A key can log in as one user on some servers and as another on others: `root` on the web
servers and `ubuntu` on the proxy. In the policy file such a server is written with its user,
as ssh writes it; the key's `users` are for the servers that name none:

```toml
[[key]]
name    = "fleet"
hosts   = "web1,web2,ubuntu@proxy"           # proxy as ubuntu
users   = ["root"]                           # the others as root
```

`sudo secondkey admin key add fleet --servers "web1=10.0.1.1 ubuntu@proxy=10.0.1.3"` writes
the same, and so does **Add servers** in the app when servers with different users get one
key. The proposal still gives servers with different users different keys, because they are
often different kinds of machine; type the same key name to join them.

- **The approval says it for each server.** The request on the phone shows the user beside
  each server, and the passkey signs exactly that list. A key with the same users everywhere
  is signed as it always was.
- **The Mac keeps to it.** The local agent signs a login to `proxy` only as `ubuntu`, and to
  `web1` only as `root`. As with an unlock for some servers, it works out for itself which
  server a login is for (below), so this too needs OpenSSH 8.9 or later; a login whose server
  it cannot tell is not signed at all.
- **The key is put on each server for that server's users only**, and checked for them only.
- **Not prevented:** the servers know nothing of this. It is one key, in `root`'s
  `authorized_keys` on one server and in `ubuntu`'s on another. If somebody adds its line to
  another account on a server by hand, only the Mac's refusal to sign stands in the way.

To change who a key logs in as, `secondkey key users NAME root,deploy` (below) changes its
`users` line; a server written `user@server` keeps its own user, which is changed in the policy
file by hand. Then put the key on its servers again. The old account's line is not taken off by
itself: `secondkey key uninstall` before the change, or remove the line by hand. The key cannot
log in with it, because every unlock names its users and the Mac signs no other login.

**The agent remembers each server's host key.** It learns which host key belongs to which
server by connecting to the address the broker gives, and writes down what it sees the first
time (`hosts.json` in its home). After that a host key it knows under one name never counts for
another, whatever addresses the broker gives. Without this, a broker that gave `staging` the
address of `prod` could turn an unlock for `staging` into one that works on `prod`. The price:
when a server is rebuilt and gets a new host key, the agent refuses it until you run `sudo
secondkey trust host NAME`, much as `ssh` refuses it until you fix `known_hosts`.

**Users.** An unlock is for the users the key is declared for, and the passkey signs them. The
agent refuses a login as anyone else, also where a server would accept the key for another
account because of an older or hand-made `authorized_keys` line.

## Git hosts: GitHub and GitLab

A key can be for git instead of for logins: pushing to and pulling from GitHub, GitLab, or a git
host of your own. Such a key is an enclave key like any other, whose one user is `git`:

```
secondkey git add github          # or gitlab, or git.example.com[:PORT]; --key NAME to name it
```

That makes a key `github` for `github.com` as `git`, unlocked for at most eight hours at a time,
in the same steps as `secondkey import`: the policy (with `sudo`), the key made by the local
agent and confirmed with your passkey, and then the one step that differs. Nobody logs in to GitHub
to put a key there, so SecondKey puts the public key on the clipboard, opens GitHub's page for a
new SSH key, and waits while you paste it. It checks that GitHub accepts the key with the same
question it asks servers, which needs no unlock. `secondkey import` offers the `Host github.com`
entries of your ssh config as git hosts too, each with a key of its own, and renames your entry
`github.com-old`, which stays your old way in.

The menu bar app does the same with **+ Add**, **GitHub or GitLab…**: one administrator dialog, the
phone, then the site's page opens with the key on the clipboard.

From then on `git` to `github.com` goes through SecondKey, for every program, yours too:
SecondKey's `ssh_config` names `github.com` and comes first.

**It asks when it is used, as 1Password does.** When `git` (through `ssh`) needs the key and
it is locked for that program, the local agent does not refuse. It asks for an unlock itself,
and holds the login while you answer: the Touch ID window opens at the Mac, or the phone hears
of it. Approve, and `git` goes on. The unlock is for the **app** the program runs in (T3 Code,
Terminal, an editor): every program it started can push and pull, until the time is up (the key's `default_ttl` if it has one, else its `max_ttl`, eight
hours from `git add`; seven days for a key that stays unlocked until you lock it, below; you can
choose less), until the app quits, or until you lock it. A program that runs in no app gets an unlock for itself alone.

- **One request at a time** for each key and app: ten fetches while you decide make one request.
- **After you deny, that app is not asked about again for ten minutes.** Its `git` fails with a
  message that says so; `secondkey unlock github` asks at once.
- **`git` waits at most two minutes.** The request goes on waiting: approve it later and the next
  `git` works. A git host may give up on a login sooner, then `git` simply fails once.
- **The request's reason is the Mac's own words**, fixed: "git needed this key while it was
  locked". No agent wrote it, so it says nothing of which repository or why. An agent that asks
  first with `request_access` gives its own reason, and its unlock is for that agent alone.
- **Only for keys of git hosts**, and only for a login as `git`. A server key still asks the
  explicit way.

**Not protected:** one approval lets every program of that app push, as 1Password's does. In T3
Code that is every agent in every thread. The approval page says so ("Only programs started by
the app T3 Code can use the key"), and the unlock ends when the app quits or you lock it.

- **The approval says it in words.** "Can push to and pull from every repository your account
  on github.com can reach, force-pushes and deleted branches included. SecondKey cannot limit it
  to one repository." The words come from the signed users, `git` and nobody else; nothing new
  is signed.
- **GitHub's and GitLab's host keys come with the program.** The local agent counts a host key
  for `github.com`, `ssh.github.com:443`, `gitlab.com` and `altssh.gitlab.com:443` only if it is
  one the site publishes, the first time too. A host of your own is remembered the first time
  it is seen, as servers are. As for any server, the agent signs a login only within a session
  the host itself signed.
- **The key's card on the Mac says which account it is**, once it has been unlocked: the local
  agent logs in once, as `ssh -T git@github.com` does, and keeps the name the host greets it
  with ("on github.com it is the account octocat"). It is the host's word, shown, not relied on.
- **Connect** in the menu bar app is not offered for a git host: there is nothing to log in to.
- **`key uninstall` and `key delete`** cannot take the key off GitHub. They say where to do it
  yourself, with the key's fingerprint, and whether GitHub still accepts it.

**Not protected, in plain words:**

- **Which repository, and push or pull.** The local agent signs only the login. The repository
  and whether it is a push travel after the login, encrypted between `ssh` and GitHub, and the
  agent never sees them. One unlock covers every repository the account can reach. A deploy key
  (one repository, read-only or with write access) is GitHub's way to narrow that; SecondKey
  does not set them up yet.
- **No record of use.** GitHub and GitLab keep no log of the key's use that SecondKey can read,
  so a use of the key that no unlock accounts for is not noticed ("Noticing a login no unlock
  accounts for" is for servers only). The Servers page says so. The key cannot leave the Mac; using it outside an
  unlock needs root there.
- **Your old key.** While the key you had before (in 1Password, or a file in `~/.ssh`) is still
  on your GitHub account, a program that can reach it can push without SecondKey. Take it off
  your account once the new key works. `secondkey git add` says so when it is done.
- **One key per account and site.** GitHub refuses a key that another account has, and two
  names for `github.com` show the same host keys, which name neither. A second GitHub account
  on the same Mac is not supported yet.

## AWS: the aws command

A key can be for an AWS account instead of for servers. It keeps an access key of an IAM user,
and the `aws` command gets credentials only while the key is unlocked:

```
secondkey aws add            # or: secondkey aws add NAME --region eu-central-1 --role ROLE-ARN
```

It asks for the access key (the id, then the secret, which is not shown; or both as two lines on
standard input, never as arguments) and then does the usual steps. It asks AWS which account and
user the access key is, so nobody types the account number. The policy (with `sudo`) gets a key
whose one user is `aws` and whose one "server" is the account, named `aws-123456789012`. The
local agent makes the key and you confirm it with your passkey. Then the local agent stores the
access key, and the command prints the lines for `~/.aws/config`:

```
[profile aws]
credential_process = /Library/SecondKey/bin/secondkey aws credentials aws
region = eu-central-1
```

From then on `aws --profile aws ...` asks SecondKey each time it needs credentials. Terraform
and the AWS SDKs read the same profile. As with a key for git, a locked key asks for an unlock
by itself, for the app the command runs in, and `aws` waits up to two minutes for your approval.
An AI agent asks first, with `request_access`, and gives its reason.

**How the access key is kept.** With each key the local agent now makes a second key in the
chip, under the same password, which never signs: it only agrees on a shared secret. The access
key is encrypted to that key's public half (`keys/NAME.sealed`). So it opens only on this Mac,
and only while the key is unlocked, when the local agent holds the password. The broker holds
its half of the password and nothing else: it never sees the access key, encrypted or not.

**What an unlock does.** The local agent opens the access key, asks AWS's Security Token
Service for credentials that end by themselves (`GetSessionToken`, or `AssumeRole` when the key
was added with `--role`), and forgets the access key again. Only those credentials reach the
program. They are asked for to the end of the unlock, and the same ones are handed out again
during that unlock, so AWS is asked once. The address it asks is built by the local agent from
the region in its own record, and a redirect is not followed.

**What the approval says, and what the Mac checks.** The request on the phone, and the Touch
ID window, say "AWS credentials for account 123456789012". Those words come from the signed
text: the user `aws` and a server named as an AWS account. The local agent hands out
credentials only under an approval whose signed text names the account that AWS itself said the
access key belongs to, when it was added. An approval shown as a login to servers gives no AWS
credentials, and one shown as an AWS account signs no login. An access key for another account
than the key is declared for is not stored.

- **In the app**, **Add** then **AWS Account…** does the same steps: you type the access key,
  the local agent asks AWS which account it is for, the administrator dialog puts the key in
  the policy, the local agent makes the key and stores the access key, and your passkey confirms
  the key. The access key goes from the app to the local agent's socket and nowhere else; the
  app clears it as soon as it is stored. The key's page has **Replace…**, for another access
  key of the same account, and **Forget**.
- **`secondkey aws profile NAME`** prints the lines for `~/.aws/config` again, and the key's
  page in the app copies them.
- **`secondkey aws remove NAME`** forgets the access key and leaves the key. `key delete` and
  `key rotate` forget it too: it opened only with the old key's password. All three, and storing
  another access key over it, take an administrator, since it cannot be read back. Storing the same
  access key again with another role or region does not.
- **With a role**, the role must be in the account the key is for. The credentials are the
  role's, for at most an hour at a time.
- **Without a role**, AWS does not let these credentials call IAM (AWS's own rule for
  `GetSessionToken` without MFA). Terraform that manages IAM needs `--role`.

**Not protected, in plain words:**

- **The credentials can be copied, and a copy outlasts a lock.** A login to a server is signed
  inside the local agent and nothing leaves it. Here the program is handed credentials, as the
  `aws` command needs them. The program, and an AI agent that runs it, can read them and send
  them anywhere. A copy works until it ends by itself: at the end of the unlock, and never
  sooner than 15 minutes after it was made, which is the shortest AWS allows. Locking the key
  stops new credentials. It does not end the ones already handed out.
- **Everything the access key may do.** One unlock covers the whole account as far as that IAM
  user, or the role, is allowed. SecondKey does not narrow it to a service or to reading. Give
  the user or the role only what the work needs.
- **The access key is whole in the local agent** for the moment between the chip opening it
  and AWS answering. Malware with root on the Mac could take it then, as it could take a key's
  password.
- **The access key was somewhere before.** Whatever copied it from `~/.aws/credentials`
  earlier still has it, and it still works at AWS. Make a new access key for SecondKey, and
  delete the old one in the IAM console. `secondkey aws add` says so when it is done.
- **No record of use.** SecondKey does not read AWS's own log (CloudTrail), so a use of the
  access key that no unlock accounts for is not noticed. The broker's audit log has an entry
  each time the Mac says it gave credentials, which is that Mac's own account.
- **One account per key, and only the ordinary AWS regions.** China and GovCloud have other
  addresses and are not handled. Sign-ins through IAM Identity Center are not handled either.

## Azure: the az command

A key can be for an Azure tenant instead of for servers. It keeps your sign-in to Microsoft, and
the `az` command gets tokens only while the key is unlocked:

```
secondkey azure add          # or: secondkey azure add NAME --tenant contoso.onmicrosoft.com
```

It opens Microsoft's sign-in page in your browser, and prints the link in case the browser does
not open. You sign in there as you do for `az login`. SecondKey signs in as the Azure CLI, the
app every tenant already knows, so nothing is registered in the tenant and nobody there has to
set anything up. Microsoft then says who signed in and in which tenant, so nobody types the
tenant's id. `--tenant` names a tenant you are a guest in, by its id or one of its domains;
without it you sign in to your own.

Then the usual steps. The policy (with `sudo`) gets a key whose one user is `azure` and whose one
"server" is the tenant, named `azure-` and the tenant's id. The local agent makes the key and you
confirm it with your passkey. Then the local agent stores the sign-in. The key is called `azure`
unless you name it, and is unlocked for at most an hour at a time.

`az` is then run through SecondKey:

```
secondkey az account list                  # in place of: az account list
secondkey azure run -- terraform plan      # any other command that uses az or Azure's libraries
```

**Why not plain `az`.** The `aws` command has a setting that names a program to ask for
credentials. `az` has none. What it does have: where Azure itself runs a program, `az` asks an
address on its own machine for each token. `secondkey az` stands in for that address. It listens
on this Mac, on a port only this Mac reaches, for as long as the command runs and no longer. It
answers only a request that carries the secret of that run, and only a program that the command
started, or one such a program started: the kernel is asked who holds the connection. The
secret alone would not do, since your other programs can read the environment it is passed in.
A program left running in the background by the one that started it is not answered. Each
token `az` asks for comes from the local agent.

`az` gets a folder of its own for each key, `~/.secondkey/azure/NAME`, apart from `~/.azure`. So
the sign-in `az` may still have of its own is not used and not touched, and plain `az` goes on
working as it did, without SecondKey. `az` writes your subscriptions and its settings there; in
a trial it wrote no token it was handed. The first time, `secondkey az` has `az` list your
subscriptions into that folder, which asks for a token like any other command. `az account set`
and the rest work there as usual. `az` shows the account as a managed identity, because that is
how it asked; the tokens are yours, and Azure's own logs name you.

With several keys for Azure, name one: `secondkey azure run NAME -- az ...`, or set
`SECONDKEY_AZURE_KEY`. As with a key for git or AWS, a locked key asks for an unlock by itself,
for the app the command runs in, and the command waits up to two minutes for your approval. An
AI agent asks first, with `request_access`, and gives its reason.

**How the sign-in is kept.** As an AWS access key is: encrypted to the key's second key in the
chip (`keys/NAME.sealed`), which has the same password and only ever agrees on a shared secret.
So it opens only on this Mac, and only while the key is unlocked. The broker holds its half of
the password and nothing else: it never sees the sign-in, encrypted or not. Between signing in
and storing, the sign-in is in the local agent's memory and nowhere else. The browser comes back
to the command with a code, and the code is worth nothing without a secret the local agent made
for that sign-in and keeps to itself.

**What an unlock does.** For each kind of thing `az` asks about (Azure's management API,
Microsoft Graph, a key vault, storage), the local agent opens the sign-in, trades it at Microsoft
for a token for that one thing, and forgets the sign-in again. Only the token reaches the
program. The same token is handed out again during that unlock while it has more than five
minutes to go. With each token Microsoft gives a newer sign-in, and the local agent keeps that
one in place of the old: that is what lets a sign-in last while it is used. The address it asks
is `login.microsoftonline.com`, built by the local agent with the tenant from its own record,
and a redirect is not followed.

**What the approval says, and what the Mac checks.** The request on the approval pages says
"Azure tokens for tenant" and the tenant's id. Those words come from the signed text: the user
`azure` and a server named as an Azure tenant. The local agent hands out tokens only under an
approval whose signed text names the tenant that Microsoft itself said the sign-in is in. And
each time Microsoft answers, it names the person and the tenant again: if they are not the ones
this Mac wrote down at the sign-in, nothing is handed out. An approval shown as a login to
servers, or as an AWS account, gives no Azure token, and one shown as an Azure tenant signs no
login. A sign-in in another tenant than the key is declared for is not stored. The iPhone app
shows such a request as an ordinary server named `azure-` and the id, as the user `azure`, until
its next build; what it signs is the same.

- **In the app**, **Add** then **Azure Sign-In…** does the same steps: the browser opens for
  the sign-in, the administrator dialog puts the key in the policy, the local agent makes the
  key and stores the sign-in, and your passkey confirms the key. The app runs the installed
  `secondkey azure signin` for the browser step and is told only whose sign-in it is: the
  sign-in itself never reaches the app. The key's page, under **Cloud**, has **Sign In Again…**
  and **Forget**, and copies the `secondkey az` line.
- **`secondkey azure signin NAME`** signs in again for a key that is there, when Microsoft no
  longer takes the sign-in that is kept. The same person signing in again needs nobody else.
- **`secondkey azure remove NAME`** forgets the sign-in and leaves the key. `key delete` and
  `key rotate` forget it too: it opened only with the old key's password. All three, and storing
  another person's sign-in over it, take an administrator.

**Not protected, in plain words:**

- **A token can be copied, and a copy works for about an hour.** The program is handed tokens,
  as `az` needs them. The program, and an AI agent that runs it, can read them and send them
  anywhere. Microsoft sets how long a token works, about an hour from when it was made, and it
  cannot be made shorter. So a copy outlasts a short unlock, and a lock: locking the key stops
  new tokens and does not end the ones already handed out.
- **Everything you may do with `az`.** One unlock covers the whole tenant as far as you are
  allowed: every subscription, and Microsoft Graph and whatever else `az` can ask a token for.
  SecondKey does not narrow it to a subscription, a service or to reading. If that is too much,
  sign in as an account that may do less.
- **The sign-in is whole in the local agent** for the moment between the chip opening it and
  Microsoft answering, at each use, and in its memory for up to half an hour between signing in
  and storing. Malware with root on the Mac could take it then, as it could take a key's
  password.
- **Microsoft can end the sign-in.** The tenant's rules may ask for a new one after a time, a
  changed password ends it, and so does not using it for about 90 days. The command then says
  to sign in again: `secondkey azure signin NAME`. The tenant's rules may also refuse a sign-in
  as the Azure CLI, or from this Mac; then this does not work there.
- **The sign-in `az` had before still works.** `az` keeps its own in your account, where any
  program of yours can use it without SecondKey. Sign `az` out: `az logout`. `secondkey azure
  add` says so when it is done.
- **No record of use.** SecondKey does not read Azure's own logs, so a use of the sign-in that
  no unlock accounts for is not noticed. The broker's audit log has an entry each time the Mac
  says it gave a token, which is that Mac's own account.
- **One tenant per key, and only the ordinary Azure.** Azure in China and for the US Government
  have other addresses and are not handled. A service principal (an app's own secret or
  certificate) is not handled either: this keeps a person's sign-in.
- **Not tried against Microsoft itself yet.** The steps were tried against a stand-in for
  Microsoft's sign-in, and `az` against a stand-in for the address it asks. A real tenant may
  show what those did not.

## DigitalOcean: the doctl command

A key can be for a DigitalOcean team instead of for servers. It keeps an API token, and no
program is ever given that token:

```
secondkey digitalocean add          # or: secondkey digitalocean add NAME
```

It asks for the token, unseen, or reads it as one line from standard input; never from the
arguments, which other programs see. The local agent asks DigitalOcean whose the token is, so
nobody types the team's id. The token needs the scope `account:read` for that question. A
token made with only the scopes the work needs is the better one to give: SecondKey does not
narrow what a token may do.

Then the usual steps. The policy (with `sudo`) gets a key whose one user is `digitalocean` and
whose one "server" is the team, named `digitalocean-` and the team's id. The local agent makes
the key and you confirm it with your passkey. Then the local agent stores the token. The key is
called `digitalocean` unless you name it, and is unlocked for at most an hour at a time.

`doctl` is then run through SecondKey:

```
secondkey doctl compute droplet list             # in place of: doctl compute droplet list
secondkey digitalocean run -- terraform plan     # any other command that calls DigitalOcean's API
```

**Why the program gets no token.** AWS and Microsoft trade what is kept for credentials that
end by themselves, and those are what a program is handed. DigitalOcean has no such trade: an
API token works until it is deleted. So the token stays in the local agent, and the local agent
makes each call itself. `secondkey doctl` gives the command an address on this Mac in place of
DigitalOcean's (`DIGITALOCEAN_API_URL`), and the secret of that run where the command looks for
a token (`DIGITALOCEAN_ACCESS_TOKEN`, and `DIGITALOCEAN_TOKEN` for Terraform). It listens on
this Mac, on a port only this Mac reaches, for as long as the command runs and no longer, and
passes on only a call that carries that secret and comes from a program the command started,
as for `az` above. The local agent adds the real token and sends
the call to `api.digitalocean.com`, an address it builds itself: the command names only the
path, which must be under `/v2/`, and a redirect is not followed. The answer goes back to the
command as DigitalOcean gave it.

So a lock ends the use at once: there is no token out there to go on working, and nothing a
program could have copied. A call that is on its way when the key locks is cut off and its
answer is not handed out; DigitalOcean may already have done what it asked. `doctl`'s own settings are not touched, and plain `doctl` goes on
working as it did, without SecondKey, with whatever token it has of its own.

With several keys for DigitalOcean, name one: `secondkey digitalocean run NAME -- doctl ...`, or
set `SECONDKEY_DIGITALOCEAN_KEY`. As with a key for git, AWS or Azure, a locked key asks for an
unlock by itself, for the app the command runs in, and the command waits up to two minutes for
your approval. An AI agent asks first, with `request_access`, and gives its reason.

**How the token is kept.** As an AWS access key is: encrypted to the key's second key in the
chip (`keys/NAME.sealed`), which has the same password and only ever agrees on a shared secret.
So it opens only on this Mac, and only while the key is unlocked. The broker holds its half of
the password and nothing else: it never sees the token, encrypted or not. At the first call
under an unlock the local agent opens the token and keeps it in memory, beside the key's
password, until the key locks.

**What the approval says, and what the Mac checks.** The request on the approval pages says
"DigitalOcean API for team" and the team's id, and that the program gets no token. Those words
come from the signed text: the user `digitalocean` and a server named as a DigitalOcean team.
The local agent makes calls only under an approval whose signed text names the team that
DigitalOcean itself said the token is for. An approval shown as a login to servers, as an AWS
account or as an Azure tenant makes no call, and one shown as a DigitalOcean team signs no
login. A token for another team than the key is declared for is not stored. The iPhone app
shows such a request as an ordinary server named `digitalocean-` and the id, as the user
`digitalocean`, until its next build; what it signs is the same.

- **In the app**, **Add** then **DigitalOcean Token…** does the same steps: you type the token,
  the local agent says whose it is, the administrator dialog puts the key in the policy, the
  local agent makes the key and stores the token, and your passkey confirms the key. The token
  goes only to the local agent's socket and is cleared once stored. The key's page, under
  **Cloud**, has **Replace…** and **Forget**, and copies the `secondkey doctl` line.
- **`secondkey digitalocean add NAME`** over a key that is there stores another token of the
  same team in place of the one kept.
- **`secondkey digitalocean remove NAME`** forgets the token and leaves the key. `key delete`
  and `key rotate` forget it too: it opened only with the old key's password. All three, and
  storing another token over the one kept, take an administrator. The token still works at
  DigitalOcean until you delete it there.

**Not protected, in plain words:**

- **An answer can hold a secret of its own.** The program gets no token, but it gets what
  DigitalOcean answers. Some answers are secrets: a cluster's kubeconfig, a registry's login, a
  database's password. Those are the program's from then on, and an AI agent that runs it can
  read them and send them anywhere. They work after you lock the key, until you change them at
  DigitalOcean.
- **Everything the token may do.** One unlock covers the whole team as far as the token is
  allowed. SecondKey does not narrow it to a project, a service or to reading. If that is too
  much, make a token with fewer scopes in the control panel and give that one; it needs
  `account:read`.
- **The token was somewhere before.** `doctl` keeps its own in your account, and it may be in
  your shell's files or a password manager's export. While it is there, any program can use
  DigitalOcean without SecondKey. Better than cleaning up: make a new token, add that one, and
  delete the old one in the control panel. `secondkey digitalocean add` says so when it is done.
- **The token is whole in the local agent** for as long as the key is unlocked, once a call was
  made, and where you type it until it is stored. Malware with root on the Mac could take it
  then, as it could take a key's password.
- **Calls are not recorded one by one.** The local agent tells the broker that the key is in
  use at the first call under an unlock, and then at most once a minute while calls go on. The
  audit log says that the key was used and for which team, not which calls were made. SecondKey
  does not read DigitalOcean's own record either, so a use of the token that no unlock accounts
  for is not noticed.
- **Only the API under `/v2/`.** Spaces has access keys of its own, which are not API tokens
  and are not kept here. What a command does elsewhere with something it fetched (`kubectl`
  with a kubeconfig, `docker` with a registry login) does not go through SecondKey.
  A kubeconfig that `doctl` saved has `kubectl` call `doctl` again for its login, and that
  `doctl` is not under SecondKey: run it as `secondkey digitalocean run -- kubectl get pods`.
  Not tried.
- **One call at a time carries so much.** A call may send up to 4 MB and an answer may be up to
  8 MB. A longer answer is refused; ask for fewer at a time.
- **One team per key.**
- **Not tried against DigitalOcean itself yet.** The steps were tried against a stand-in for
  DigitalOcean's API. The real `doctl` (2.20.0) was run under `secondkey doctl` against that
  stand-in (`SK_REAL_DOCTL=/path/to/doctl test/e2e/enclave.sh`): it listed droplets through
  the local agent and wrote the token nowhere. Terraform has not been tried.

Databricks is planned the same way and is not built.

## Signing files

A key can sign files instead of logging in to servers: a release, a manifest, anything whose
reader should know it came from you. The signature is the one `ssh-keygen -Y sign` makes, so it
is checked anywhere with `ssh-keygen -Y verify` and no SecondKey.

```
secondkey sign add release --as secondkey-release
```

`--as` is the namespace: what the signatures are for, as `ssh-keygen`'s `-n`. A signature made
for one namespace does not check for another. The steps are the usual ones. The policy (with
`sudo`) gets a key whose one user is `sign` and whose one "server" is the namespace, named
`sign-secondkey-release`. The local agent makes the key and you confirm it with your passkey. The
command then prints the line for whoever checks the signatures, which
`secondkey sign signers release` prints again:

```
secondkey-release namespaces="secondkey-release" ecdsa-sha2-nistp256 AAAA...
```

To sign:

```
secondkey sign file release SecondKey-1.0.0.pkg     # writes SecondKey-1.0.0.pkg.sig
```

A locked key asks for an unlock first, for five minutes unless `--for` or the key's usual time
says otherwise, and the command waits for the approval: your passkey, or Touch ID on the Mac.
The request says **Sign files as secondkey-release**. While the key is unlocked, more files are
signed without asking again. `secondkey lock release` locks it sooner. A script or an AI agent
has no terminal and must say why, with `--reason`.

**In the app**, **Add** then **Signing Key…** does the same steps: a name, what it
signs as, the administrator dialog for the policy, and your passkey to confirm the key. The
key's page shows the line for a signers file with a button to copy it, and **Sign Files…**,
which asks for the files and opens a terminal window on `secondkey sign file`; the unlock is
for that one command and ends with it. The app signs nothing itself and is given no secret.

And to check, with that line in a file called `signers`:

```
ssh-keygen -Y verify -f signers -I secondkey-release -n secondkey-release -s FILE.sig < FILE
```

How it is held together:

- The key is marked only by what an approval already signs: the user `sign` and servers named
  `sign-<namespace>`. Nothing else says what kind of key it is, so the broker cannot turn a key
  for servers into one that signs, or the other way round, without a passkey seeing it.
- The local agent reads what it is asked to sign. Under an unlock of such a key it signs only
  what OpenSSH has a key sign for a file, and only for a namespace the approval names. It signs
  no login. Under an unlock for servers or for a cloud account it signs no file.
- The key is not offered to `ssh`, is written into no `ssh_config` and is on no server. That is
  also why `ssh-keygen -Y sign` cannot use it directly: `ssh-keygen` signs through an agent only
  with a key the agent lists, and a listed key is offered to every server `ssh` logs in to.
  `secondkey sign file` asks the local agent for the same signature and writes the same file.
- Each signature is reported to the broker for the audit log, with the namespace.

What it does not do, which the pages, the app and the command say as well:

- **It does not choose what is signed.** The approval is for a time, not for a file. While the
  key is unlocked, the program it is unlocked for can sign any file in that namespace, and the
  approver is not shown the files. The Mac sees only a file's hash, so the audit log says that
  a file was signed and not which. Unlock it for minutes, and lock it when the signing is done.
- **A signature cannot be taken back.** Locking stops new ones. One that was made stays good
  for as long as the key's line is in somebody's signers file.
- **The key cannot be copied or backed up.** It works only in this Mac's chip. If the Mac is
  lost, so is the key. Whoever checks the signatures should accept a second key as well, kept
  somewhere else, for anything that must outlive this Mac.
- **git's commit signing is not set up by this.** git signs through `ssh-keygen`, which cannot
  reach a key the agent does not list.

SecondKey's own releases are signed this way: see Releases below.

## Which programs may use an unlocked key

Every program of yours can reach the agent's socket. So, before this, one approval let them all
use the key until it locked. Now an unlock is for one program and what it starts, and the
approval page says which:

| Scope | Who may use the key | When it locks early |
|---|---|---|
| `session` (the default) | The program that asked and everything it starts. In a Terminal tab: the tab's shell, so everything typed there, Claude Code included. In an app such as T3 Code or Claude: the agent the app started for that one thread, with the commands it runs | When that program quits |
| `app` | Everything the app started: every tab, every thread | When the app quits |
| `any` | Every program of the accounts in `allow_users`, as before | Never early |

`secondkey unlock fleet --scope app` asks for another scope. `secondkey ssh` and the MCP tools
ask for the session. `secondkey ssh --scope process` asks for less: that one command alone, which
then becomes `ssh`, so the unlock is for the one connection and ends with it. The app's Connect
uses it. To the approver it reads as a session. The menu bar app's **Unlock…** asks for any program, because the person unlocks
there to use the key from somewhere the app did not start, and its sheet says so. Its times end at a day, or at the
key's longest unlock when that is shorter; a key that stays unlocked until it is locked has **Until locked, up to
7 days** as the last choice, never picked already. An unlock the approver starts from
the phone is for any program too: no program asked for it.

How the agent tells. When a program connects to the socket, the system tells the agent its
process id. The agent reads that process's parents. For a session, it walks up from the program
that asked while the parent runs as the same account and is not an app. An app is a program
in an `.app`'s `Contents/MacOS` that the system started (its outermost process is a child of
`launchd`); Homebrew's `python3`, which runs from inside a `Python.app`, is a tool. It stops below Terminal's root-owned `login`, below an app, and below
`launchd`. That process is the **anchor**, known by its id and its start time together. Later,
the agent signs a login only if the `ssh` asking for it has the anchor among its parents. Once
a second the agent checks the anchor still runs; when it is gone, the key locks and the grant is
given back.

What holds. A process cannot choose its parent. One whose parent quits goes to `launchd`, never
to another program. So a program started anywhere else (another Terminal tab, another agent in
the same app, a login item, a script that left its parent) cannot use the key. An id the system
gives out again later does not count, because the start time differs.

What does not:

- **Everything inside the session can use the key.** That includes whatever the agent runs, such
  as a package's install script. The scope keeps out the rest of the Mac, not the agent's own
  commands.
- **A program running as you can drive an app.** In `app` scope it can open a new Terminal tab
  and type in it. In `session` scope it cannot reach the tab's own shell that way. It could if
  it can put code into the agent's process, which macOS makes hard for an ordinary program.
- **Names are what a program calls itself.** The page shows the anchor's name and id, such as
  "claude (process 4121) in T3 Code". Any program can be called `claude`. The agent goes by the
  process, not the name. The name is the program file's; a file named after its version (Claude
  Code runs from `claude/versions/2.1.330`) is named by its folder. A long name is cut at 80 bytes
  and characters that do not show are taken out of it, so the process id and the app always
  follow it. The approval shows the name
  as it was when the program asked. The Mac's own lists show it as it is now, so a `secondkey
  ssh` that has become `ssh` reads as ssh there.
- **Several unlocks of one key are separate.** While a key is unlocked for one program, another
  program that asks gets an unlock of its own, with its own approval, servers and time; a login is
  signed under the unlock of the program it comes from. `secondkey lock NAME`, Lock All, and
  **Lock Now** on the key's card on the phone end every unlock of the key; Lock beside one unlock
  in the app (`secondkey lock` with its id) ends that one. An unlock already held answers a new
  request only if it covers everything the new one would: the same program or one it runs
  under, and the same servers. Denying one program's request does not stop another program
  asking for the same key.
- **In `tmux` or `screen`**, the shells belong to their server, which `launchd` started. The
  session is that server: every window and pane in it.
- Root on the Mac gets past all of it, as before.

## Noticing a login no unlock accounts for

Each time a key is unlocked, the local agent logs in to every server the unlock covers, runs one
fixed command that prints the recent accepted logins from the server's own log, and sends the
lines to the signer. The signer knows when the key was unlocked and for which servers. A login
with the key at any other time, or on a server the unlock did not cover, becomes a card at the top
of the first page and a notification. Logins with other keys are only counted, on the Servers
page: they show which servers still accept a standing key.

The key cannot leave the Mac, so such a login came from the Mac, from something that had kept a
password: in practice, code with root. The remedy is on the card: rotate the key.

Its limits: it is for servers only; GitHub and GitLab have no log to read. The reading happens at the next unlock, not when the login does. It needs a login
user that can read the log (`root`, or a member of `adm` on Debian and Ubuntu). The agent tries
the key's users in turn until one can; each try is a login the server records. Where none can,
the Servers page says so. And the lines travel through the Mac, so code with root there that
also tampers with the local agent can keep them back. A card is evidence; no card is not proof.
`log_command` in the agent's `config.toml` replaces the command for servers that log elsewhere. The
agent reads up to 4 MB of a server's answer; a server that sends more counts as one whose log could
not be read. Of a busy server's log it reports the newest 3000 logins.

## Why the local agent runs under its own account

Run under your everyday account, the agent's files are your files: any program of yours could
read the enrolment key, make its own unlock request, and keep the password after one approval.

Under its own account (`packaging/macos/service.sh`):

- Your programs cannot read the enrolment key, the wrapped keys, or the agent's memory.
- They reach the agent only through its socket, and the agent accepts connections only from the
  accounts named in `allow_users`.
- The agent's programs belong to root, so your account cannot replace them.
- **The chip ties a key to where it was made.** A key made by the service is refused from any
  login session, even by root with the key file and the password, and a key made in a login
  session is refused inside the service. So the agent makes its own keys, and they are usable
  nowhere else. This was measured, not designed; see the
  [spike results](enclave-keys-prototype.md).

Your tools do not change. `ssh`, `scp`, `git` and Ansible talk to the agent's socket, named in the
generated `ssh_config`. `secondkey unlock`, `lock`, `status` and `key` talk to the same socket.
Asking is open to every program of yours on purpose: an unlock still needs your approval.

## What it protects against

| Situation | Outcome |
|---|---|
| The key files are copied off the Mac | Nothing usable: the key works only in this Mac's chip |
| The Mac is stolen | A key kept only with your passkeys: nothing usable. A key whose half the signer keeps, with everything on one Mac: both halves are on it, behind the Mac's login and the separate accounts. Turn on FileVault |
| The front end is taken over | It sees encrypted halves only, and can refuse service or show the Mac a wrong picture of its grants. It cannot unlock a key: the local agent wants a passkey signature it can check. What it sends the Mac is checked before use, so it cannot put settings of its own into your `ssh_config`, name a folder outside the agent's own, swap the key the Mac puts on servers or add a command to its line there, take over a name you already use for another place (`github.com`, or a server of your own ssh config), or pass one known server off as another. For a key kept only with passkeys it can also serve a page that copies the broker's half during a real approval: useless without the local agent's half and the chip, and worthless after the next unlock |
| The signer is taken over | It has its halves, or copies it cannot open. It cannot use root's edits of its own files to reach others: a link it puts in its folder is not followed. Neither does anything without the local agent's half, the wrapped key (another account's file) and the chip. It can add a passkey of its own and "approve" with it, or say you approved when you did not: the local agent refuses both, because the passkey is not on the Mac's list or there is no signature for that request. It can refuse to unlock, hold back a revoke until the unlock's own time is up, and lie on the pages |
| The approval page is tampered with (the front end is taken over, or the address serves another page; see below) | It can turn one real tap into a different action, for example approving an unlock you did not mean to, and it can copy the broker's half and the passkey's secret for that key. **Not prevented**: on a phone, whoever serves the page decides what its code does. An unlock it gets this way is for no longer, no more servers and no other users than the Mac asked for. It cannot add a passkey on its own: that takes a person at the Mac. **But while you are adding one it can put a passkey of its own in place of yours**, and comparing the codes does not show it (see "Adding a passkey through a tampered page" below). It cannot make a whole password: for a key from before the split it can, once, at that key's first unlock after the upgrade |
| A program running as your account changes what the tailnet address serves | **Not prevented.** `setup.sh` publishes the pages with `tailscale serve`, run as your account, and Tailscale lets that account change it. It lets any admin account on the Mac do so, and making a hidden account its "operator" (`tailscale set --operator`) did not take that away (tried on Tailscale 1.104.7, Homebrew). So a misled AI agent, or malware as you, could put its own page on the real address, which your phone trusts. That is a tampered page, as above. What the Mac does see: before it takes a new passkey, while it waits for one and once more at the end, it looks where Tailscale says the address leads, and takes none when that is not its own front end. The full fix, giving the front end a tailnet name of its own, is not built |
| The AI agent is misled while the key is locked | It can send a request, which the approver sees |
| Touch ID is on, and a program running as you asks for an unlock | The window shows the request as the local agent made it, and Touch ID signs exactly that. The program chooses the reason, so a misleading one is shown as written, as on the phone. **Not prevented**: anyone at the Mac with an enrolled finger can approve any key, including one kept only with your passkeys once it has its Touch ID copy, so with Touch ID on, the phone is no longer the only way. The broker still cannot open such a key on its own. The program cannot get the Touch ID keys, cannot show its own Touch ID prompt for it, and cannot turn Touch ID on |
| Another Mac of yours approves with its Touch ID | The Mac that asks unlocks only if that Mac's keys are on its own list, put there as root after you compared the code, and only while a passkey on the list allowed them. **Not prevented**: anyone with a finger enrolled on that Mac can approve any key here; malware with root there can spend a touch of yours on a waiting request; and a broker that was taken over can learn its half of one key from one touch there, which opens nothing by itself |
| An iPhone approves with Face ID in the SecondKey app | The Mac that asks unlocks only if the phone's keys are on its own list, put there as root after you compared the code, and only while a passkey on the list allowed them. It checks every approval against the request it made, so the app, which is closed, and whatever carries its frames can refuse an unlock and cannot cause one. Fewer servers chosen in the app are in the signed text, and the Mac refuses any server it did not ask for. **Not prevented**: anyone whose face opens that phone can approve any key here, as asked; a dishonest build of the app could approve a waiting request you did not mean, or all the servers asked when you chose fewer; nothing proves that the phone's keys are in its chip, so a build that was dishonest at pairing could approve at any time with no face, until you remove the phone; and a broker that was taken over can learn its half of the key the app showed from one Face ID, which opens nothing by itself |
| Someone holds your unlocked iPhone, with the SecondKey app paired | They can read the keys, their servers by name, and the Activity, and lock every key with a tap: no Face ID is asked for either. **Not prevented.** A lock only takes access away: it stops work until you unlock again and gives nobody access, and the audit log says which phone did it. Approving still needs Face ID |
| You walk away from the Mac with Touch ID on and **Approve first on** set to Automatic | **Not prevented, for up to five minutes and 30 seconds:** the app counts you as there until the keyboard and mouse have been idle five minutes or the screen locks, so for a request in that time the phone is notified 30 seconds late. The same holds for another Mac of yours that approves for this one: walking away from either delays the phone. Set **Approve first on** to Phone, on the Mac you leave, when you leave without locking the screen. A wrong word approves nothing; a broker taken over could hold notifications back anyway |
| Malware runs as your account, or the AI agent is misled, and wants to destroy a key | Once a key is confirmed, the local agent deletes or replaces it, or forgets the access key it keeps, only for an administrator (see "Deleting a key takes an administrator"). **Not prevented**: it can take the key's line off a server your own ssh logs in to, as it can change anything else there; it can lock the key; and where the local agent runs from your own home, it can delete the key's files |
| Malware runs as your account and wants lasting access | It cannot read the password, a half or the key, and could not use them outside the service |
| Malware runs as your account, or the AI agent is misled, **while the key is unlocked** | The misled agent can use the key until the grant ends or is revoked, on the servers that unlock covers and no others. Other programs can use it only if they run inside the program it was unlocked for (see "Which programs may use an unlocked key"), or if it was unlocked for any program. Not prevented inside that program; limited by unlocking for few servers and a short time |
| Malware has root on the Mac, or runs as the local agent's account | It can read the agent's half, and the whole password at the next unlock, and use the key with it. **Accepted risk**, not prevented. A login it makes while the key is locked is in the server's log, and is reported at the next unlock unless it has also tampered with the local agent |
| The signer **and** the local agent are both taken over | Full use of the key with no approval. The local agent alone is already enough once it has seen one real unlock (the row above) |
| The approver approves something they should not have | Not prevented |

Known limits:

- **An unlock for some servers is kept by the local agent, not by the servers.** Every server
  that has the key's line would accept it. What stops a login to a server outside the unlock is
  that the agent will not sign it. That holds against your own programs and a misled AI agent. It
  does not hold against root on the Mac.
- **The time limit and revoke are kept by the local agent, not by the chip.** The chip checks a
  fixed password. A Mac that has been taken over with root can ignore them.
- **The chip's password cannot be changed.** No way was found to do it for this kind of key. The
  halves change at every unlock, which cures a leaked broker half, but a whole password captured
  by root stays valid on that Mac until the key is rotated.
- **SSH sessions that are already open outlive the grant.**
- **The log does not list every refused request.** After 30 from one Mac in an hour it says that
  there were more and stops until the hour is over. What was approved, used or locked is always
  listed.
- **A stranger who can reach the approval site can make new sign-ins fail** for as long as they
  flood it. Someone who is signed in already can still approve, deny and lock, and `secondkey
  lock` at the Mac needs no site.
- **A taken-over front end can send notifications to the home-screen app** for up to an hour
  after it last fetched its tokens, as it can on ntfy. They can only lead to the approval site,
  and a notification approves nothing. It can also tell the signer that a device's subscription
  is gone, which stops notifications to it until you turn them on again. Anyone who can reach
  the site can try codes to keep ntfy quiet, but a code is 16 random bytes, made per
  notification and readable only by the phone.
- **The Mac's list of passkeys is a file.** Root on the Mac, or the local agent's account, can
  add a passkey to it. That is the accepted risk again.
- **A passkey removed on the pages stays on the Mac's list** until `sudo secondkey trust remove
  CODE`. The Passkeys page and `secondkey trust list` show it. Removing it automatically would
  mean the broker changes the list, which is what the list is there to prevent.
- **What a passkey allowed ends with it.** A phone or a Mac's Touch ID that a removed passkey had
  allowed approves nothing more and reads nothing more, at the broker at once and on the Mac once
  the passkey is off its list too. The Passkeys page names them before you remove the passkey, and
  `sudo secondkey admin approver remove` names them after. Another passkey can allow them again.
- **An unlock started from the phone can be replayed by a taken-over broker** until the end
  time you signed, even after you revoke it on the phone. Locking the key at the Mac (`secondkey
  lock NAME`) does stop it: the agent then refuses that approval for good.
- **A taken-over broker can deliver a real approval late.** An approval of the Mac's request
  carries no time of its own. It still works once only, for that request, and for what you
  signed; the agent gives up on a request it made more than an hour ago.
- **A name nothing on this Mac uses yet is the broker's to give.** SecondKey asks you only when
  a server's name already means another place here: a `Host` of your own ssh config, a server in
  your `~/.ssh/known_hosts`, GitHub or GitLab. A broker that was taken over can still point a
  name you never used, or one of its own servers you have never connected to, at another address.
- **The first time the agent sees a server, it believes the address the broker gives.** The
  host key it finds there is the one it remembers. A broker that was already taken over when a
  server was added can therefore name a server of its choosing. The key still has to be
  installed there, and you still have to approve an unlock that names it.
- **A server asked for by label is resolved by the broker.** The agent relies on the approver
  having seen the names, which are what the passkey signs.
- **The signer's replies are not signed.** A taken-over front end can show the Mac wrong grants
  and wrong key states. It gains no unlock that way, since the agent checks the passkey
  signature, and no way into your files, since every name is checked.
- **A taken-over broker can lose you a key kept with passkeys.** When the agent locks its new
  broker half to your passkeys, it takes the passkeys' keys from the broker. A broker that
  swapped them gets a half that is useless alone, and your passkeys can no longer open theirs:
  the key then has to be replaced.
- **Someone on the network path to a server can get a host key of their own remembered beside
  the real one.** The agent adds a key type it sees at the same address in the same look as a
  key it knows. A login signed for such a key is for that connection only and is no use
  anywhere else.
- **A reply the Mac refuses looks to it like a broker out of reach.** If the broker starts
  sending replies that fail the checks while a key is unlocked, a revoke is not seen until
  `offline_grace` is over or the unlock's own time is up.
- **A server renamed in the policy keeps its old name with the agent** until `sudo secondkey
  trust host OLDNAME`. Until then the new name is not recognised, and an unlock for some
  servers does not sign logins to it.
- **The agent does not check a passkey's use counter.** The signer does. A cloned passkey is a
  matter for the signer and for you, not something the Mac can see.
- **A half the signer keeps is stored unencrypted.** It is useless alone. Hand the key over to
  your passkeys to end even that.
- **Which key pair a passkey stands for is what the page reports.** The passkey cannot sign it,
  because it makes its secret in the same tap. A tampered page could report a key pair of its
  own when you confirm a key for the passkeys, hand one over or ask for a copy. It would then get the broker's half, which is
  useless alone, and your passkey could not open its copy: if it held the only one, the key
  would have to be replaced.
- **`setup.sh notify none` stops ntfy and Telegram but keeps the ntfy topic** in the policy file,
  so `notify ntfy` turns it back on with nothing new in the ntfy app. `sudo secondkey admin
  notify set ntfy|telegram|none` does the same without the questions, and is what the app runs.
- **When the phone does not show a notification and ntfy and Telegram are off, nobody is told.** The
  request waits until it runs out. The app says so in its menu and on the Notifications page once a phone has
  missed one and no iPhone with the app is notified either (with one, only the phone's row on
  the Notifications page says what it missed), the approval site's Notifications page says so under the device, and the front end's log says "nobody
  was told". Turn on ntfy or Telegram, a second notification through another app, to close this.
- **ntfy and Telegram cannot say whether the phone showed a notification.** A test of them
  ends with "took it"; only your eyes say the rest.
- **Anyone at the Mac, an agent included, can send a test notification**: `secondkey notify
  test`. Its text is fixed, the signer allows one per half minute for each way, and each is in
  the audit log with who asked. A notification approves nothing.
- **Comparing a key's code on the Mac that made it checks less than on the phone.** The
  comparison checks that the broker holds the key this Mac's chip made, and not one of its own.
  When you confirm in Safari on that same Mac, the code in the app (or `secondkey status`) and
  the page in Safari are both on it, so a program running as you there could show you a matching
  pair of codes in both. Confirming on the phone checks the Mac's word on a second device: the
  page comes to the phone from the broker, not through the Mac's screen. Malware running as you
  is already a risk recorded above; this is one more thing it could do.
- **One redirected tap can still do other things than unlock.** A tampered page can turn a tap
  into handing a key over, confirming a new key for the broker when you chose the passkeys (the
  audit log shows which was signed), adding or removing a server, removing a key that was never made,
  removing another of your passkeys or
  dismissing a finding (it stays in the audit log). Adding a passkey is the one change that also
  needs the Mac, because it would last.
- **Adding a passkey through a tampered page.** When you add a passkey, the first one included,
  you compare its code on the page with the one on the Mac. That shows that both mean the same
  passkey. It does not show that the passkey is the one your phone made, since whoever serves the
  page decides what it says. A page that was tampered with at that moment could enrol a passkey of
  its own, and you would compare two equal codes. That passkey could then approve by itself
  until you remove it. **Partly prevented**: `approver add`, `approver code`, `approver confirm` and
  `trust add` look where the site's tailnet address leads, and stop when it is not this Mac's front end
  (`--unchecked-site` skips that, for a site you serve another way). **Not prevented**: a front end that
  was taken over; an address changed and put back between two looks; an address that is not
  Tailscale's, or a broker on another machine, where the Mac has nothing to look at. Add passkeys when
  you have no reason to doubt the Mac, keep the list short, and look at it now and then:
  `sudo secondkey trust list`. If a passkey you just made cannot sign in, remove it there and on the
  Passkeys page, and find out why.
- **Any page on the Mac's tailnet name can ask a passkey for its secret.** A passkey belongs to a
  host name, not a port, so another web app published on the same name, on another port, can
  ask for the same secret. The signer refuses its signatures, but the secret is still given.
- **After a restart the key is locked** until the next approval, by design. The local agent
  holds an unlocked key's password only in memory, so stopping it, upgrading or restarting the
  Mac locks every key. An agent that stops tells the broker, and one that starts gives back
  any unlock the broker still counts as live and it does not hold, within about ten seconds,
  so the pages show the key locked and Activity says the agent gave it back. Whether the chip
  works for the service before anyone has logged in at the Mac is not yet known; a start-up test
  is installed to find out.

## Setting it up

### Everything on one Mac

From the installer package:

```
packaging/macos/build-pkg.sh 0.2.0                    # makes dist/SecondKey-0.2.0.pkg, no root
sudo installer -pkg dist/SecondKey-0.2.0.pkg -target /
sudo /Library/SecondKey/setup.sh
```

As root, `setup.sh` and `service.sh` run only the system's own programs, not ones found on your
`PATH`, and read none of your start-up files. What they do with your own things (your ssh, your
`~/.ssh/config`, Tailscale) runs as you, with your `PATH`. Run straight from the repository
they install programs from a folder of yours, so only as safe as that folder is.

or straight from the repository:

```
go build -o bin/secondkey ./cmd/secondkey
swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave
sudo packaging/macos/setup.sh
```

The package is not signed, since that takes an Apple Developer ID. Installing a newer package
over a running set-up replaces the programs and restarts the services.

The script asks a few questions and then:

1. Works out where you approve. With Tailscale running, the pages are published on your tailnet
   over HTTPS, which a passkey on a phone needs. Without it, or with `--local-only`, they are
   on `localhost`, for a passkey made in Safari on the Mac.
2. Creates three hidden accounts (`_secondkey`, `_secondkey_signer`, `_secondkey_web`) and
   installs the programs, owned by root.
3. Writes the policy: you as the approver, this Mac as the agent, a first key and its hosts.
4. Starts the signer, the front end and the local agent as services, and checks that your account
   cannot read their files.
5. Shows a **QR code** in the terminal. Scan it with the phone's camera, create the passkey, and
   confirm the short code the page shows. That confirmation also puts the passkey on the Mac's
   own list of passkeys. The link under the code also opens in Safari on the Mac, to make the
   passkey there.
6. Has the local agent make the key in the chip, shows a second QR code for the first page, and
   waits while you confirm the key with the passkey: on the phone, or by opening the link under
   the code in Safari on the Mac.
7. Prints the one line to add to your hosts.

Later: `sudo packaging/macos/setup.sh add-passkey` enrols another passkey from the terminal (or use
the Passkeys page with a code from `sudo secondkey admin approver code NAME`); both end by
asking you to compare the new passkey's code, which puts it on the Mac's list. `add-key` adds a further key named by you, with its servers, and puts it on them over SSH,
`remove-key NAME` takes one away again (both through `secondkey admin key add|remove`),
`notify ntfy|telegram|none` changes
how you are told that a request waits (ntfy: a new topic to enter in the app, and a test message),
Without Tailscale the set-up stops at its first step and offers to check again, to work on
this Mac only (the approval site on `localhost`, approved with Touch ID), or to
quit. With `--local-only` a new set-up is for this Mac only and asks nothing there, also when
Tailscale is ready. On this Mac only it proposes `none` for the notifications: the menu bar
shows a waiting request, and the link in a notification would open on the Mac, not on a phone. A Mac-only set-up with no passkey yet moves to the tailnet when it is run again with
Tailscale on; once it has passkeys, which are tied to the address, moving needs `purge`.
`status` shows what is running, `remove` stops it and keeps your keys, `purge` removes everything on the Mac, including `~/.secondkey`, the Tailscale address, the `Include` line in `~/.ssh/config` and the MCP server; the passkey on the phone and the ntfy topic are left to you. The policy is
`/Library/SecondKey/etc/policy.toml`; after editing it run `sudo secondkey admin reload`.

### With the broker on another machine

Install only the local agent on the Mac (`packaging/macos/service.sh`, below) and run the broker
as [the spec describes](spec-v1.md). On the broker, declare the Mac as an agent and the key in the
policy file:

```toml
[[agent]]
name             = "mac"
pubkey           = "ssh-ed25519 AAAA..."      # printed by `secondkey agent-info` on the Mac
source_addresses = ["10.0.5.6"]              # only for certificates; a key's line names no addresses

[[key]]
name    = "fleet"
agent   = "mac"
hosts   = "label:plain"                      # where the public key is installed
users   = ["root"]                           # as which users; "ubuntu@web1" in hosts names another for one server
max_ttl = "2h"                               # longest unlock
# default_ttl = "30m"                        # an unlock that names no time lasts this long
# open_only = true                           # only under a grant the approver opens
# until_locked = true                        # an unlock for one app or session stays until you lock it, 7 days at most
# options   = "restrict,pty"                 # the authorized_keys options; plain ones only, the Mac puts no other on a server
```

A key is never a rule mode and can never be automatic: every unlock needs an approval.

**A key's times.** `max_ttl` is the longest one unlock may last. `default_ttl`, if set, is how long
an unlock lasts when the program that asks names no time: an agent's request without one, `git`,
`aws` or `secondkey az` asking by itself, `secondkey ssh` and the app's Connect. Without it, each of those
decides as before (two hours for a request, the longest time for `git`, `aws` and `secondkey az`, 30 minutes for
`secondkey ssh`, the app's setting for Connect). The approval page offers the usual time first.
To change either for a key that exists, on the Mac:

```
secondkey key times fleet                                  # shows them
secondkey key times fleet --max-ttl 8h --default-ttl 1h    # changes them, with sudo
secondkey key times fleet --default-ttl 0                  # no usual time
```

or **Change…** beside the times on the key's page in the app (an administrator dialog). A command
sets at most a day; longer is for the policy file, by hand. Neither time unlocks anything: every
unlock is still approved, and the approval shows its time and can make it shorter. Root on the
Mac can change them, as it can change the rest of the policy.

**A key that stays unlocked until you lock it.** For keys you count as lower risk, such as the
keys for GitHub and GitLab, an unlock can last until you lock it instead of for the key's time:

```
secondkey key until-locked github                # shows the setting
secondkey key until-locked github on|off         # changes it, with sudo
```

or, in the app, **Change…** beside **Unlock time** on the key's page: **Until locked, up to
7 days** is the last choice of **Longest unlock**, where a time longer than a day is looked
for (an administrator dialog; picking a time again for such a key turns it off and sets the
time behind one dialog). It
works for a key you already have; a key that signs files is refused, since its unlock is given
back as soon as the files are signed. With it on:

- **An unlock that an app or a terminal asks for lasts until you lock it, seven days at most.**
  That is the time asked when the program names none: `git` asking by itself, and an agent's
  `request_access`, which for such a key asks for the whole app it runs in (T3 Code, an editor)
  and not only for its own session, and does not give the key back when its work is done. You
  still approve every unlock, and the approval shows the time and the app; you can choose less.
- **An unlock for any program stays only when you ask for that.** With no time asked it lasts
  a day, as for every key. Asked for, it lasts until you lock it, seven days at most: the last
  choice of **Unlock…** on the key's page in the app (**Until locked, up to 7 days**),
  `secondkey unlock github --scope any --for 168h`, or **7 days** on the approval pages, where
  a day is the choice picked already. For a key that does not stay unlocked the signer refuses
  an unlock for any program longer than a day, as before.
- **Not protected:** during such an unlock every program that runs as you can use the key
  without asking, for up to seven days: an AI agent that was misled and malware included. An
  unlock for one app keeps the others out; this one does not. And the Mac no longer ends an
  unlock for any program after a day by itself: it does not hold the policy, so it goes by the
  time a passkey signed, seven days at most. A broker that was taken over still cannot unlock,
  but if it gets you to approve a longer time than the page shows, the Mac keeps the key
  unlocked that long, for any program too, where it was a day before.
- **It still ends** when you lock it (in the app, on the approval pages, with a tap on your phone,
  or `secondkey lock github`), when the app it is for quits, when SecondKey is updated or the Mac
  restarts (the password is only ever in the local agent's memory), when the broker takes the
  unlock back, or when the broker is out of reach for longer than `offline_grace`.
- The key's own `max_ttl` and `default_ttl` stay in the policy and count again once it is off.
  Turning it on or off changes no unlock that is live now.

**Not protected**: while such a key is unlocked, everything that runs in that app can use it,
for days, without asking you: every session of T3 Code and every agent in them, including one
that was talked into doing something you did not want. For a key for git hosts that is every
repository the account can reach. Each login is still reported to the broker and shown in
Activity, so it is seen afterwards, not stopped. Use it only for keys where that is acceptable,
and lock the key when you stop working.

**A key's other settings.** Four more have a command, and a place on the key's page in the app.
Each changes the policy, so it asks for `sudo` or the administrator dialog:

```
secondkey key open-only fleet on|off            # only the approval pages may unlock it, or the Mac too
secondkey key users fleet root,deploy           # who it logs in as; then: secondkey key install fleet
secondkey key remove-server fleet db1 [--force] # take db1 out of the key
secondkey key move-server fleet db1 [--to KEY] [--via H] [--force]  # give db1 a key of its own
```

With no value, `open-only` and `users` show the setting.

- **`open-only on`**: the key is unlocked only when you open it on the approval pages. A program
  on the Mac that asks is refused, `git`, `aws`, `secondkey az` and `secondkey doctl` asking by themselves too, so the Touch ID
  window does not open for it. `off` lets the Mac ask again; you still approve every unlock.
- **`users`**: who the key logs in as on the servers that name no user of their own. A key for
  git hosts (`git`), for an AWS account (`aws`), for an Azure tenant (`azure`) or for a DigitalOcean team (`digitalocean`) keeps its one
  user, and no key gets `git`, `aws`, `azure` or `digitalocean` alone. A user taken away locks the key first, so no unlock approved for that user is
  left. Then run `secondkey key install NAME`, so the servers accept the key as the new users;
  the command says so.
- **`remove-server`**: first this Mac's line for the key comes off the server, with your own ssh
  and the key locked, as `key uninstall NAME SERVER` does. If your own ssh cannot log in, it
  stops and nothing changes; `--force` goes on and leaves the line there, which the key cannot use
  once the server is out of it. Then root takes the server out of the key's `hosts`, and its
  `[[host]]` block too if no other key or rule uses it. It refuses a key's last server (delete
  the key instead) and a key that names its servers by label (change the labels by hand). A
  server added on the approval pages is not in the policy file: the command takes the line off,
  then says to take the server out there, with your passkey. What was found on the server for
  the key is forgotten, and SecondKey's `ssh_config` drops it. The Mac still remembers its host
  key; `sudo secondkey trust host NAME` forgets it, if the name is later used for another machine.
- **`move-server`**: the server stops using the key and gets a new key of its own, called after
  the server unless `--to` names another, or moves to an existing key that `--to` names. In
  order: the old key is locked, and its line comes off the server with your own ssh, as for
  `remove-server`, with the same refusal and `--force`; then root moves the server in the policy
  in one change (`admin key move-server FROM SERVER TO`): a new key gets the old key's users on
  that server, its times and its open-only, and an existing one gets the server as those users;
  then the local agent makes the new key, you confirm it with your passkey, and its line goes on the
  server with your own ssh. Stopped at any point, the same command goes on from there. It
  refuses what `remove-server` refuses, a key for git hosts, AWS, Azure or DigitalOcean (rotate that key instead), a
  new key for a key's only server (`key rotate` replaces the key itself), and a target key for
  git hosts, AWS, Azure, DigitalOcean or servers named by label. A key's only server can go to a key that exists
  (`--to KEY`): the old key then leaves the policy with it, and this Mac deletes it, here and
  on the broker, which takes an administrator once more. In the app, the arrow beside a server, or **Give it a key of its
  own…** on the server's page, opens the same steps; the new key's line goes on once it is
  confirmed. Between the old line coming off and the new one going
  on, only your own ssh reaches the server.

**Who can change these.** Root on the Mac, as with every other line of the policy: `sudo`, or
the administrator dialog. Turning `open_only` off and adding a user both let the key do more.
Neither unlocks anything: every unlock is still approved with your passkey or Touch ID, and the
text you approve names the servers and users, which the local agent goes by. **Not protected**:
malware with root on the Mac can change the policy, which is an accepted risk (above), and so
can anyone who approves an administrator dialog that a program running as you showed.

On the Mac:

```
go build -o bin/secondkey ./cmd/secondkey
swiftc -O helper/enclave/main.swift -o bin/secondkey-enclave
sudo packaging/macos/service.sh install --broker https://approve.example.com --name mac
secondkey agent-info                      # the [[agent]] block for the policy file
secondkey key create fleet                # the service makes the key; prints its fingerprint
```

Then:

0. Let the Mac accept your passkeys. On the broker: `secondkey admin approver export >
   passkeys.json`. Bring the file to the Mac and run `sudo secondkey trust add < passkeys.json`,
   comparing each code with the Passkeys page on the phone. Until then the Mac unlocks nothing.
1. On the phone, or in Safari on the Mac, open the first page, compare the key's short code with the one `secondkey
   status` shows, choose who keeps the other half of its password (**Only my passkeys**, as
   the page opens, or **The broker**), and **Confirm**. A new key can do nothing
   until an approver confirms it. It is at the top of the page, under **Waiting for approval**, after any unlock
   request that is waiting. Your tap is for the key with the code the page showed: if the key was replaced
   since you opened the page, the broker refuses and asks you to reload.
2. Install the key on its hosts. `secondkey key install fleet`, as you and without `sudo`, does
   it over your own ssh (your keys, 1Password, the names in `~/.ssh/config` with `--via NAME`)
   and then asks each host whether it accepts the key; it works only for a confirmed key. On the
   broker, `secondkey admin host-setup --key fleet HOST` prints the same script (it needs
   `awk` on the host, and replaces only this key's own line), and
   `secondkey admin key line fleet` the bare `authorized_keys` line for a host set up by hand. The line names no addresses
   (no `from=`), whatever the agent's `source_addresses` say: the key cannot leave the chip, so
   only this Mac can use it, from any network. **Not protected**: the server does not check where
   a login comes from; the chip, the unlock and the scope do. Lines written by versions before
   0.7.22 carry `from=`, and a server behind a router or a VPN refuses them; `key check` says the
   server does not accept the key, and `key install` replaces the line.

   The line ends with a mark that names the key and this Mac, such as
   `secondkey-key-fleet@ivans-mac-mini.4f2a9c` (the six characters are the start of the hash of
   the agent's own key). An install replaces the line with this Mac's mark and no other, so
   several people can each have a key called `fleet` on one server, and a rotation still
   replaces its own line. The Mac works the mark out itself and refuses a line from the broker
   that ends otherwise, so a broker cannot make an install delete someone else's line. A line
   from before this mark ends in `secondkey-key-fleet` alone; an install or `remove-key`
   removes such a line only if it holds this Mac's current key. After a rotation the old-style
   line holds the old key, which no longer exists, and stays until removed by hand.

   When the script logs in as root, it changes each user's `~/.ssh/authorized_keys` as that user
   (with `runuser`, `su` or `sudo`), never as root. So the user needs a home folder and must be
   able to write that file. A user it cannot do this for is named, the others are still done, and
   the command fails: make the folder, or give the file to the user, and run it again, or add the
   bare line by hand.

Using it:

```
secondkey ssh keya                                    # if locked: asks for keya only, 30m, waits, connects
secondkey unlock fleet --for 2h --reason "patching"   # waits for the approval
secondkey unlock fleet --hosts web1 --for 30m         # only for some of its servers
ssh -F ~/.secondkey/ssh_config keya uptime            # plain ssh while unlocked
secondkey status                                      # locked, or unlocked with the time left
secondkey lock fleet                                  # forget the password now
secondkey lock all                                    # every key that is unlocked or waiting
secondkey name "Office Mac"                           # what your other Macs call this Mac (--clear)
secondkey key list | rotate fleet | delete fleet  # both check your own ssh reaches the servers
secondkey key uninstall fleet [SERVER] [--via H] # take this Mac's line off its servers
secondkey key remove-server fleet db1           # take db1 out of the key, its line first
secondkey key move-server fleet db1             # give db1 a new key of its own
secondkey trust list                                  # the passkeys this Mac unlocks for
sudo secondkey trust host keya                        # after keya was rebuilt: forget its host key
```

`Include ~/.secondkey/ssh_config` in `~/.ssh/config` makes `ssh keya` work without `-F`. Each
of its entries sets `PasswordAuthentication no` and `KbdInteractiveAuthentication no`, so a
locked key never falls through to a password prompt. The set-up offers to rename an entry of
yours with the same name as a server to `NAME-old`: ssh adds up `IdentityFile` lines across
entries, so the two would mix. While
the key is locked, `ssh keya` says so and names `secondkey ssh keya`: for each host with an enclave key the
file has a `Match originalhost ... exec` line that runs `secondkey ssh-note`, which asks the local
agent whether one of the host's keys is unlocked. It sets nothing and never lets ssh through by
itself. The agent lists locked keys too, marked locked, and refuses to sign with them.

`secondkey ssh SERVER` takes ssh's own options and command. If the key that reaches the server is
locked, it first asks for an unlock of that server only, for 30 minutes or the key's limit if
that is shorter (`--for` changes it), waits for the approval, and then runs `ssh`. At a terminal
the reason it sends is "ssh SERVER, typed at the terminal"; with no terminal, as from a script or
an AI agent, it wants `--reason`, so such a request never looks like one typed by you. Plain
`ssh` does not ask by itself on purpose: the line that prints the "locked" message runs whenever
anything reads the ssh settings (editors, `git`, `ssh -G`), and each would send a request to the
phone.

## The menu bar app

`app/macos` is a small Mac app: an icon in the menu bar and a window. The installer package
puts it in `/Applications/SecondKey.app`, built with the programs it runs so the two always
match, and owned by root like them, so that nothing running as you can change it. **It can still be
swapped whole:** macOS lets every administrator's account move things in `/Applications`, so a
program running as an administrator can move the app away and put one of its own there, which
could ask for your password. Such an app gets no Touch ID key: the local agent gives those only to
the code the installer put there. An upgrade quits a running copy and opens the new one;
`purge` removes it. The package marks it as not relocatable, so Installer never "upgrades"
another copy, such as a build in `dist/`, in its place. For development,
`packaging/macos/build-app.sh` builds `dist/SecondKey.app`. No Xcode and no Apple developer
account are needed: the app is signed ad hoc. Permissions macOS asks for once (notifications,
controlling iTerm2) are asked again after an upgrade, because an ad hoc signature changes with
every build.

- The icon is a closed lock when every key is locked, an open lock while one is unlocked, and a lock with a clock while a request waits for your phone.
- **An unlock is asked for by the program that will use the key**, so that it is tied to that
  program: an AI agent through MCP, you through Connect or `secondkey ssh`, git, aws and
  `secondkey az` by themselves. The window's **Unlock…** is the one exception: it asks for every program, and
  says so (below). The menu asks for nothing. It lists
  only what is unlocked, each unlock with its key, the program it is for, the time left and
  **Lock**, and the requests that wait for your phone, with **Withdraw**. A key's page lists the
  same, and says how a key gets unlocked.
- **Touch ID**, if you turned it on on the Approvers page: a request that starts waiting opens a window to
  approve it with one touch (see "Approving on the Mac with Touch ID").
- **Confirming a new key, in Safari on this Mac.** A key that waits to be confirmed has a row in
  the menu and in the Keys list with **Confirm…**, which opens its page. There, and in the last
  step of each sheet that adds a key, a guide leads you through it: **Open in Safari** opens the
  approval site at that key's card (`/#k-NAME`), you sign in with your passkey if it asks, check
  that the site shows the code the app shows, choose who keeps the other half of its password and
  click **Confirm**; your passkey signs it. For a passkey that is only on your iPhone, Safari
  offers to use a passkey from another device and shows a code to scan with the iPhone's camera;
  the iPhone then needs Bluetooth and the internet, not Tailscale (see "Which passkeys can do it"
  for what was and was not tried). A smaller QR code still opens the site on the iPhone, which
  needs Tailscale for it; with the approval site on this Mac only (`localhost`) the guide shows
  no QR code, since no phone reaches that address. The link is built only from this Mac's own site address (http or https)
  and a key name the app checks, and opens in Safari, or the default browser when there is no
  Safari. For ten minutes after **Open in Safari** the app reads the status every 3 seconds; when
  the key is confirmed the guide says "Confirmed. It can now be unlocked." and the window comes
  forward. **The app cannot confirm a key itself**: it opens a link and reads the status, and the
  confirmation is a passkey signature on the site, as before. A key made outside the app, by
  `secondkey key create` in a terminal for example, is told once in a notification ("NAME waits
  to be confirmed"), whose tap opens the key's page. Confirming on the Mac that made the key
  checks less than on the phone (see "What it protects against").
- **The same words and rows on every page.** A key's state reads the same in the Keys list, on
  its page and on the Map. **Lock** ends one unlock, **Lock Key** every unlock of one key, **Lock
  all** everything. A server is one line everywhere: name, address, Connect. The Servers page
  adds the keys that open it and shows only what needs attention (an entry of yours that goes
  around SecondKey). The window has one search, in the toolbar: on this page it narrows the
  list to the servers with every word typed (in the name, the address, a key or a user), with
  what else it finds under them, and it is kept while a server's page is open, so Back finds
  the list as it was left. **Show** narrows the list to those that need attention or are open
  now, and **Order by** sorts by name, key or address. A click on a server, there or on a key's
  page, opens the server's page:
  the keys that open it and as whom, **Move to Its Own Key…** and **Remove from KEY…**,
  or, for its key's only server, **Move to Another Key…** and **Rotate KEY…**, or why not
  (named by label, added on the approval pages), and where the server
  is written down. What a key does on all its servers, how long it unlocks and who may ask,
  stays on the key's page. On a key's page,
  what is rarely needed (putting the key on its servers, its fingerprint, rotate and delete)
  comes last, below the servers. Adding servers is in the window's toolbar.
- **Connect** (on a key's page, in the Keys list, on the Servers page and on the Map) opens `secondkey ssh SERVER` in a new
  window of your terminal: Terminal, iTerm2, Ghostty, WezTerm, Alacritty or kitty, chosen under
  General. That window asks your phone for an unlock of that one server, for the time set under
  General, and waits there. The unlock is for that one `ssh` (`--scope process`; see "Which
  programs may use an unlocked key"): no other program can use it, and it ends when you
  disconnect. The reason ends in "from the SecondKey app". If ssh fails, the window stays open to
  say why; the unlock has ended by then.
  Commands that need you to type something open in the same terminal.
- **Map** draws the phone with the passkey, the broker (its box is titled **Approval service**), this Mac with the passkeys it accepts,
  each key with its state and time left, and the servers each key opens. A line that can be used right now moves; a request
  waiting for the phone moves slowly in blue; locked lines are grey. Click a key to connect or
  to lock it; click a server to see the keys that open it
  and connect. A key with more than five servers that no other key opens, all locked, shows
  them as one box with their number; a click shows each one, and another hides them again. A
  server in use, waited for, or opened by a second key is always shown by itself. A narrow
  window shows the whole map smaller.
- The map also shows the broker in a box of its own above this Mac, titled **Approval service**:
  the approval pages' address (site), the address the agent uses (service), whether it runs on
  this Mac, and whether it answers (a tick, or a warning sign and a red line when not). Click it
  to open the pages. Today the guided set-up puts it on the same
  Mac; the map does not assume that.
- The map says **where the two halves of each key's password are**: one line in this Mac's box,
  one in the broker's, and one in the phone's for keys kept only with your passkeys. A small
  mark on each key says which of the two keeps its other half, and the key's own page says it
  in a sentence, including when both halves are on this one Mac under two accounts. The passkey
  is drawn at the phone because that is where it is; the Mac does not see the phone, and
  draws there the passkeys on its own list. Who keeps the other half is the broker's word,
  shown and nothing more: no decision rests on it. `secondkey key list` prints the same for
  each key.
- **Services** (the page was called Agent) says in one line whether the services on this Mac
  run, read from launchd without root. The page calls the signer **Approval service**, the
  front end **Approval site** and the local agent **Key service**, by what each is for; the
  command, the logs and these docs keep the three names. The three cards show
  when one is stopped, or with **Show Services**; a stopped service marks the sidebar row. It
  starts, stops or restarts them through the administrator dialog (`sudo /Library/SecondKey/setup.sh service start|stop|restart
  [signer|web|agent|all]`). Stopping the local agent locks every key; stopping the signer or the
  front end stops approvals. A stopped service starts again with the Mac.
- **The app keeps answering while something waits.** Each call to the local agent waits on a
  thread of its own, so unlocks left waiting for an approval hold up neither Lock nor a read
  (they once did, with as many waiting as the Mac has processors). A status waits 15 seconds
  for the broker's word on the keys and then answers with what the Mac knows itself, inside
  the 30 seconds the app waits. The Map's lines move only in the window you are at, and not
  with Reduce Motion on; the times the window shows move each second only while one counts
  down to the second (an unlock with under a day left), else once a minute. iTerm2 is asked
  to open a window by a program of its own (`osascript`), and Downloads is looked into off the
  main thread, so a question macOS asks about either does not hold the window. A sign-in in
  the browser that still waits is ended when the app quits. **Not handled:** the
  administrator dialog still holds the window and the menu while it is up, and a Touch ID
  window for a request that arrives meanwhile opens only after it: Apple runs that dialog
  only from the app's main thread, and from another program it would name that program
  instead of SecondKey.
- A key this Mac has that is not the one the broker has under its name (status `mismatch`) shows
  both fingerprints and offers Rotate; only a key the Mac never made is offered for removal from
  the policy alone.
- **Lock All** is one operation of the local agent (`lock.all`), which forgets every unlocked key
  and withdraws every waiting request at once, so a key unlocked since the app last looked is not
  missed. A request withdrawn on the Mac cannot unlock its key afterwards, even if its approval is
  being opened at that moment.
- When the installed programs are older than the app, the app says what is missing and offers
  the newest release, and below it **Install…** for the newest `SecondKey-*.pkg` in the build
  folder or Downloads, or one you choose. With a signature beside such a package (its `.sig`, or
  the release's manifest and its `.sig`) the app checks it, and does not open a package that fails;
  without one it says the package is not checked. It opens it in Apple's Installer, which reads the
  file again later. **General, Updates** asks GitHub for the newest release and offers
  **Download and Install…**: the app downloads the package and checks it against the release key it
  carries. Then it shows the administrator dialog, and root copies the package to a folder only
  root can write, checks signature and SHA-256 again there, and installs that copy. So a package
  changed after the first check is refused. The app closes near the end and the new one opens. A
  build without the key offers no downloads.

### Releases

Releases are built and signed on a Mac and published as GitHub releases, one per version,
tagged `vVERSION`, at `https://github.com/secondkey-sh/secondkey/releases`. Each holds
`SecondKey-VERSION.pkg`, and a signed manifest `SecondKey-VERSION.json` (with `.sig`) naming the
version, the file and its SHA-256; `latest.json` and `latest.json.sig` are the same manifest
again, which `releases/latest/download/` serves for the newest release. The manifest is what is checked,
then the package against its digest, so an older signed package cannot be passed off under a
newer version. (`SecondKey-VERSION.pkg.sig`, a signature of the package alone, is for checking a
package by hand.) `packaging/macos/release.sh
VERSION` builds the package, signs it with the release key, writes `latest.json`,
moves the pages to the new version, and publishes with one `git push` over ssh, so the release
Mac holds no GitHub token: the tag `vVERSION` on the commit it is on (which must be committed
and pushed), and a branch of the signed files. A workflow on GitHub
(`.github/workflows/release.yml`) checks every signature against `release-signers` as of that
commit, and the package against the manifest, before it makes the release and deletes the
branch; files the release key did not sign publish nothing. Every version stays downloadable.
What this does not protect: anyone who can push to the repository can change the workflow or
`release-signers` itself, though a release made that way is still refused by Macs that have the
app, which check against the key they were installed with. `--deploy-only` pushes
what an earlier run left in `dist/release`, without building or signing again. Versions 0.8.18
and older ask an earlier release site, which gets no new releases: upgrade those once with the
`curl` command below, and from then on the app finds new releases by itself. The documentation site,
`https://secondkey.secondstack.ai`, is `site/` in the repository, published on GitHub Pages
with each push, with the keys filled into `install.sh` (`.github/workflows/pages.yml`). The public halves are in `packaging/macos/release-signers`, one to a line; the app and `install.sh`
carry them, and take a release signed with any of them.

The package is built from the commit the tag names, written out into an empty folder
(`packaging/macos/build-commit.sh`), so a file that is only in the working folder does not get in, and
with the Go that `go.mod` names or a later one. A program on the release Mac that changes the
compilers, or the package between building and signing, is not stopped.

The release key can be a SecondKey key that signs files (see Signing files above), made with
`secondkey sign add release --as secondkey-release`: then `release.sh` asks for one unlock,
approved with Touch ID or a passkey, signs the package and the manifest under it, and locks the
key again. No passphrase is typed. It uses that key when its line is in `release-signers` and
in the copy the app installed on the release Mac carries, and
otherwise a key in a file with a passphrase (`~/.ssh/secondkey-release`, or
`SECONDKEY_RELEASE_KEY`). Two things to know. A Mac takes a release only from a key its
installed app carries, so a new line in `release-signers` must first go out in a release signed
with a key that is there already; releases after that one may be signed with the new key. And
the chip's key cannot be backed up, so the key in the file stays in `release-signers` and is
kept off the Mac, for the day the Mac is lost. For the ten minutes of that unlock the terminal
tab `release.sh` runs in could sign other files as a release too.

`curl -fsSL https://secondkey.secondstack.ai/install.sh | sh` installs or upgrades: it checks the
newest manifest's signature (or that of `-s -- --version X`), downloads the package and checks its
SHA-256. Then `sudo` asks for your password, and root checks signature and SHA-256 again on a copy
only root can write, and installs that copy. It does not step back to an older version unless one is
asked for with `--version`, and then says so. The Pages workflow writes the newest released version
into it, and it refuses an older release offered as the newest, also on a new Mac. It
does not set anything up; on a new Mac, `sudo /Library/SecondKey/setup.sh` comes next.

What the signature protects, and what it does not: a package that the release key did not sign
is refused by `install.sh` and by the app, so a swapped download, or someone who can change a
GitHub release, cannot get a package installed through them. But `install.sh` itself comes from
the site, on a first install and on every upgrade made with it, so you trust the site (and
whoever can push to the repository that publishes it) for the key it carries; the key is also in
the repository, and at `https://secondkey.secondstack.ai/release-signers`, to compare. The app's
**General, Updates** checks every download against the key the app was installed with, and trusts
neither. An old release carries a good signature too. `install.sh` refuses one older than the
newest it knows; the app refuses one that is not newer than what is installed. Neither can tell
that a still newer release is being kept from you. A program running as you can always show a
password prompt of its own; no check here stops that. The package has no Apple signature. Whoever can sign with a key in `release-signers` can make
releases: for the key in the chip, a program on the release Mac during an unlock of it; for a
key in a file, whoever has the file and its passphrase.
- **Notifications** and **General** are the last two rows of the sidebar, under This Mac;
  there is no separate Settings page. **General** (⌘,) has this Mac's name, Open at login,
  Connect and Updates. A phone that has stopped showing notifications is said on both, and
  marks Notifications with a dot.
- **General, This Mac** names the Mac for people: your other Macs and its own app show that
  name (`secondkey name "Office Mac"` in a terminal). It is a label kept by the broker, written
  to the audit log. The agent's name in the policy stays: approvals, the approval pages and the
  Touch ID windows name the Mac by it, and another Mac shows the new name with the name it was
  paired as ("Paired as mac-mini"), because the new name is the broker's word and a taken-over
  broker could give one Mac another's name.
- **General** also holds the **Unlock time**: how long Connect asks for and what the Unlock
  form starts at, for a key with no default unlock of its own (each cut to the key's own
  limit), and **Notifications** the notifications on
  the Mac: when an unlock
  is approved or a request ends without one (on unless you turn it off; macOS asks once whether
  SecondKey may notify), five minutes before a key locks, and when it locks.
  They name the key only, and come only while the app runs; **Test** beside macOS notifications
  shows one from the app. Turning on Touch ID also turns
  on **Open at login**, and says so: Touch ID approves only while the app runs.
- **Approvers** is everything that can approve an unlock on this Mac, as one table: this Mac's
  Touch ID, each iPhone, each other Mac whose Touch ID approves for this one, and each passkey.
  A row says what it approves with, what it connects over (Tailscale, when the approval site's
  address is a tailnet name, and Relay beside it for the iPhone app while the relay is on;
  none for Touch ID here) and its code. The **This Mac** row has the Touch ID switch, how many
  keys Touch ID can approve now and under it which not yet, each a link to that key's page,
  and **Test Touch ID** in its menu;
  an iPhone's row names the keys it cannot approve yet, with **Make Keys Ready…**.
  **Connections**, under the table, has the two ways to this Mac and who uses each: its own
  address, for the approval site, your other Macs and the iPhone app, and the **SecondKey
  Relay** switch, for the iPhone app only, which runs
  `secondkey admin phone reach on` or `off` as an administrator; its help says what the relay sees.
  **Approving for other Macs** lists the Macs this one approves for.
  The test has Touch ID sign a text the local agent made up for it, which starts as no approval
  does and goes to no broker, and the agent checks the signature against the key it allows: the
  way an approval takes, with nothing unlocked. While a passkey has not allowed Touch ID yet,
  **Finish Setup…** shows the three steps on the phone, with the code.
- **Activity** lists what this Mac asked for and how each request ended, newest first: the
  key, what it was for, the program that asked, who approved it and with what (a passkey,
  Touch ID or Face ID), for how long, how it ended, and how many logins were made under it. A
  request the Mac refused to unlock says why. A menu shows one key alone, and **Open on
  Approval Site** opens the site's Activity page. In a terminal it is `secondkey activity
  [--key NAME] [--json]`. The Mac asks the broker for its own history (`GET /v1/activity`) and
  is told of no other Mac's requests; the local agent leaves out any story that names a key or
  a server by something that is no name. The page only reads: it approves, locks and changes
  nothing. **Not protected:** it is the broker's record, so a broker that was taken over can
  show a wrong history here, as on the approval site. It holds this Mac's requests only and
  the newest of them; the approval site has every Mac's, and the audit log has them all.
- **Removing an approver.** A row's menu has **Copy Code** and **Remove…**. Remove runs
  `secondkey trust remove CODE` as an administrator, or `secondkey admin phone remove NAME` for
  an iPhone, which takes it away at the broker too. It only takes access away, so no code is
  compared; the app says first what follows, and that a removed passkey is still at the broker
  until you remove it on the approval site. The app adds nothing to the list: **Add** opens
  the commands in a terminal, where the codes are compared, and **Passkey from the Approval Site…**
  shows `sudo secondkey trust add`.
- **A Mac this one approves for** says whether a passkey there allowed it, and **Setup
  Steps…** lists what is left. Whether that Mac has accepted this one (`sudo secondkey trust
  add` there) is on that Mac's own list, which nothing tells this Mac: the sheet says so, and
  gives the command for when a touch here unlocks nothing there.
- **Notifications** has two groups, by what a notification is about.
  **Approval requests** has **Approve first on** and one list of every place that is told of a
  waiting request, in the order it is told, each row with when: this Mac's Touch ID window,
  with a test; an iPhone with the app, by name; a phone with the approval site on its Home
  Screen, by its push service and when it last showed a notification, or in orange how many it
  missed; then ntfy and Telegram, each with a switch and a test, which says only that ntfy or
  Telegram took it. **Test Phones** sends the fixed test text to all the phones, since the
  broker has one test for them, and says whether a phone with the site showed it, and after how
  long. **Key activity** has the three notifications this Mac shows about its keys, and a
  test. A row's menu says what can be taken away and where: **Remove iPhone…** removes the
  iPhone as an approver (its notifications alone are turned off in the app on the iPhone), and
  **Stop Notifications…** shows the steps, the page as a QR code for the phone, and **Open
  Notifications Page**, which opens the approval site in the browser on this Mac: the broker stops the approval site's notifications only
  with a passkey, from any browser signed in there, the phone's or this Mac's. **Set Up Approval Site…** shows the site's Notifications page
  as a QR code, since only the phone can turn its notifications on; for ntfy and Telegram the
  sheet chooses one or none through the administrator dialog, and shows a new ntfy topic
  to put in the ntfy app. A
  Telegram token goes to the command in a file only you and root read, for a moment, never as an
  argument. For Telegram the sheet lists the three steps (make a bot with @BotFather, press
  Start in a chat with it, the chat id), and **Find My Chat ID** asks Telegram who wrote to the
  bot in the last day, so the number need not be looked up. Anyone who knows a bot's name can
  write to it, so it shows the name and you check that it is you. In a terminal the same is
  `secondkey notify`, `secondkey notify test [phone|backup]` and `secondkey notify
  telegram-chat < token-file`.
- The window's sidebar has one page for each kind of thing a key opens, the same kinds as
  **+ Add**: **Servers** (below), **Git** (GitHub, GitLab and other git hosts), **Cloud** (the
  accounts at each cloud, grouped by cloud: AWS accounts, Azure tenants and DigitalOcean teams) and **Signing** (the keys that sign files). On the last three a key is a card: what
  it is, which program it is unlocked for and how long, **Lock**, **Unlock…**, and **Details**
  for the key's own page. A key not confirmed or not created yet has **Confirm…** or **Create
  Key** there, and a cloud key with nothing stored yet has the button that stores it (**Add
  Access Key…**, **Sign In…** or **Add API Token…**) where Unlock… would be, on its own page
  too. What an Unlock…, a Lock or a Connect could not do is said under the key's row: on these
  pages, on Keys and in the menu. Under them, **Keys** lists every key whatever it is for, with one
  button (Unlock…, Lock, Withdraw or Confirm…), and **Map** draws them. Then, under This Mac, **Approvers**, **Activity**,
  **Notifications**, **Services** (whether the three services run, Restart, and Stop behind a menu) and **General**.
  An AWS account, an Azure tenant or a DigitalOcean team is on no other page: it is not a server.
- **Setup** is on top of the sidebar while something is left to set up: a passkey, a first key,
  keys that are not confirmed, a way to be notified, and what is optional (Touch ID, the iPhone
  app, opening at login). Each step says its state and has the one button that leads to where
  it is done; the page itself adds no approver, confirms no key and approves nothing. The row
  shows the number of steps still needed. With only optional steps left, **Hide Setup** takes
  it away, and it returns when a step is needed again. A Mac with nothing yet opens on it.
- **Search** in the toolbar (⌘F) finds servers, git hosts, accounts, signing names, keys,
  other Macs and pages by any words of their name, address, user or key; Return opens the
  first. It reads only what the app already shows, and it is the window's only search. A row
  that opens a page (a key, a server) also opens with Space once Tab has reached
  it, with Keyboard navigation on in System Settings as for a button, and as an action in
  VoiceOver. The **Go** menu has the pages (⌘1 to ⌘9 in
  the sidebar's order) and **Refresh** (⌘R); **Lock All** is ⌘L, and **Settings…** (⌘,) opens
  General.
- **A key's page** has its state, the time left, Lock and Unlock, and its servers on top.
  **Details**, closed until clicked, holds what is read once: how a program asks for the key,
  where the two halves of its password are kept, the fingerprint and the lines to copy.
- **One mark for the administrator dialog.** A button or switch that opens the system's
  password dialog has a lock and "Requires an administrator password." beside it; a
  confirmation ends with the same sentence. Deleting a key with its settings, and moving a
  key's only server, which deletes the emptied key, each ask once: the two commands run as
  root one after the other, the second only if the first worked, and the app says which it
  was when the second fails.
- **For a screen reader**, buttons that are only a picture have names, a state shown by a
  colour also has a word or a shape of its own, and the Map's boxes read their name and
  state.
- **Unlock…** asks for an unlock from the app, as `secondkey unlock NAME --scope any` does. The
  app will not use the key itself, so the unlock is for every program of yours, the widest kind,
  and the sheet says so before it asks, with what that covers for a git host, an AWS account, an Azure
  tenant, a DigitalOcean team or a key that signs files. It offers every time up to the key's longest and never more than a day,
  and starts where Connect does: at the key's own default unlock, which is always among the
  choices, or at the **Unlock time** in General for a key that has none, and at a day at most. While the key is unlocked for one app only the
  button stays, as **Unlock for Every Program…**: locking the key first would end that app's
  unlock. For a key that stays unlocked until it is
  locked the last choice is **Until locked, up to 7 days**, never picked already, and with it
  picked the sheet says that every program can use the key for that long. The request then waits like any other and
  you approve it the same way. A key that only the approval pages may unlock has **Open Approval
  Site** in the button's place (**Open Site** in a list), and its Connect is greyed out, with
  the reason, until the key is unlocked there.
- **iPhone with Face ID…** under **Add** on the Approvers page, and under **+**, opens `sudo secondkey admin phone
  add NAME` in a terminal and lists the steps: scan the code with the iPhone app, compare the
  short codes, allow the phone with a passkey. The app here pairs nothing itself and handles
  no secret of the pairing. A phone this Mac accepts is on the Approvers page under iPhones,
  with its code.
- **Other Macs.** On a Mac that approves for another, the sidebar has a row for that Mac, with
  the number of its requests that wait. Its page shows those requests with a Touch ID button,
  its keys and whether each is unlocked, as its broker says, and what this Mac approved. The
  Map shows it below this Mac's own keys, and a Mac with no key of its own opens on that page.
  The menu lists the waiting requests too, and Approvers says for each such Mac whether a
  passkey there has allowed this Mac's code yet. The page does not lock or unlock.
- **+ Add** in the toolbar is the one way to add anything: **Servers…**, **GitHub or
  GitLab…** (also File ⌘N and ⇧⌘N) or **Passkey…**. Adding a passkey, for another phone,
  another Mac or a hardware key, is also under **Add** on the Approvers page. The app only opens
  `sudo secondkey admin approver code NAME` in a terminal window and lists the steps, with a QR
  code to the Passkeys page: the password and both codes stay in that window, so the app,
  which runs as you, cannot add a passkey.
- The window shows each key's servers, users, longest and usual unlock, and whether the Mac may
  ask for it; **Change…** beside each changes it through an administrator dialog. The menu
  beside a server has **Remove from KEY…**, which takes it out of the key (`key uninstall` as
  you, then `admin key remove-server`), and **Move to Its Own Key…** or **Move to Another
  Key…** (`key uninstall`, `admin key move-server`, `key create`, your passkey, `key
  install`); how either went is shown under the servers. After a change of login users that
  adds one, a line with **Install on Servers** stays on the key's page until it is done or
  closed. It also shows each key's fingerprint and the code to compare when confirming
  it, the passkeys this Mac accepts, and who the agent is to the broker.
- **Servers…** (also **Add…** and **Add from ssh Config…** on the Servers page, and
  **Add Servers…** on a key's page) brings servers in: first which
  servers, typed in (name, address, port, user) or from your ssh config; then which key opens
  each, new or existing, proposed by name prefix, one per server, or all to an existing key, with
  the longest unlock for new keys. A key is never made on its own: a key exists to open servers.
  Then the policy (one administrator dialog), the new keys made and confirmed with your passkey
  (the guide below, one key at a time), and the keys put on the servers: through your renamed
  `NAME-old` entry for a server from your config, directly for one typed in. **Create Key** does
  the same for a key the policy names that was never made. **Check** and **Install on Servers** run `secondkey key
  check` and `key install` for a confirmed key.

It runs as you and talks to the local agent's socket exactly as `secondkey status`, `unlock` and
`lock` do, so it needs your account in `allow_users` and nothing more. It holds no key, half or
password and keeps nothing on disk. It cannot approve anything unless you turned on Touch ID and
a passkey allowed it; then it approves with the Touch ID keys the local agent hands it, which
work only after your finger. For a key kept with passkeys it passes the local agent the chip's
answer that opens the key's Touch ID copy; the copy itself goes to the agent, never the app. Any program running as you could ask for an unlock the same way,
as it already can with the commands; you see each request.

Making, checking and installing a key run the installed `/Library/SecondKey/bin/secondkey` as
you, with no terminal, so ssh cannot ask for a password or about a host key it has not seen; such
a server fails, and **Open in Terminal** runs the same command there. The app installs one server
at a time and, when `~/.ssh/config` has a `Host` whose `HostName` and `Port` are the server's,
goes through that name (`--via`), so your own key, user and jump host are used. **Add servers** ends by saying
which servers accept their key and which still need you, each with the reason. Adding a key to the policy
needs root: the app runs `secondkey admin key add` through the system's administrator dialog
(`do shell script ... with administrator privileges`), every time, after checking every name
against the policy's rules and that the program and each folder above it belong to root and no
one else can write them. The dialog names the key, its servers and users. **Not protected**: any
program running as you can show the same dialog, so approve it only right after you asked for a
key; this is the same trust as typing your password to `sudo`. No helper stays installed with
root, because without a Developer ID it could not tell this app from a copy.

**Replace or remove** runs `key uninstall`, `key rotate` and `key delete` (below). Each asks
first, **Remove from Servers…** too, and the question says what the action does and what it
leaves elsewhere: an access key that still works at AWS, a sign-in Microsoft still accepts, a
token that still works at DigitalOcean, a key the git host still accepts. When they stop
because your own ssh could not log in, the app says why and offers **Open in Terminal** and
**Delete Anyway** or **Rotate Anyway** (`--force`). For a confirmed key the last step of Rotate and
Delete, and Forget for an access key, goes through the administrator dialog (see "Deleting a key
takes an administrator"). Delete can also take the key out of the policy
(`admin key remove`, through the administrator dialog), and a key the policy names but the Mac
never made can be removed from the policy alone. The app will not delete with an installed
`secondkey` older than this behaviour, which deleted at once.

What it leaves to the terminal, on purpose: changing the list of passkeys, which needs `sudo` and
a code you compare in a root process's output, so that nothing running as you can add a passkey
of its own by itself (what a tampered page can do while you add one is under "What it protects against"). The window shows these commands with a copy button. It does not show logins no
unlock accounts for; the pages do.

### Where each server is written down

`secondkey servers` (and **Servers** in the app) lists every server SecondKey opens, the keys that
open it with their users, and each place it is written down: the broker's policy; SecondKey's own
`~/.secondkey/ssh_config`, with the line; and every entry in your ssh configs for it, with file and
line (read from the files themselves, without asking ssh, so nothing waits on DNS; `Match` blocks
and tokens other than `%h` are not followed there): your `NAME-old` (your old way in), an entry with the very name of SecondKey's (the two mix,
since SecondKey's comes first and ssh adds up their keys: rename it `NAME-old`), or another name
for the same address and port (a way around SecondKey). Below that it counts the servers of your
ssh config that are not in SecondKey yet. The policy file itself is readable only by the signer's
account, so the app and the command say "the broker's policy" and no more.

An AWS account, an Azure tenant or a DigitalOcean team is listed there too, as what it is and no server: nothing logs in to it,
so it is in no ssh config, and neither the command nor the app counts it as missing from one.

### Names you already use

SecondKey's `ssh_config` is read first, so a name in it decides where `ssh` and `git` go. The
names and addresses come from the broker. If a server's name already means another place on this
Mac, SecondKey leaves it out and says so: your own ssh config has a `Host` of that name with
another address or port, ssh has been to a server of that name (`~/.ssh/known_hosts`), or it is
GitHub's or GitLab's own address. Everything you run goes where it went before.

If the server is yours, say yes to the address shown, in one of three places: `secondkey key
install` asks before it puts the key there, `secondkey servers use NAME` asks by itself, and the
app's page of the server has **Use This Name for ADDRESS…**. The yes is for that address: if the
broker later gives another one, the name is left out again. It is kept in
`~/.secondkey/ssh_names.json`. A name with the same address in both places needs no question, and
the names SecondKey had when you upgraded stay as they were.

### Bringing servers in from an ssh config

`secondkey import` (or **Add Servers…** in the app) offers the servers of `~/.ssh/config`,
or of another file with `--config`, and the files it includes. What each is comes from `ssh -G
NAME`, as ssh itself would use it; that looks each host name up in DNS, so a name that does not
answer takes a few seconds, and the terminal shows how many entries are done. The app lists the
entries from the files' text at once (`import --list --fast`) and asks ssh only about the ones
you choose (`--only`) when you go on to the keys, saying where ssh's answer differs from the
text, for example a user a `Match` block sets. A `Match` line can name a command that ssh runs while
it reads the file. Your own `~/.ssh/config` is read by ssh as always; another file that has `Match`
or `Include` lines is read as text, without ssh, so nothing in it runs. Then those lines are left
out, and the list says so: check the address and user of what you choose from it. Left out, with the reason shown: patterns, SecondKey's own
entries, a server SecondKey already has (same name, or same address and port), a second name of
one entry, a server behind `ProxyJump` or `ProxyCommand` (SecondKey's `ssh_config` cannot jump
yet), and names SecondKey does not take. A git host (`github.com`, `gitlab.com`, or an entry that
logs in as `git`) is offered with a key of its own, as git (see "Git hosts: GitHub and GitLab").

Servers are proposed in keys by name prefix and login user (`Hetzner2-*` as ubuntu becomes
`hetzner2` or `hetzner2-ubuntu`); `--each`, or **One per Server** in the app, gives each server
a key of its own, and in the app any server's key can be renamed. Servers with different users
can share a key when you give them the same one: the key then names the user for each server
(see "Different users on different servers"). A key that exists gets the new servers, each as
its own user.

What is chosen becomes a plan (`~/.secondkey/import-plan.json`), and the plan is applied in
steps, each of which can be run again with `secondkey import --plan FILE`:

1. The policy, once, as root: `secondkey admin key import FILE` adds the new keys and the new
   servers of existing keys in one change of the policy file, which is written only if all of it
   holds. The terminal runs it with `sudo`; the app through the administrator dialog. Both give
   the plan's hash along (`--sha256`), so root adds the plan you saw: a file that has changed
   since, or that is a link, is refused, and nothing is added. Run by hand without the hash, the
   command prints what it adds.
2. The keys (`--keys`): the local agent makes each new key, and you confirm each with your passkey.
3. The servers (`--install`): your own entry for each server is renamed `NAME-old` (a copy of the
   file as it was is kept beside it; a file that is a link is left alone), `~/.ssh/config` gets
   the `Include` of SecondKey's file if it lacks it, and the key is put on the server through
   `NAME-old`, with your own ssh. From then on `ssh NAME` goes through SecondKey and `NAME-old`
   is your old way in, until you take that away yourself.

Your ssh config is a file any program running as you can change, so import only proposes:
every new key still needs the administrator and a passkey confirmation.

### Not locking yourself out

SecondKey is meant for servers where you keep no standing key, so a key may be your only way in.
`secondkey key delete NAME` therefore first takes this Mac's line off each server with your own
ssh (the same way as `key install`, through the name `~/.ssh/config` has for the server's
address), and only then deletes the key here and on the broker. If your own ssh cannot log in
to a server, it stops and names the server: put a key of your own there first, or name how you
reach it with `key uninstall NAME SERVER --via NAME`; `--force` deletes anyway and leaves the
line, which is harmless once the key is gone. `key rotate NAME` checks the same before it makes
a new key, because the old key stops working at once and the new one is put on the servers with
your own ssh. Both lock the key first, and stop if it cannot be locked, so that the check cannot
pass on SecondKey's own key; and every one of these logins is a fresh connection
(`ControlMaster=no`, `ControlPath=none`), never one shared with an earlier ssh session that may
have used the key. `key uninstall NAME [SERVER]` takes the line off without deleting the key,
also locked first. `setup.sh remove-key`
uses `key delete` and asks before `--force`. **Not protected**: a login that works now says
nothing about tomorrow, and a password login you could type at a terminal counts only when you
run the command at one.

### Deleting a key takes an administrator

A key in the chip has no backup, and an access key kept under one cannot be read back. Every
program you run can talk to the local agent. So once a key is confirmed, the local agent deletes
or replaces it only for an administrator of the Mac, and the same goes for forgetting the access
key or the sign-in to Microsoft it keeps, or storing another access key, or another person's
sign-in, in its place.

You run the same commands: `key delete`, `key rotate`, `aws remove`, `aws add` over another access
key, `azure remove`, `azure signin` as another person, `digitalocean remove`, `digitalocean add` over another token, and `key move-server` when it leaves a key with no server. Each does its checks and its work
on the servers as you, and only its last step through `sudo`, with the installed program
(`secondkey agent-admin`, which takes one of three steps and a key's name, and does nothing else).
`key delete` asks for the password before it takes the key's line off any server: with no
password, nothing has changed. If the last step fails after that, it says that the line is off and
the key still there, and how to finish or put the line back. In the app the administrator dialog
comes last; cancelled, the key's page says the same.

An AI agent has no password to give. It is told that a person has to run the command, before
anything is done.

- **A key you have not confirmed yet** needs no administrator, so a cancelled set-up can be
  cleaned up. The local agent keeps its own note of that, made with the key. The note goes for good
  when the broker first says the key is confirmed, when the key is first unlocked, or when it keeps
  an access key. A broker that is taken over later cannot bring it back.
- **The administrator gets nothing else.** For root the local agent does these three steps: it
  lists no key to root, signs nothing, hands out no credentials and unlocks nothing.
- **Not protected**: a broker that was taken over before a key was ever seen confirmed or
  unlocked can keep calling it unconfirmed, and then any program of yours can delete it. For some
  minutes after you give `sudo` your password, other programs in that terminal may use `sudo`
  too; and if your account may use `sudo` without a password, so may every program of yours.
- **A local agent you run from your own home**, not as a service, asks for no administrator. The
  key's files are then your own, and any program of yours can delete them anyway.

## Where things are on the Mac

| Path | Owner | Contents |
|---|---|---|
| `/Library/SecondKey/bin/` | root | `secondkey` and `secondkey-enclave`; `/usr/local/bin/secondkey` links here |
| `/Library/SecondKey/run/agent.sock` | `_secondkey` | The socket `ssh` and the commands use |
| `/var/db/secondkey/` | `_secondkey`, closed to everyone else | `enrol_key`, `config.toml`, `keys/*.blob`, `keys/*.half` (the agent's half of each password), `keys/*.box` (each key's second chip key, for what is kept under it), `keys/*.unconfirmed` (a new key not seen confirmed yet), `keys/*.sealed` and `keys/*.cloud` (an AWS access key or a sign-in to Microsoft, encrypted, and the Mac's record of whose it is), `approvers.json` (the passkeys this Mac unlocks for, and the other Macs whose Touch ID it accepts), `touchid.json` (the Touch ID keys, if on) and `hosts.json` (the host keys of the servers it has seen) |
| `/Library/SecondKey/etc/policy.toml` | `_secondkey_signer`, closed to everyone else | The policy (single-Mac set-up) |
| `/var/db/secondkey-signer/` | `_secondkey_signer`, closed to everyone else | The broker's halves (or copies locked to passkeys), passkey public keys, the audit log |
| `/Library/SecondKey/run/signer/` | `_secondkey_signer`, group `_secondkey_web` | The signer's two sockets |
| `/Library/SecondKey/app.cdhash` | root | The code hash of `/Applications/SecondKey.app`, for the local agent to know the app by |
| `/Library/LaunchDaemons/dev.secondkey.*.plist` | root | Start the services at boot and restart them |
| `/var/log/secondkey-*.log` | each service | Service logs |
| `~/.secondkey/` | you | `ssh_config`, `ssh_names.json` (names you let SecondKey take), `known_hosts`, `keys/*.pub`, `azure/NAME/` (the folder `az` keeps for a key for Azure: your subscriptions and its settings). Nothing secret |

`packaging/macos/service.sh install --broker URL --name NAME` installs only the local agent, for
use with a broker elsewhere; `remove` and `purge` work as for the set-up script.

For development, `secondkey agent` also runs from your own home with no installation. That is
what `test/e2e/enclave.sh` uses, with the agent and the commands in separate directories. It does
not give the protection described above.

## Testing

| | What it covers |
|---|---|
| `test/e2e/enclave.sh` | 613 checks on the real chip with a software passkey and two throwaway `sshd`s: create, confirm (keeping the half with the broker, and only with the passkeys in the same tap), the chip refusing the broker's half alone, the Mac refusing to unlock with no list of passkeys and on a passkey it does not accept, a login as another user and a signature that is no login refused, a broker that swaps two servers' addresses, `trust host`, `secondkey ssh` unlocking one server and connecting, unlock, new halves at each unlock, `ssh` and `scp`, the pages, a server check without unlocking, adding and removing a server, expiry, an unlock for one server that the other then refuses, a key with another user on its second server refusing a login there as the first one's, the MCP tools, a login outside an unlock found and dismissed, adding a passkey with the Mac's code and giving it a copy, a grant opened by the approver, revoke, deny, `lock`, limits, both kinds of key from before the split unlocking and being split, rotation, taking a key off its servers and refusing a delete or rotation your own ssh could not reach, a locked key for git asking once for two logins at the same time and not again right after a denial. An iPhone, as a software phone: pairing, a passkey allowing it, approving and denying with its keys, approving one server and the other then refused, with Activity saying so, reading the keys and Activity, locking a key with a tap, and its app asking to be told, with the relay's own code in Node and a stand-in for Apple receiving the fixed words; then the same phone with the Mac's own address dead, reaching the Mac only through that relay, the chip unlocking on its approval there, and the way switched off and on at the console. No containers, no root. `TK_NOBOX=1` runs it with a passkey that cannot derive a secret (570 checks). `SK_WORK=/short/path` gives it another work directory, for a checkout whose path is too long for a Unix socket. `STOP_AT=servers` leaves it running to look at the pages |
| `go test ./...` | The agent's own check of an approval, case by case: no list, an unknown passkey, a signature for other text, another request's one-time key, a different reason, a longer time, a server not asked for, a stale unlock from the phone, users that differ by server and users written any other way than the one way. Replies from the broker with hostile names, addresses and ids, and what reaches `ssh_config`. Host keys remembered, changed and swapped, against SSH servers in the test. Everything the approval page shows being in the request hash. The host script with two similar key names. The signer's side: only a half ever reaches the broker or the page, new halves only under a live unlock and only to the passkey keys on record, keys from before the split converting, a password goes only to the approved request's one-time key, the page refusing a swapped recipient, no passkey secret asked at sign-in, a passkey added only with the console's code, a key is never a rule mode, rotation ends grants, one state per key on the first page, servers added on the pages, sign-ins kept across a restart. The local agent putting halves together. `box.js` run in Node against the Go code. Also every page in every state. For the iPhone: a software phone (`internal/phone/softphone`) against the signer and the local agent, case by case (no approval before a passkey allowed it, a pairing code that works once, a frame taken once, a signature tried once and only for the request and action it names, never a longer time, fewer servers only of those asked and a signature for all of them not counting for fewer or the reverse, Touch ID still only on every server asked, no certificate, a text that is not for the request shown is not signed, the copy and the answer for a key kept only with passkeys), everything a phone is sent of a request being in its hash, and the Swift package the app is built on (`swift/SecondKeyProtocol`) built with `swiftc` and run against the signer, skipped where there is no `swiftc`. For the app's notifications: a phone is woken only once a passkey allowed it and its app asked, the front end sends the relay a push address and a kind and nothing of the request, and the relay itself (`relay/`), with its own tests, run in Node against the front end's call with a stand-in for Apple, skipped where there is no `node`. For the way through the relay: the front end listens only while the signer says to (a phone paired or a pairing code out, and the policy allows it), a pass opens only its own key's mailbox and only for minutes, in Go and against the relay's own check, a software phone that reaches only the relay pairs and calls through the real signer, a frame sent twice or changed is refused and a kept answer is not taken, nobody without the signer's pass listens, and the WebSocket client (`internal/wsock`) against a server in the test |
| `go test ./packaging/macos` | The installer and the release build, with a release key made for the test and stand-ins for `sudo` and `installer`: a package, manifest or key changed while the password is typed, an old release offered as the newest, the version the Pages workflow writes in, a file no commit has, a Go that is too old, and `PATH` and start-up files under `sudo`. **Not covered:** the real `sudo`, the real installer and a real release |
| `test/app/run.sh` | The menu bar app, with no agent, chip or root: its JSON against the Go types (every field the local agent sends is read or named as ignored, with why; every field of its requests reaches the agent), through a Go program on a real ssh-agent socket; what it asks of a fake local agent and shows of the answers (refresh, Lock, Withdraw, Lock all, an agent that errs, is missing or hangs up, the notifications it would show); the Touch ID steps up to the chip (the window opening once by itself, a shorter time asking for a new prompt, a cancelled wait, the agent refusing a touch, Deny); what it would run as root, in a terminal, on another Mac over ssh or as you, refused before any dialog when a value is not plain; the servers of a request as ranges; and every view the `app-ui` skill knows drawn offscreen, light and dark, as not blank. **Not covered:** the chip and the fingerprint (`TouchID.make`, `TouchID.approve`, `LAAuthenticationView`), clicks, what a view looks like, sheets over the window, the administrator dialog and the terminal window themselves, and the real agent's socket |
| `test/e2e/demo.sh enclave` | The demo estate with two hosts that take a plain key, approvals from a phone. Uses the service if it is installed |
