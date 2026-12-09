# Security

SecondKey is a prototype and has not had a security review. Do not rely on it to protect
production systems yet. The known limits are written down in
[docs/enclave-keys.md](docs/enclave-keys.md#what-it-protects-against) and in the README; a
report of something listed there as not protected is still welcome if you see a way to fix it.

## Reporting a vulnerability

Please do not open a public issue. Use **Report a vulnerability** on the repository's
**Security** tab on GitHub, which reaches the maintainer privately.

Say what you found, which version (`secondkey version`, or the commit), and the steps to show
it. You will get an answer within a week. Once a fix is released, the advisory is published
with your name, unless you would rather it were not.

## What counts

Anything that breaks one of the rules in [AGENTS.md](AGENTS.md#rules-that-must-keep-holding)
is a vulnerability, for example:

- an SSH login, or AWS credentials, without a passkey or Touch ID approval for that exact
  request;
- a broker or front end that was taken over making the Mac unlock a key, or write something it
  did not check into `ssh_config`;
- an unlock password, or a half of one, reaching anything other than what the rules allow;
- a secret in a log, a notification or a command line.

Malware running as root on the Mac is an accepted risk and is out of scope.
