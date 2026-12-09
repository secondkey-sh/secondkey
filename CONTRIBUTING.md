# Contributing

Thank you for looking. SecondKey is a prototype, so expect things to move.

## Before you start

- Read [AGENTS.md](AGENTS.md). Its rules are the product: a change that breaks one is wrong
  even if the tests pass.
- For anything larger than a small fix, open an issue first and say what you want to change
  and why.
- Report security problems privately, as [SECURITY.md](SECURITY.md) says, not in an issue.

## Building and testing

The commands are in [AGENTS.md](AGENTS.md#build-and-test). Run all four test commands before
you send a change, and `gofmt` everything. Most of it needs a Mac with Apple silicon; the
certificate end-to-end test needs a Docker engine.

## Style

- Go, standard library first. A new dependency needs a reason.
- Comments say why, not what. Error messages say, in plain words, what to do next.
- Tests are named as sentences about behaviour.
- Docs and page text use short sentences and the user's words.
- When behaviour changes, update the docs and the README in the same change.

## Licensing of contributions

SecondKey is under the [Functional Source License](LICENSE.md) (FSL-1.1-ALv2). By sending a
change you agree that it is your own work, or that you have the right to submit it, and that
it is licensed under the same terms as the project, including the Apache 2.0 future license.
Sign off each commit to say so (`git commit -s`), as in the
[Developer Certificate of Origin](https://developercertificate.org).
