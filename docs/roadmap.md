# Roadmap

What warden intends to work on over the next year, written in December 2026. It
comes from the [open issues](https://github.com/caldrin-dev/warden/issues), which
are always more current than this page.

**This can change.** warden has one maintainer, and these are intentions rather
than promises, with no dates and in no fixed order. Security fixes come first
whenever they are needed.

Much of the earlier roadmap is done, such as packaged CLI binaries, running
without Docker or 1Password, Git, commit signing and `gh` for agents, and
fuzzing: the [changelog](../CHANGELOG.md) says what has landed.

## Easier to set up and to approve

- [#247](https://github.com/caldrin-dev/warden/issues/247) A skill for the
  owner: add a host, an API or a repository to warden
- [#248](https://github.com/caldrin-dev/warden/issues/248) Doctor: check each
  repository's GitHub and release setup on GitHub's side
- [#207](https://github.com/caldrin-dev/warden/issues/207) Stop every CLI
  upgrade from stopping the agent at a Keychain prompt
- [#75](https://github.com/caldrin-dev/warden/issues/75) Approve without
  Tailscale
- [#149](https://github.com/caldrin-dev/warden/issues/149) Native iPhone, iPad
  and Apple Watch app to approve requests

## GitHub and releases

- [#256](https://github.com/caldrin-dev/warden/issues/256) Owner-only GitHub
  steps as warden requests, such as dismissing code-scanning alerts and rerunning
  workflows
- [#258](https://github.com/caldrin-dev/warden/issues/258) Name the repository
  and tag inside the signed release manifest

## Tighter grants and separation

- [#35](https://github.com/caldrin-dev/warden/issues/35) Make revoking a
  certificate grant effective on the target
- [#49](https://github.com/caldrin-dev/warden/issues/49) Use a grant only for the
  task it was approved for
- [#186](https://github.com/caldrin-dev/warden/issues/186) Run agents as a
  separate macOS user
- [#188](https://github.com/caldrin-dev/warden/issues/188) Single-command SSH
  grants, and the owner's account as a relay target
- [#231](https://github.com/caldrin-dev/warden/issues/231) Run commands as the
  owner on the agent's own Mac through warden SSH

## AWS

What the [AWS support](aws.md) does not do yet:

- Hand a session a credential, as a separate mode that you approve on its own
- Let the tool use local files, such as `aws s3 cp` to a path and `sync` with a
  folder
- Send uploads over 1 MiB
- Run the launcher on Linux

## Assurance and project health

Show the work that a tool asking for trust should show.

- [#93](https://github.com/caldrin-dev/warden/issues/93) OpenSSF badges: Baseline
  Level 2, Passing and Silver
- [#102](https://github.com/caldrin-dev/warden/issues/102) A continuity plan if
  the maintainer becomes unavailable
