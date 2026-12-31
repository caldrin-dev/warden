# Prototype: installing the service on macOS

The question: can a root installer place a launch daemon's programs outside the app, run it
under a macOS user of its own with a second user for the database, and replace it in place
at an update?

**Partly proven. A second round of tests is running.** Installing, an ordinary update and
uninstalling worked. **That the service is isolated from other users of the same Mac is not
proven**, and neither is every interrupted update, nor going back to an old release.

Run on 2026-12-31 in a macOS 27.3 virtual machine on Apple silicon. The names are the
prototype's (`WardenProto`, `dev.wardenproto.*`). The product will use its own. Limits:

- **System Integrity Protection, Gatekeeper and FileVault were off** in the image, and `sudo`
  asked for no password. Nothing was run with them on, so nothing here says what they change.
- The database was a stand-in: a small program under the second user, with a socket and a
  marker file. PostgreSQL was tested [apart](postgres.md).
- The packages and programs were signed ad hoc. Nothing was signed with a Developer ID or
  notarized.
- Packages were installed with `installer` from a shell. No prompt, notice or settings screen
  was seen.

## What was seen to work

All of it with the protections above off.

| Check | Result |
|---|---|
| An administrator without `sudo`, and an ordinary user, read the service's or the database's data | Refused |
| The same two write, rename or replace a program, a plist or the `current` link | Refused |
| The same two debug a daemon or read its memory (`task_for_pid`, `lldb`, `vmmap`, `sample`, `heap`, `leaks`, `gcore`) | Refused, with Developer Mode on. Root can, as expected |
| The same two connect to the database's socket | Refused by the permissions of the directory and the file |
| Connect to the control socket | The installing administrator and members of the control group can. An ordinary user cannot |
| Reboot with nobody logged in, twice | Both daemons came back. The service's answer was checked the first time only |
| 2.0.0 installed over a running 1.0.0, with the same plists | New version running, the secret and the database's marker unchanged |
| 2.1.0, with changed plists, over 2.0.0, not interrupted | The new environment was live |
| 1.0.0 over 2.1.0 | Refused by `preinstall`. 2.1.0 kept running |
| Installer killed after the files were copied | The old version kept running |
| Installer killed after the hand-off to `activate` | The new version ran |
| Uninstall | No program, plist, process, user, group, socket or package receipt left. For the one trace, see [Uninstalling](#uninstalling) |

## What failed or is not proven

- **Any local user could restart the daemons,** an ordinary user without `sudo` included, and
  could disrupt the service. The refusals above are about reading and changing it, not about
  keeping it running.
- **A role account accepted an empty password** until the installer removed its blank hash, and
  an ordinary user could use that to change the account. See [Users and
  groups](#users-and-groups).
- **An update killed while it changes the plists was not tested.** As built, a kill between
  unloading a daemon and loading it again could leave it unloaded until a reboot, or until
  `activate` runs again.
- **Going back to the old release was not run.** The code exists. A broken 3.0.0 was built for
  the test and never installed.
- **The package's own check for an older version does not work.** It is JavaScript in the
  package's distribution file, and it let the older package through. Only `preinstall` refused.
- **The database daemon's check of its peer was not tested.** Only the permissions in front of
  it were.

## The layout

```text
/Library/WardenProto/                      root:wheel 0755
  current -> releases/<ver>-<epoch>        symbolic link, swapped by rename(2)
  releases/<ver>-<epoch>/bin/{protod,protodb,protoctl}   root:wheel 0755
  releases/<ver>-<epoch>/{*.plist,VERSION,SHA256SUMS,activate,uninstall,lib.sh}
  libexec/{activate,uninstall,lib.sh}      root:wheel, copied from the live release
  data/service/                            _wardenproto:_wardenproto 0700 (the secret)
  data/db/                                 _wardenprotodb:_wardenprotodb 0700
  run/control/control.sock                 root:_wardenprotoctl 0660
  run/db/                                  _wardenprotodb:_wardenproto 0750
  run/db/db.sock                           _wardenprotodb:_wardenproto 0660
  log/{service,db}/                        each daemon's user, 0700
  pending, result                          root: the state of a switch
```

`/Library` belongs to `root:wheel`, an administrator cannot write there without
authenticating, and it survives macOS updates. An administrator's session can change the app's
own folder, which rules that out. `/Library/Application Support` (`root:admin`, not writable by
the group) and `/usr/local` (`root:wheel`) were not writable by an administrator in the virtual
machine either, so the prototype gives no reason of that kind against them. Homebrew can change
who owns `/usr/local`, which was not looked at here.

One directory per release and a `current` link make the switch atomic and keep the previous
release to go back to.

## Users and groups

Each daemon's user is a role account:

```sh
sysadminctl -addUser <name> -UID <id> -GID <id> -roleAccount -home /var/empty -shell /usr/bin/false
dscl . -create /Users/<name> IsHidden 1
```

- **The name starts with `_` and the ID is from 450 to 499.** `sysadminctl` refuses anything
  else, and exits 0 when it refuses. Check afterwards that the account exists. The prototype
  took the highest free ID, the same for the user and its group.
- **The account is created with a blank password hash, which is a real hole.**
  `dscl . -authonly <name> ""` accepts it, and an ordinary user could change the account with
  it. `su` and `ssh` were seen to refuse it. The test of `login` was inconclusive. The installer
  has to remove the hash before anything else can use the account:

  ```sh
  dscl . -delete /Users/<name> AuthenticationAuthority
  dscl . -delete /Users/<name> dsAttrTypeNative:ShadowHashData
  dscl . -create /Users/<name> Password "*"
  ```

  The account then answers `eDSAuthMethodNotSupported`, as `_www` does, and `dscl` refuses the
  empty password. Changing the account that way was not tried again afterwards.
- **The control group** is made with `dseditgroup -o create`. The built-in `admin` group is
  nested in it (`dseditgroup -o edit -a admin -t group _wardenprotoctl`), and the installing
  user is added. Every administrator can therefore reach the control socket. The service
  checks its peer again with `getpeereid` and `mbr_check_membership`, which follows nested
  groups.

## The launch daemons

The plists are `/Library/LaunchDaemons/dev.wardenproto.*.plist`, `root:wheel`, 0644. The
service and the database each have:

| Key | Value |
|---|---|
| `Program` | An absolute path under `current/bin` |
| `UserName`, `GroupName` | The daemon's own user |
| `RunAtLoad`, `KeepAlive` | True |
| `ThrottleInterval` | 1 |
| `Umask` | `077` |
| `AssociatedBundleIdentifiers` | The app's bundle ID, so that System Settings names the app |

The service's plist also declares the control socket. launchd creates it, owned by root, and
the service takes it with `launch_activate_socket("control")`:

| Key under `Sockets` > `control` | Value |
|---|---|
| `SockPathName` | `/Library/WardenProto/run/control/control.sock` |
| `SockPathGroup` | The number of the control group |
| `SockPathMode` | `432`, which is 0660: a plist has no octal numbers |

A plist cannot name the group, and its number differs from one Mac to the next. It is written
into the plist at install time with `plutil -replace`.

The database binds its own socket instead, as only the service's user may reach it and
administrators may not.

## Installing and updating

A third launch daemon, `activate`, runs as root and does the switch. The installer prepares
the files and hands over to it, so the switch goes on if the installer dies.

1. `preinstall` refuses a package older than the installed version, and clears an old
   `staging/`.
2. The package's files land in `/Library/WardenProto/staging/<ver>/`.
3. `postinstall` checks `SHA256SUMS`, creates users, groups and directories where they are
   missing, moves the files to `releases/<ver>-<epoch>`, and copies the scripts to `libexec`.
   It writes `pending` with the new and the old release, starts `activate`, and waits for
   `result`. It fails unless `result` is `ok` with the new release.
4. `activate` points `current` at the new release: a temporary link, then `mv -fh`. For the
   database, then the service, it writes the plist and restarts the daemon: `launchctl
   kickstart -k` if the plist is unchanged, otherwise `bootout`, `enable` and `bootstrap`. It
   then asks the service, through the control socket, for its version and whether it reaches
   the database. If that fails, it points `current` back at the old release, restarts it and
   writes `failed`.

**The installer can report a failure for a switch that then succeeds,** because `activate`
goes on without it. `result` says what happened. The installer's own exit does not.

Two points need work in the real installer:

- **Nothing runs `activate` again after it is killed.** Its plist has only `RunAtLoad`, so
  launchd runs it at the next boot and not before. `pending` still names the switch, so another
  run should finish it. That was not tested.
- **Going back to the old release** is written and was never run.

## What the user should see

None of this was seen. The first point comes from Apple's documentation. The others are
expectations.

- **Background items.** The daemon appears in **System Settings > General > Login Items &
  Extensions**, under the app's name when `AssociatedBundleIdentifiers` is set. **The user can
  turn it off there, which stops the daemon.** A stopped service cannot report this itself, so
  something else has to notice. macOS may also show a notice once.
- **The administrator's password, once per install or update,** as the package installs for the
  whole Mac and runs scripts as root.
- **Gatekeeper** should block a double-clicked package without a Developer ID, and should not
  block one that is signed with a Developer ID Installer certificate and notarized.

## Registering the daemon from the app instead

Apple's `SMAppService` was compared by reading, not run.

- The program and the plist stay inside the app: `Contents/Resources/<daemon>`, named by
  `BundleProgram`, and `Contents/Library/LaunchDaemons/<id>.plist`.
- An administrator approves the daemon in System Settings, and it does not start before that.
  An update would then need no password.
- **The daemon's program is in the app's folder, which an administrator's session can change.**
  An agent that runs as the owner is the case this has to stop. No protection of the app's
  folder that would stop it was found, which is an inference and not a test.
- Developers report unreliable updates of such daemons. This comes from summaries of forum
  threads, not from Apple's documentation.

The root installer and `/Library` stay the better choice on that reasoning. Their cost is the
administrator's password at each update.

## Uninstalling

The uninstaller stops the daemons and removes the plists, the tree, the users, the groups and
the package receipt. launchd keeps an `enabled` entry for each label. That is the default
state, no `launchctl` command removes it, and it has no effect.

## Not tested

- Everything under [What failed or is not proven](#what-failed-or-is-not-proven).
- System Integrity Protection, Gatekeeper and FileVault on.
- Developer ID signatures and notarization.
- Double-clicking the package, and every prompt and notice on screen.
- PostgreSQL in place of the stand-in, and a switch that also migrates a database.
- Intel Macs, and macOS versions other than 27.3.
