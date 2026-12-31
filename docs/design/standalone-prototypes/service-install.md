# Prototype: installing the service on macOS

The question: can a root installer place a launch daemon's programs outside the app, run it
under a macOS user of its own with a second user for the database, and replace it in place
at an update?

**Yes.** Run on 2026-12-31 in a macOS 27.3 virtual machine on Apple silicon. The names are the
prototype's (`WardenProto`, `dev.wardenproto.*`). The product will use its own.

Three limits on that answer:

- The database was a stand-in: a small program under the second user, with a socket and a
  marker file. PostgreSQL was tested [apart](postgres.md).
- The packages and programs were signed ad hoc. Nothing was signed with a Developer ID or
  notarized.
- Packages were installed with `installer` from a shell. What a person sees on screen comes
  from Apple's documentation, unless this page says otherwise.

## What was checked

| Check | Result |
|---|---|
| An administrator without `sudo`, and an ordinary user, read the service's or the database's data | Refused |
| The same two write, rename or replace a program, a plist or the `current` link | Refused |
| The same two debug a daemon or read its memory (`task_for_pid`, `lldb`, `vmmap`, `sample`, `heap`, `leaks`, `gcore`) | Refused, with Developer Mode on. Root can, as expected |
| The same two connect to the database's socket | Refused |
| Connect to the control socket | The installing administrator and members of the control group can. An ordinary user cannot |
| Two reboots with nobody logged in | Both daemons came back, and the service answered |
| 2.0.0 installed over a running 1.0.0 | New version running, the secret and the database's marker unchanged |
| 2.1.0, with changed plists, over 2.0.0 | The new environment was live |
| 1.0.0 over 2.1.0 | Refused. 2.1.0 kept running |
| An install killed at three points | The service ended on the old or the new version, never on neither |
| Uninstall | No program, plist, process, user, group, socket or package receipt left. For the one trace, see [Uninstalling](#uninstalling) |

System Integrity Protection was off in the virtual machine's image. The refusals above are
between users and did not depend on it, but they were not repeated with it on.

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
authenticating, and it survives macOS updates. Three other places fail that test:

- `/Library/Application Support` is `root:admin`.
- `/usr/local` is writable by an administrator where Homebrew uses it.
- An administrator's session can change the app's own folder.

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
- **The account is created with a blank password hash.** `dscl . -authonly <name> ""` accepts
  it. `su`, `ssh` and `login` still refuse it, because PAM allows no empty password. Remove it
  all the same:

  ```sh
  dscl . -delete /Users/<name> AuthenticationAuthority
  dscl . -delete /Users/<name> dsAttrTypeNative:ShadowHashData
  dscl . -create /Users/<name> Password "*"
  ```

  The account then answers `eDSAuthMethodNotSupported`, as `_www` does.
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

Two points need care in the real installer:

- **What runs `activate` again after it is killed.** `pending` still names the switch, so
  running it again finishes the job, and the test ended on the new version. The prototype's
  notes credit `KeepAlive`. Its plist, as kept, has only `RunAtLoad`, which would run it at the
  next boot. Set this on purpose, and test it again.
- **Going back to the old release.** A deliberately broken 3.0.0 was built to test it, and no
  result was recorded. Treat it as not tested.

## What the user sees

- **The administrator's password, once per install or update.** macOS's Installer asks for it,
  because the package installs for the whole Mac and runs scripts as root.
- **Gatekeeper.** A package without a Developer ID is blocked when it is double-clicked. With a
  Developer ID Installer certificate and notarization there should be no such block. Neither
  case was tried.
- **Background items.** The daemon appears in **System Settings > General > Login Items &
  Extensions**, under the app's name when `AssociatedBundleIdentifiers` is set, and macOS may
  show a notice once. **The user can turn it off there, which stops the daemon.** That is true
  of every background daemon since macOS 13. A stopped service cannot report this itself, so
  something else has to notice.

## Registering the daemon from the app instead

Apple's `SMAppService` was compared from its documentation, not run.

- The programs and plists stay inside the app: `Contents/Resources/<daemon>`, named by
  `BundleProgram`, and `Contents/Library/LaunchDaemons/<id>.plist`.
- An administrator approves it once in System Settings, for all the app's helpers. Until then
  `register()` leaves the daemon unstarted (`kSMErrorLaunchDeniedByUser`). There is no password
  at each update.
- **The daemon's program is then in the app's folder, which an administrator's session can
  change.** The launch-time signature check does not stop someone who edits the program and
  signs it again. An agent that runs as the owner is the case this has to stop.
- Developers also report unreliable updates of such daemons: races between unregistering and
  registering, and items stuck on "requires approval".

The root installer and `/Library` stay the better choice. Their cost is the administrator's
password at each update.

## Uninstalling

The uninstaller stops the daemons and removes the plists, the tree, the users, the groups and
the package receipt. launchd keeps an `enabled` entry for each label. That is the default
state, no `launchctl` command removes it, and it has no effect.

## Not tested

- Developer ID signatures and notarization.
- Double-clicking the package, and every prompt and notice on screen.
- PostgreSQL in place of the stand-in, and a switch that also migrates a database.
- Going back to the old release when the new one does not answer.
- System Integrity Protection on. Intel Macs, and macOS versions other than 27.3.
