# Prototype: installing the service on macOS

The question: can a root installer place a launch daemon's programs outside the app, run it
under a macOS user of its own with a second user for the database, and replace it in place
at an update?

**Yes, with one weakness left.** With System Integrity Protection on, another user of the Mac,
an administrator without `sudo` included, could not read the service's data, change its
programs, debug it, stop it or restart it. Updates ended on the old or the new version at every
point where they were killed. **What is left: any local user can make the service's next start
come up suspended**, and the prototype recovers from that during an update only.

Run on 2026-12-31 in a macOS 27.3 virtual machine on Apple silicon, in two rounds. The first ran
with System Integrity Protection off and left gaps. The second changed the prototype and ran with
it on. Results are from the second round unless they say otherwise. The names are the prototype's
(`WardenProto`, `dev.wardenproto.*`). The product will use its own. Limits:

- The database was a stand-in: a small program under the second user, with a socket and a
  marker file. PostgreSQL was tested [apart](postgres.md).
- The packages and programs were signed ad hoc. Nothing was signed with a Developer ID or
  notarized.

## Isolation from the Mac's other users

Tried as an administrator without `sudo` and as an ordinary user, with Developer Mode on.

| Check | Result |
|---|---|
| Read the service's or the database's data and logs | Refused |
| Write, rename or replace a program, a plist, a script or the `current` link | Refused |
| Debug a daemon or read its memory (`task_for_pid`, `lldb`, `vmmap`, `sample`, `heap`, `leaks`, `gcore`) | Refused. Most of these tools worked on a process of the tester's own, so the refusal is between users |
| Stop, restart, disable or reconfigure a daemon with `launchctl` | Refused. In the first round, with System Integrity Protection off, any local user could restart them |
| Connect to the database's socket | Refused by the permissions of the directory and the file |
| Connect to the control socket | The installing administrator can. An ordinary user cannot |
| Use an empty password on the daemons' accounts | Refused. See [Users and groups](#users-and-groups) |

**The weakness: a suspended start, which is a denial of service.** Any local user can arrange, without `sudo`, for a daemon's next
start to come up suspended. launchd then lists it as running and it answers nothing. That user
cannot force the restart, so it waits for a crash or an update. A reboot clears it, and so does
root. The way to do it is left out of this page on purpose.

The prototype's `activate` daemon looks for suspended daemons while it switches versions, and
resumes them. An update succeeded while an ordinary user tried this more than 1,300 times. **After a
crash outside an update nothing looks.** The service was seen to come back suspended after such a
crash and to answer nothing, on the build before `activate` learned to resume it. The later build
changes nothing in that case, and was not tried. The
[design](../../superpowers/specs/2026-12-31-first-time-setup-design.md#the-service-on-macos) answers
with a supervisor owned by root, which watches for this all the time and resumes the service, and
with an alert to the phone. Neither was built.

## Installing and updating: what was checked

| Check | Result |
|---|---|
| Reboot with nobody logged in (first round) | Both daemons came back, and the service answered |
| An ordinary update, and one with changed plists | New version running, the secret and the database's marker unchanged |
| An older package over a newer version | Refused, from a shell and in the Installer app, with a message that names both versions |
| Installer killed before it hands over | The install fails, and the old version keeps running |
| Installer killed after it hands over | The new version runs, although the installer reported a failure |
| `activate` killed at 5 points of an update with changed plists | It ran again and finished. New version, data intact |
| A new version that exits at once | After about 20 s the old version was put back, and the installer said so |
| `activate` killed at 2 points while it puts the old version back | It ran again and finished. Old version running |
| Reboot, or power cut, at 4 points of a switch | The switch, or the way back, finished at boot. Data intact |
| Uninstall (first round) | No program, plist, process, user, group, socket or package receipt left. For the one trace, see [Uninstalling](#uninstalling) |

During a switch the service is briefly stopped. Each kill was logged by the point it hit, so these
tests are known to have hit it.

## The layout

```text
/Library/WardenProto/                      root:wheel 0755
  current -> releases/<ver>-<epoch>        symbolic link, swapped by rename(2)
  releases/<ver>-<epoch>/bin/{protod,protodb,protoctl}   root:wheel 0755
  releases/<ver>-<epoch>/{*.plist,version.plist,VERSION,SHA256SUMS,activate,uninstall,lib.sh}
  libexec/{activate,uninstall,lib.sh}      root:wheel, copied from the live release
  data/service/                            _wardenproto:_wardenproto 0700 (the secret)
  data/db/                                 _wardenprotodb:_wardenprotodb 0700
  run/control/control.sock                 root:_wardenprotoctl 0660
  run/db/                                  _wardenprotodb:_wardenproto 0750
  run/db/db.sock                           _wardenprotodb:_wardenproto 0660
  log/{service,db}/                        each daemon's user, 0700
  pending, result                          root: the state of a switch
```

`/Library` belongs to `root:wheel` and survives macOS updates. An administrator without `sudo`
could not write in the prototype's tree. That comes from root owning every file and directory in
it: the first round saw the same with System Integrity Protection off. `/Library/Application
Support` and `/usr/local` belonged to root in the virtual machine too, so the choice between them
and a directory of its own is one of tidiness. **`/Applications` is different: the administrator
could write there without `sudo`**, which rules out the app's own folder.

One directory per release and a `current` link make the switch atomic and keep the previous
release to go back to.

## Users and groups

Each daemon's user is an account that has never had a password. The order matters:

```sh
dscl . -create /Users/<name> Password "*"
dscl . -create /Users/<name> RealName "<name>"
dscl . -create /Users/<name> IsHidden 1
dscl . -create /Users/<name> UserShell /usr/bin/false
dscl . -create /Users/<name> NFSHomeDirectory /var/empty
dscl . -create /Users/<name> PrimaryGroupID <id>
dscl . -create /Users/<name> UniqueID <id>
```

- **`Password "*"` comes first and `UniqueID` last.** The name does not resolve until the last line,
  so the account never exists with a usable password. The result looks like macOS's own `_www`.
- **Do not use `sysadminctl -roleAccount`.** It stores a hash of the empty password. An ordinary user
  could then change the account with an empty password, though `su` and `ssh` still refused it. The
  first round used it and removed the hash afterwards, which leaves a moment where it works.
- **The name starts with `_` and the ID is from 450 to 499**, the range macOS keeps for such
  accounts. The prototype took the highest free ID, the same for the user and its group.
- With this recipe an empty password was refused by `dscl`, `su`, `login`, `ssh`, `passwd`, `chsh`
  and `sudo`.
- **The control group** is made with `dseditgroup -o create`. The built-in `admin` group is
  nested in it (`dseditgroup -o edit -a admin -t group _wardenprotoctl`), and the installing
  user is added. Every administrator can therefore reach the control socket. The service
  checks its peer again with `getpeereid` and `mbr_check_membership`, which follows nested
  groups. It was seen to accept an administrator. Its refusal was never reached, as the socket's
  permissions refused first.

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

## How a switch works

A third launch daemon, `activate`, runs as root and does the switch. The installer prepares
the files and hands over to it, so the switch goes on if the installer dies. Its plist has
`RunAtLoad`, and a `KeepAlive` with a `PathState` on the `pending` file: **launchd runs it again for
as long as a switch is unfinished.**

1. The package's `installation-check` and then `preinstall` refuse a package older than the
   installed version. The check is JavaScript, which can read a property list
   (`system.files.plistAtPath`) and not a text file, so each release carries a `version.plist`.
   `preinstall` also waits for a switch in progress.
2. The package's files land in `/Library/WardenProto/staging/<ver>/`.
3. `postinstall` checks `SHA256SUMS`, creates users, groups and directories where they are
   missing, moves the files to `releases/<ver>-<epoch>`, and copies the scripts to `libexec`.
   It writes `pending` with the new and the old release, starts `activate`, and waits for
   `result`. It fails unless `result` is `ok` with the new release.
4. `activate` points `current` at the new release: a temporary link, then `mv -fh`. For the
   database, then the service, it writes the plist and restarts the daemon: `launchctl
   kickstart -k` if the plist is unchanged, otherwise `bootout`, `enable` and `bootstrap`. It
   then asks the service, through the control socket, for its version and whether it reaches
   the database.
5. If the service answers, `activate` writes `ok`, removes `pending` and deletes older releases. If
   not, it points `current` back at the old release, restarts it, and writes `failed` with the
   release that now runs. It deletes the bad release only once `pending` is gone, so that `pending`
   never names a release that is missing.

**The installer can report a failure for a switch that then succeeds,** because `activate`
goes on without it. `result` says what happened. The installer's own exit does not.

## What the user sees

- **The administrator's password, once per install or update.** Seen: "Installer is trying to
  install new software. Enter your password to continue".
- **An older package** is refused with "A newer version is installed", and only a **Close** button.
- **Background items.** From Apple's documentation: the daemon appears in **System Settings >
  General > Login Items & Extensions**, under the app's name when `AssociatedBundleIdentifiers` is
  set, and **the user can turn it off there, which stops it.** A stopped service cannot report this
  itself, so something else has to notice. A notice about background activity was on screen during
  the test, but it named the maker of the virtual machine's image and was there before the install
  finished. It is no evidence of what the product's notice will say.
- **Gatekeeper was not tested.** The package was opened from a local path. By Apple's documentation, a
  downloaded package needs a Developer ID and notarization to open without a block.

## Registering the daemon from the app instead

Apple's `SMAppService` was compared by reading, not run.

- The program and the plist stay inside the app: `Contents/Resources/<daemon>`, named by
  `BundleProgram`, and `Contents/Library/LaunchDaemons/<id>.plist`.
- An administrator approves the daemon in System Settings, and it does not start before that.
  An update would then need no password.
- **The daemon's program is in the app's folder, which an administrator's session can change.**
  An agent that runs as the owner is the case this has to stop. Nothing was found that protects the
  app's folder beyond the signature check at launch.

The root installer and `/Library` stay the better choice. Their cost is the administrator's
password at each update.

## Uninstalling

The uninstaller stops the daemons and removes the plists, the tree, the users, the groups and
the package receipt. launchd keeps an `enabled` entry for each label. That is the default
state, no `launchctl` command removes it, and it has no effect.

## Not tested

- Recovering from a suspended start outside an update, and the supervisor and alert that do it.
- Both daemons' own refusal of a wrong peer: the permissions in front of it refused first.
- Developer ID signatures, notarization and Gatekeeper. The entry in Login Items, and turning the
  daemon off there.
- PostgreSQL in place of the stand-in, and a switch that also migrates a database.
- A new version that starts and then misbehaves. Only one that exits at once was tried.
- Intel Macs, and macOS versions other than 27.3.
