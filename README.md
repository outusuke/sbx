# sbx

Run a program in a [bubblewrap](https://github.com/containers/bubblewrap) sandbox. No profiles: the system is read-only, your real home is hidden, and the program gets a private home.

```
sbx firefox
sbx --net=none --here python3 script.py
```

`sbx-gui` is an optional GTK4/libadwaita editor for the settings files.

![sbx window](docs/screenshot.png)

## Install

Needs Linux, Python 3.8+ and `bubblewrap` (0.8+ unless `userns=1`).
Optional: GTK 4 + libadwaita 1.5 + PyGObject (GUI), `xdg-dbus-proxy`, `pasta` (`net_private`), `systemd-run` (limits), `unsquashfs` (AppImages), `squashfuse` and `fuse3` (`install --compressed`). `sbx doctor` says which setting needs what.

Packages for Debian/Ubuntu, Fedora and Arch are attached to each [release](https://github.com/outusuke/sbx/releases):

```
sudo apt install ./sbx_*_all.deb
sudo dnf install ./sbx-*.noarch.rpm
sudo pacman -U sbx-*-any.pkg.tar.zst
```

A package also installs the man page, the completions, the `sbx-gui` app-menu entry and "Install in sbx" (right-click a folder, archive or AppImage, Open With Other Application). It needs no setup commands. If you installed by hand before, the package warns about the old copy and `sbx doctor` lists what to remove.

From source:

```
sudo apt install bubblewrap         # or your distro's equivalent
sudo install -m755 sbx sbx-gui sbx-selftest sbx-report /usr/local/bin/
sudo install -Dm644 sbx.1 /usr/local/share/man/man1/sbx.1
sudo install -Dm644 completions/sbx.bash /usr/local/share/bash-completion/completions/sbx
sudo install -Dm644 completions/_sbx /usr/local/share/zsh/site-functions/_sbx
sudo install -Dm644 completions/sbx.fish /usr/local/share/fish/vendor_completions.d/sbx.fish
sbx desktop --install-menu          # sbx-gui in the app menu
sbx desktop --install-installer     # "Install in sbx" under Open With
sbx doctor                          # checks everything works
```

Ubuntu 24.04+: AppArmor blocks user namespaces. `sbx doctor` shows the fix.

## What the program sees

- System: read-only
- Your home: hidden, replaced by `~/.sbx-homes/NAME`
- Downloads, Documents, Pictures, Music, Videos: only the program's own subfolder (`~/Downloads/sbx/NAME`)
- Files you open with it: read-only through the Documents portal (`portals=1`, needs PyGObject)
- `/tmp`, `/run`: empty tmpfs
- Secrets (`/etc/shadow`, SSH host keys, other users): emptied
- Environment: cleared, except locale, terminal and desktop variables
- Network: shared unless `net=0` or `net_private=1`

It starts in its private home. Use full paths, or `--here` to share the current folder.

## Usage

```
sbx [options] PROGRAM [args]
sbx preview ...     print the command instead of running it
sbx show NAME       settings that apply, and where each came from
sbx list            programs you set up
sbx stop NAME
sbx clean NAME      delete a private home
sbx reset NAME      delete settings files, defaults apply again
sbx rebind NAME     accept a moved program as the same one
sbx export [NAME]   settings as one text file (-o FILE)
sbx import FILE     load an export back
sbx link NAME       typing NAME starts it through sbx
sbx open FILE       run a downloaded program ("Open with"); an AppImage runs once, its unpacked copy is deleted afterwards
sbx install SRC     move a program (folder, archive or AppImage) to ~/Apps/NAME, menu entry through sbx (--link: terminal command)
sbx uninstall NAME  remove a program made by sbx install (--trash: its folder goes to the Trash)
sbx appimage on     advanced, opt-in: every AppImage you run starts in sbx (system-wide; off undoes it)
sbx appimage ask on  with the handler on: double-clicking an AppImage offers Install (or Update) or Run once
sbx appimage compressed on  experimental: installed AppImages stay compressed (--unpacked overrides)
```

Options go before the program name. The common ones: `--net=none`, `--here`, `--private` (erase the private home on exit), `--whitelist=PATH` and `--read-only=PATH` (share a path), `--name=NAME` (separate home and settings). The rest are in `sbx --help` and `man sbx`.

### Installing a downloaded program

```
sbx install ~/Downloads/anki-26.9.4-linux-x86_64.tar.zst      # or the extracted folder; NAME is guessed (anki), or give one
sbx uninstall anki
```

The program goes to `~/Apps/NAME`, shared with it read-only. Its launcher loses the execute bit, so only sbx can start it. A folder is moved, an archive is unpacked and left where it is. Nothing in it is run.

A type 2 AppImage installs the same way (`sbx install Foo-1.2.3-x86_64.AppImage`; the name is `foo`). `unsquashfs` unpacks it in a sandbox with no network and no home, and it starts through its `AppRun`. An AppImage inside a zip, 7z or tar is unpacked next to the files that came with it and starts in that folder, which it can then write to (`folder=1`). A portable home beside it (`Foo.AppImage.home`) is moved into the program's private home at install, without overwriting anything there (if files differ, the folder goes to the Trash). The same goes for one beside an AppImage you install by itself. Compressed installs (below) work for these too. `sbx open Foo.AppImage` runs one without installing it, from a temporary folder that is deleted afterwards. `sbx desktop --install-opener` adds "Run in sbx" to Open With.

Experimental: `sbx install --compressed` moves the AppImage into sbx and mounts its compressed image with `squashfuse` while the program runs. It saves disk space, but your computer reads the image outside the sandbox when it mounts it, so use it only for programs you trust. `sbx appimage compressed on` makes it the default and `--unpacked` overrides it. `sbx doctor` says what is missing. Uninstalling moves it to the Trash. Files on removable or network drives, symlinks and files in read-only folders are copied instead.

`sbx appimage on` registers a system-wide handler (binfmt_misc, one administrator prompt) for everyone on the computer, so every AppImage you start runs like "Run in sbx". `sbx appimage off` removes it.

### App-menu launchers

`sbx desktop PATTERN` copies the matching system launchers to `~/.local/share/applications` with the program started through sbx. `sbx desktop --remove PATTERN` removes them. `--via=PROGRAM` and `--name=NAME` make a family of launchers share one sandbox. `--dry-run` shows what would change and writes nothing.

## Moved programs

A name is tied to the file that first ran under it. A moved file with the same content keeps its program. Other content under the same file name takes over once the original is gone. Files a program wrote next to its own file move with it. If sbx can't tell, the program waits for `sbx rebind NAME`. Details: `man sbx`.

## Settings

Plain `key=value`. `~/.config/sbx/default.conf` applies to all programs, `~/.config/sbx/apps/NAME.conf` to one.

```
net=0
portals=1
whitelist=~/Projects
memory=2G
```

`sbx show NAME` lists every setting. Flags beat files and can only make things stricter. `sbx-gui` edits the same files. Every key is in `man sbx`.

- `talk=NAME` and `own=NAME` open a session-bus name through `xdg-dbus-proxy`. That gives full access to that service, so list only what the program needs.
- `bluetooth=1`, `battery=1` and `avahi=1` open one system-bus name each. Bluetooth reaches nearby devices even with `net=0`, and Avahi lists the services on your local network.
- `open_outside=1` opens a program's files (a zip in the browser's downloads) with your desktop apps, outside the sandbox. Needs `portals=1`.
- `folder=1` starts a program in its own folder and shares it read-write. Your home, Downloads, Desktop, Documents and hidden folders are never shared.

## Test

```
python3 test_sbx.py              # all tests (isolation tests need bubblewrap)
sbx ./sbx-selftest               # inside the sandbox: every row should say PASS
sbx ./sbx-report                 # what the program can reach
```

Failed runs are logged to `~/.local/state/sbx/sbx.log`. `sbx-trace` is a separate project that shows which files a program tried to open.

## Develop

`sbx` and `sbx-gui` are generated. Edit `src/` and `src/gui/`, run `python3 build.py`, commit the result. `python3 build.py --check` runs in CI.

## Limits

- Convenience sandbox, not a security boundary against hostile programs. The syscall filter is a blocklist, plus an allowlist for `socket()`: unix, inet, inet6 and netlink only.
- Wayland without security-context support gives the program the full socket (a warning is shown).
- `net_private=1` is not a firewall: your local network stays reachable.
- Read-write shares (`--here`, `whitelist=`) let the program plant files that later run outside the sandbox. Share only what it needs.
- 32-bit programs fail by default. `allow_32bit=1` lets them run with a warning. The `socket()` allowlist does not apply to them, because `socketcall()` hides its arguments from the filter.
- Terminal programs have no `/dev/tty`, so password prompts don't work.
- One private home per name: use `--name` for separate ones.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
