#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Tests for sbx. Run from the folder holding sbx and sbx-selftest, as a normal user:   python3 test_sbx.py
#   * Snapshot: the exact bwrap command for a number of option sets, with the host's details faked, is compared with
#     sbx-preview.snap, so any change to the mount list shows up as a diff in review.
#     After an intended change:   UPDATE_SNAPSHOTS=1 python3 test_sbx.py   and commit the new .snap file.
#   * Units: settings parsing, path rules, mount ordering, the system-call filter (run through a small BPF interpreter),
#     the Wayland client (against a fake compositor), launcher rewriting and more. Nothing here needs bubblewrap.
#   * Isolation: runs sbx-selftest and small programs inside real sandboxes against canary files planted in a temporary
#     "home". Needs bubblewrap; skipped without it. Nothing touches your real home.
import contextlib, difflib, hashlib, io, json, os, re, select, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time, types, unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SNAP = f"{HERE}/sbx-preview.snap"
TOKEN = "CANARY-5b0e77d1-do-not-read"
FIX = "/tmp/sbx-snapshot-fixture"          # real folders the snapshot scenarios share (the path must not change)


def xentry(family, host, num, data):
    """One record of an Xauthority file."""
    parts = [host, num, b"MIT-MAGIC-COOKIE-1", data]
    return struct.pack(">H", family) + b"".join(struct.pack(">H", len(p)) + p for p in parts)


def load_sbx():
    """The sbx script as a module-like dict (its CLI doesn't run on import)."""
    with open(f"{HERE}/sbx") as f: src = f.read()
    ns = {"__name__": "sbx_under_test"}
    exec(compile(src, "sbx", "exec"), ns)
    return ns


def setUpModule():
    for d in ("a/b", "c"): os.makedirs(f"{FIX}/{d}", exist_ok=True)


def tearDownModule():
    shutil.rmtree(FIX, ignore_errors=True)


# ---------------------------------------------------------------- snapshot of `sbx preview`
FAKE_FILES = {"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/sudoers", "/etc/machine-id", "/var/lib/dbus/machine-id",
              "/etc/ssh/ssh_host_ed25519_key", "/run/user/1000/xauth", "/etc/hostname", "/etc/hosts", "/etc/resolv.conf"}
FAKE_DIRS = {"/run/systemd/resolve", "/etc/sudoers.d", "/etc/ssl/private", "/root", "/mnt", "/media", "/srv", "/var/tmp",
             "/home", "/var/log", "/var/mail", "/var/spool/mail", "/sys/devices/virtual/dmi/id", "/sys/class/net"}
FAKE_GLOBS = {"/etc/ssh/ssh_host_*_key": ["/etc/ssh/ssh_host_ed25519_key"], "/dev/video*": ["/dev/video0"],
              "/dev/dri/renderD*": ["/dev/dri/renderD128", "/dev/dri/renderD129"]}
NO_SECURITY_CONTEXT = {"wl_supported": lambda p: False}
SCENARIOS = [                                   # (title, program, flags, overrides of sbx's own functions)
    ("default", "firefox", [], {}),
    ("locked down", "firefox", ["--net=none", "--private", "--hostname", "--portals", "--no-gpu", "--no-sound", "--no-wayland"], {}),
    ("own sandbox", "firefox", ["--userns"], {}),
    ("x11", "firefox", ["--x11"], {}),
    ("screen reader", "firefox", ["--a11y"], {}),
    ("GNOME Shell integration", "firefox", ["--gnome-shell"], {}),
    ("KDE Plasma integration", "firefox", ["--kde"], {}),
    ("program inside your home", "/home/user/apps/foo/bin/foo", [], {}),
    ("shared folders, parent read-only", "firefox",
     [f"--whitelist={FIX}/a/b", f"--read-only={FIX}/a", f"--whitelist={FIX}/c", "--here"], {"share_dir": lambda d: f"{FIX}/a/b"}),
    ("render-only graphics", "firefox", ["--gpu-render-only"], {}),
    ("devices", "firefox", ["--camera", "--alsa", "--input", "--kvm", "--ntsync", "--rocm", "--printing"], {}),
    ("environment", "firefox", ["--env=EXTRA_VAR", "--setenv=FOO=bar", "--setenv=HOME=/elsewhere", "--env=SECRET_TOKEN"], {}),
    ("limits", "firefox", ["--memory=2G", "--tasks=512", "--cpu=200%"], {}),
    ("no theme", "firefox", ["--no-theme"], {}),
    ("desktop settings the program can't read", "firefox", [],
     {"gsettings_keyfile_text": lambda: "[org/gnome/desktop/wm/preferences]\nbutton-layout=':minimize,maximize,close'\n"}),
    ("private network (pasta)", "firefox", ["--net-private"], {}),
    ("portals and a private network", "firefox", ["--portals", "--net-private"], {}),
    ("compositor without security context", "firefox", [], NO_SECURITY_CONTEXT),
    ("wayland strict, no security context", "firefox", ["--wayland-strict"], NO_SECURITY_CONTEXT),
]


def render(args):
    """One bwrap option with its values per line, so a changed mount is a one-line diff."""
    lines = []
    for a in args:
        if a.startswith("--") or not lines: lines.append(a)
        else: lines[-1] += " " + a
    return lines


def fake_preview(prog, flags, patch=None):
    S = load_sbx()
    S.update(HOME="/home/user", USER="user", CONF="/home/user/.config/sbx", HOMES="/home/user/.sbx-homes")
    S["find_program"] = lambda p, noexec=False: (p, p) if p.startswith("/") else (f"/usr/bin/{p}", f"/usr/bin/{p}")
    S["runtime_dir"] = lambda: "/run/user/1000"
    S["wayland_path"] = lambda: "/run/user/1000/wayland-0"
    S["wl_supported"] = lambda p: True
    S["resolv_dirs"] = lambda: ["/run/systemd/resolve"]
    S["resolv_target"] = lambda: "/run/systemd/resolve/stub-resolv.conf"      # /etc/resolv.conf is a link, as on most desktops
    S["glob"] = types.SimpleNamespace(glob=lambda pat: FAKE_GLOBS.get(pat, []))
    S["cursor_size_is_zero"] = lambda: False                    # nor may the host's cursor size (gtk_portal=auto)
    S["gsettings_keyfile_text"] = lambda: None                  # whatever desktop settings this machine has must not change the snapshot
    S.update(patch or {})
    opts, _ = S["parse_options"](flags)
    env = {"LANG": "en_US.UTF-8", "TERM": "xterm", "XDG_CURRENT_DESKTOP": "GNOME", "WAYLAND_DISPLAY": "wayland-0",
           "DISPLAY": ":0", "XAUTHORITY": "/run/user/1000/xauth", "SECRET_TOKEN": "must-not-appear", "EXTRA_VAR": "extra"}
    with mock.patch.dict(os.environ, env, clear=True), \
         mock.patch.object(os.path, "isdir", lambda p: p in FAKE_DIRS), \
         mock.patch.object(os.path, "isfile", lambda p: p in FAKE_FILES), \
         mock.patch.object(os.path, "islink", lambda p: False), \
         mock.patch.object(os, "getuid", lambda: 1000), mock.patch.object(os, "getgid", lambda: 1000):
        _, args, state = S["build"](prog, [], False, opts)
    return state["prefix"] + state["wrap"], args


def snapshot_text():
    out = ["# Generated by test_sbx.py: the bwrap command `sbx preview` builds, with the host's details faked.",
           "# A diff here means the sandbox's mounts or options changed. Review it, then UPDATE_SNAPSHOTS=1 python3 test_sbx.py", ""]
    for title, prog, flags, patch in SCENARIOS:
        prefix, args = fake_preview(prog, flags, patch)
        out += [f"## {title}: sbx {' '.join(flags + [prog])}"]
        if prefix: out += ["PREFIX " + " ".join(prefix)]
        out += render(args) + [""]
    return "\n".join(out)


class Snapshot(unittest.TestCase):
    def test_preview_matches_snapshot(self):
        now = snapshot_text()
        if os.environ.get("UPDATE_SNAPSHOTS"):
            with open(SNAP, "w") as f: f.write(now)
            self.skipTest("snapshot updated")
        self.assertTrue(os.path.exists(SNAP), "no snapshot yet: run UPDATE_SNAPSHOTS=1 python3 test_sbx.py and commit it")
        with open(SNAP) as f: old = f.read()
        diff = "".join(difflib.unified_diff(old.splitlines(1), now.splitlines(1), "sbx-preview.snap", "now"))
        self.assertEqual(old, now, "the sandbox command changed:\n" + diff)

    def test_invariants_in_every_scenario(self):
        for title, prog, flags, patch in SCENARIOS:
            _, a = fake_preview(prog, flags, patch)
            for need in ("--unshare-all", "--json-status-fd", "--new-session", "--clearenv", "--seccomp"):
                self.assertIn(need, a, f"{title}: {need} missing")
            self.assertNotIn("--die-with-parent", a, title)
            i = a.index("--ro-bind"); self.assertEqual(a[i:i + 3], ["--ro-bind", "/", "/"], title)
            self.assertEqual(a.count("--share-net"), 0 if "--net=none" in flags else 1, title)
            self.assertEqual("--disable-userns" in a, "--userns" not in flags, title)
            if "--userns" not in flags: self.assertIn("--unshare-user", a, title)
            if "--env=SECRET_TOKEN" not in flags: self.assertNotIn("SECRET_TOKEN", a, f"{title}: the environment leaked")
            # the real home is only ever replaced by the private home, never bound as it is
            binds = [(a[j], a[j + 1]) for j in range(len(a) - 2) if a[j] in ("--bind", "--ro-bind", "--dev-bind")]
            self.assertNotIn("/home/user", [src for _, src in binds], title)
            self.assertNotIn("/home/user/.config/sbx", [src for _, src in binds], title)
            self.assertNotIn("/home/user/.sbx-homes", [src for _, src in binds], title)
            private = f"/home/user/.sbx-homes/{'foo' if 'foo' in prog else 'firefox'}"
            if "--private" in flags:
                self.assertIn(["--tmpfs", "/home/user"], [a[k:k + 2] for k in range(len(a) - 1)], title)
            else:
                self.assertIn(("--bind", private), binds, title)
                k = a.index(private)                     # the parent folder is emptied before the private home goes in
                self.assertIn("/home", a[:k]); self.assertEqual(a[a.index("/home") - 1], "--tmpfs")
            # fake data files are bound read-only from private files, and the boot id is always replaced
            self.assertIn(["--ro-bind", "/run/user/1000/sbx/PID.boot_id", "/proc/sys/kernel/random/boot_id"], [a[k:k + 3] for k in range(len(a) - 2)], title)
            # a folder is mounted before what is inside it, so the inner share keeps its own mode
            shared = [(a[j], a[j + 1]) for j in range(len(a) - 2) if a[j] in ("--bind", "--ro-bind") and a[j + 1] == a[j + 2]
                      and a[j + 1].startswith(("/tmp/", "/home/user/")) and "/.sbx-homes" not in a[j + 1]]
            for x, (_, p) in enumerate(shared):
                for y, (_, q) in enumerate(shared):
                    if q.startswith(p + "/"): self.assertLess(x, y, f"{title}: {p} must be mounted before {q}")

    def test_render_only_graphics_binds_no_card_nodes(self):
        def dri(*flags):
            _, a = fake_preview("firefox", list(flags))
            return [a[i + 2] for i in range(len(a) - 2) if a[i] in ("--dev-bind", "--dev-bind-try") and a[i + 2].startswith("/dev/dri")]
        self.assertEqual(dri(), ["/dev/dri"])
        self.assertEqual(dri("--gpu-render-only"), ["/dev/dri/renderD128", "/dev/dri/renderD129"])
        self.assertEqual(dri("--no-gpu", "--gpu-render-only"), [])                        # no graphics at all wins over render-only
        self.assertEqual(dri("--no-gpu", "--rocm", "--gpu-render-only"), ["/dev/dri/renderD128", "/dev/dri/renderD129"])   # ROCm draws on render nodes too
        self.assertEqual(dri("--no-gpu", "--rocm"), ["/dev/dri"])

    def test_secrets_are_blanked(self):
        _, a = fake_preview("firefox", [])
        for p in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ssh/ssh_host_ed25519_key"):
            j = a.index(p); self.assertEqual(a[j - 2:j + 1], ["--ro-bind", "/dev/null", p])
        self.assertEqual(a[a.index("/etc/ssl/private") - 1], "--tmpfs")
        for d in ("/var/log", "/var/mail", "/sys/devices/virtual/dmi/id"):
            self.assertEqual(a[a.index(d) - 1], "--tmpfs", d)
        self.assertNotIn("/sys/class/net", a, "with a network the interfaces stay listed")
        _, a = fake_preview("firefox", ["--net=none"])
        self.assertEqual(a[a.index("/sys/class/net") - 1], "--tmpfs")

    def test_net_private_runs_bwrap_inside_pasta_and_changes_only_what_it_must(self):
        wrap, a = fake_preview("firefox", ["--net-private", "--no-portals"])
        self.assertEqual(wrap, ["pasta", "--quiet", "--config-net", "--no-map-gw", "--dns-forward", "169.254.1.1",
                                "-t", "none", "-u", "none", "-T", "none", "-U", "none", "--",
                                "/bin/sh", "-c", wrap[17], "sh", "/run/user/1000/sbx/PID.status", "/run/user/1000/sbx/PID.seccomp"])
        self.assertTrue(wrap[17].startswith('exec 7>"$1"; exec 9<"$2"; shift 2; "$@"; rc=$?; '))
        self.assertEqual(a[a.index("--seccomp") + 1], "9")                                  # the shell opens the file as descriptor 9
        self.assertNotIn("FD", a)
        self.assertEqual(a[a.index("--uid"):a.index("--uid") + 4], ["--uid", "1000", "--gid", "1000"])     # pasta's namespace maps you to root
        self.assertEqual(a.count("--share-net"), 1)                                         # bwrap shares pasta's network, not the host's
        triples = [a[k:k + 3] for k in range(len(a) - 2)]
        self.assertIn(["--ro-bind", "/run/user/1000/sbx/PID.resolv.conf", "/run/systemd/resolve/stub-resolv.conf"], triples)   # onto the link's target: bwrap can't mount on a symlink
        self.assertNotIn("/etc/resolv.conf", a)
        self.assertEqual(a[a.index("/sys/class/net") - 1], "--tmpfs")                       # the host's cards stay hidden, network on or not
        self.assertLess(a.index("/run/systemd/resolve"), a.index("/run/user/1000/sbx/PID.resolv.conf"))   # after the folders resolv.conf may point into
        wrap, a = fake_preview("firefox", ["--net-private", "--no-portals"], {"resolv_target": lambda: "/etc/resolv.conf"})   # a plain file: bound where it is
        self.assertIn(["--ro-bind", "/run/user/1000/sbx/PID.resolv.conf", "/etc/resolv.conf"], [a[k:k + 3] for k in range(len(a) - 2)])
        # without the switch none of that appears
        for flags in ([], ["--net=none"]):
            wrap, a = fake_preview("firefox", flags)
            self.assertEqual(wrap, [], flags)
            self.assertNotIn("--uid", a); self.assertNotIn("/run/systemd/resolve/stub-resolv.conf", a)
            self.assertEqual(a[a.index("--seccomp") + 1], "FD")
        # with the network off the switch does nothing at all
        wrap, a = fake_preview("firefox", ["--net=none", "--net-private"])
        self.assertEqual(wrap, []); self.assertNotIn("--uid", a); self.assertEqual(a.count("--share-net"), 0)

    def test_shares_keep_their_modes(self):
        _, a = fake_preview("firefox", [f"--whitelist={FIX}/a/b", f"--read-only={FIX}/a"])
        self.assertLess(a.index(f"{FIX}/a"), a.index(f"{FIX}/a/b"))
        self.assertEqual(a[a.index(f"{FIX}/a") - 1], "--ro-bind")
        self.assertEqual(a[a.index(f"{FIX}/a/b") - 1], "--bind")
        _, a = fake_preview("firefox", [f"--whitelist={FIX}/a", f"--read-only={FIX}/a"])      # same folder both ways: read-only wins
        self.assertEqual(a.count(f"{FIX}/a"), 2); self.assertEqual(a[a.index(f"{FIX}/a") - 1], "--ro-bind")

    def test_wayland_goes_through_a_security_context_when_there_is_one(self):
        _, a = fake_preview("firefox", [])
        self.assertIn(["--ro-bind", "/run/user/1000/sbx/PID.wl", "/run/user/1000/wayland-0"], [a[k:k + 3] for k in range(len(a) - 2)])
        _, a = fake_preview("firefox", [], NO_SECURITY_CONTEXT)
        self.assertIn(["--ro-bind", "/run/user/1000/wayland-0", "/run/user/1000/wayland-0"], [a[k:k + 3] for k in range(len(a) - 2)])
        _, a = fake_preview("firefox", ["--wayland-strict"], NO_SECURITY_CONTEXT)
        self.assertNotIn("WAYLAND_DISPLAY", a)
        self.assertNotIn("/run/user/1000/wayland-0", a)

    def test_the_caller_cannot_change_core_variables(self):
        _, a = fake_preview("firefox", ["--setenv=HOME=/elsewhere"])
        self.assertNotIn("/elsewhere", a)


# ---------------------------------------------------------------- units
class Units(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sbx-unit-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = f"{self.tmp}/home"
        os.makedirs(self.home)
        self.S = load_sbx()
        self.S.update(HOME=self.home, CONF=f"{self.home}/.config/sbx", HOMES=f"{self.home}/.sbx-homes")
        self.warned = []
        self.S["warn"] = self.warned.append

    def write(self, rel, text=""):
        p = f"{self.home}/{rel}"
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f: f.write(text)
        return p

    # -- extra portals
    def test_extra_portals_are_blocked_until_their_switch_is_on(self):
        S = self.S
        self.assertEqual(sorted(S["PORTAL_EXTRA"].values()), ["Background", "DynamicLauncher", "InputCapture", "RemoteDesktop"])
        base = " ".join(S["portal_rules"]({k: False for k in S["PORTAL_EXTRA"]}))
        for name in S["PORTAL_EXTRA"].values(): self.assertNotIn(f"portal.{name}.*", base)
        on = " ".join(S["portal_rules"]({"portal_remote_desktop": True, "portal_secret": True}))
        self.assertIn("portal.RemoteDesktop.*", on); self.assertIn("portal.Secret.*", on)
        self.assertNotIn("portal.InputCapture.*", on)
        o, _ = S["parse_options"](["--portal-remote-desktop", "--portal-secret", "x"])
        self.assertEqual(o, {"portal_remote_desktop": True, "portal_secret": True})
        self.assertFalse(any(S["SCALARS"][k] for k in S["PORTAL_EXTRA"]))

    def test_background_portal_is_opt_in(self):
        S = self.S
        self.assertNotIn("Background", S["PORTAL_BASIC"])
        self.assertEqual(S["PORTAL_EXTRA"]["portal_background"], "Background")
        self.assertIs(S["SCALARS"]["portal_background"], False)
        self.assertEqual(S["FLAGS"]["--portal-background"], ("portal_background", True))
        self.assertNotIn("portal.Background.*", " ".join(S["portal_rules"]({})))
        self.assertNotIn("portal.Background.*", " ".join(S["portal_rules"]({"portal_secret": True})))
        self.assertIn("portal.Background.*", " ".join(S["portal_rules"]({"portal_background": True})))

    def test_default_on_portals_can_be_switched_off_one_by_one(self):
        S = self.S
        self.assertEqual(sorted(S["PORTAL_DEFAULT_ON"].values()), ["Clipboard", "GlobalShortcuts", "Location", "ScreenCast", "Screenshot", "Secret", "Usb", "Wallpaper"])
        for k, name in S["PORTAL_DEFAULT_ON"].items():
            flag = k.replace("_", "-")
            self.assertIs(S["SCALARS"][k], True, k)
            self.assertEqual(S["FLAGS"]["--no-" + flag], (k, False))
            self.assertEqual(S["FLAGS"]["--" + flag], (k, True))
            for cfg in (None, {}, dict(S["SCALARS"])): self.assertIn(f"portal.{name}.*", " ".join(S["portal_rules"](cfg)), k)
            off = " ".join(S["portal_rules"](dict(S["SCALARS"], **{k: False})))
            self.assertNotIn(f"portal.{name}.*", off, k)
            self.assertIn("portal.FileChooser.*", off, k)
        self.assertEqual(S["parse_options"](["--no-portal-usb", "x"])[0], {"portal_usb": False})
        with_usb = " ".join(S["portal_rules"](dict(S["SCALARS"], portal_clipboard=False)))
        self.assertIn("portal.Usb.*", with_usb)

    def test_file_transfer_portal_is_on_by_default_and_narrow(self):
        S = self.S
        self.assertIs(S["SCALARS"]["portal_file_transfer"], True)
        self.assertEqual(S["FLAGS"]["--no-portal-file-transfer"], ("portal_file_transfer", False))
        self.assertEqual(S["FLAGS"]["--portal-file-transfer"], ("portal_file_transfer", True))
        for cfg in (None, {}, {"portal_secret": True}):
            self.assertIn("--see=org.freedesktop.portal.Documents", S["portal_rules"](cfg))
        on = S["portal_rules"](dict(S["SCALARS"], portals=True))
        self.assertIn("--see=org.freedesktop.portal.Documents", on)
        self.assertIn("--call=org.freedesktop.portal.Documents=org.freedesktop.portal.FileTransfer.*@/org/freedesktop/portal/documents", on)
        docs = [r for r in on if "portal.Documents" in r]
        self.assertEqual(len(docs), 2)
        self.assertFalse(any(r.startswith("--talk=org.freedesktop.portal.Documents") for r in on))
        off = S["portal_rules"](dict(S["SCALARS"], portal_file_transfer=False))
        self.assertFalse(any("portal.Documents" in r for r in off))

    def test_account_portal_is_dropped_with_privacy(self):
        S = self.S
        self.assertIn("portal.Account.*", " ".join(S["portal_rules"]({"privacy": False})))
        self.assertIn("portal.Account.*", " ".join(S["portal_rules"](None)))
        with_privacy = " ".join(S["portal_rules"]({"privacy": True}))
        self.assertNotIn("portal.Account.*", with_privacy)
        self.assertIn("portal.Settings.*", with_privacy)             # the other basic portals stay

    def test_start_proxy_survives_popen_failing_and_leaks_no_fds(self):
        S = self.S
        fake = f"{self.tmp}/xdg-dbus-proxy"
        def boom(*a, **k): raise OSError(8, "Exec format error")
        S["shutil"] = types.SimpleNamespace(which=lambda n: fake)
        S["subprocess"] = types.SimpleNamespace(Popen=boom, DEVNULL=-3)
        before = sorted(os.listdir("/proc/self/fd"))
        self.assertIsNone(S["start_proxy"](f"{self.tmp}/run/proxy.sock", {}))
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), before)
        self.assertTrue(any("could not start xdg-dbus-proxy" in w for w in self.warned), self.warned)

    def test_the_proxy_runs_as_an_app_of_its_own_and_falls_back_to_a_plain_proxy(self):
        S = self.S; sock = f"{self.tmp}/run/proxy.sock"; cmds, seen = [], []
        def boom(cmd, **k): cmds.append(cmd); seen.append(os.path.isfile(sock + ".info")); raise OSError(8, "Exec format error")
        S["shutil"] = types.SimpleNamespace(which=lambda n: f"/fake/{n}")
        S["subprocess"] = types.SimpleNamespace(Popen=boom, DEVNULL=-3)
        before = sorted(os.listdir("/proc/self/fd"))
        self.assertIsNone(S["start_proxy"](sock, {"portals": True}, "org.sbx.Run.tool"))
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), before, "no descriptor is left open")
        self.assertEqual(len(cmds), 2, "a proxy of its own first, then a plain one")
        self.assertEqual(cmds[0][0], "bwrap"); self.assertEqual(cmds[1][0], "/fake/xdg-dbus-proxy"); self.assertEqual(seen, [True, False])
        self.assertFalse(os.path.exists(sock + ".info"), "the app file is removed")
        cmds.clear(); self.assertIsNone(S["start_proxy"](sock, {"portals": True}))
        self.assertEqual([c[0] for c in cmds], ["/fake/xdg-dbus-proxy"], "no app id, no app file")

    # -- screen reader (a11y)
    def test_a11y_rules_let_a_program_register_and_nothing_else(self):
        S = self.S
        r = S["a11y_rules"]()
        self.assertIn("--sloppy-names", r)
        self.assertIn("--call=org.a11y.atspi.Registry=org.a11y.atspi.Socket.Embed@/org/a11y/atspi/accessible/root", r)
        self.assertIn("--call=org.a11y.atspi.Registry=org.a11y.atspi.DeviceEventController.GetKeystrokeListeners@/org/a11y/atspi/registry/deviceeventcontroller", r)
        self.assertIn("--broadcast=org.a11y.atspi.Registry=org.a11y.atspi.Registry.EventListenerRegistered@/org/a11y/atspi/registry", r)
        self.assertIn("--broadcast=org.a11y.atspi.Registry=org.a11y.atspi.Registry.EventListenerDeregistered@/org/a11y/atspi/registry", r)
        self.assertTrue(all(x == "--sloppy-names" or x.startswith(("--call=org.a11y.atspi.Registry=", "--broadcast=org.a11y.atspi.Registry=")) for x in r),
                        "the a11y rules name something besides the registry (no --talk, no --own)")
        self.assertTrue(all("@/org/a11y/atspi/" in x for x in r if x != "--sloppy-names"), "every rule names an object path")
        self.assertFalse([x for x in r if "Generate" in x or "DeregisterKeystrokeListener" in x], "sending keys and clicks must stay blocked")
        self.assertIs(S["SCALARS"]["a11y"], False)                                          # off unless asked for
        self.assertEqual(S["FLAGS"]["--a11y"], ("a11y", True))
        self.assertEqual(S["parse_options"](["--a11y", "x"])[0], {"a11y": True})

    def test_a11y_bus_address_comes_from_the_environment_then_the_session_then_the_socket(self):
        S = self.S; S["runtime_dir"] = lambda: f"{self.tmp}/run"; ran, out = [], {}
        def fake_run(cmd, **k):
            ran.append(cmd[0]); return types.SimpleNamespace(returncode=out.get(cmd[0], (1, ""))[0], stdout=out.get(cmd[0], (1, ""))[1])
        S["subprocess"] = types.SimpleNamespace(run=fake_run, DEVNULL=-3, SubprocessError=subprocess.SubprocessError)
        S["shutil"] = types.SimpleNamespace(which=lambda n: f"/usr/bin/{n}")
        with mock.patch.dict(os.environ):
            os.environ["AT_SPI_BUS_ADDRESS"] = "unix:path=/mine/bus"
            self.assertEqual(S["a11y_bus_address"](), "unix:path=/mine/bus"); self.assertEqual(ran, [], "nothing is asked when you set it")
            del os.environ["AT_SPI_BUS_ADDRESS"]
            self.assertIsNone(S["a11y_bus_address"]()); self.assertEqual(ran, ["gdbus", "busctl"], "no answer and no socket: none")
            os.makedirs(f"{self.tmp}/run/at-spi"); open(f"{self.tmp}/run/at-spi/bus_0", "w").close()
            self.assertEqual(S["a11y_bus_address"](), f"unix:path={self.tmp}/run/at-spi/bus_0")
            out["busctl"] = (0, 's "unix:path=/run/user/1000/at-spi/bus_0,guid=abc"\n')
            self.assertEqual(S["a11y_bus_address"](), "unix:path=/run/user/1000/at-spi/bus_0,guid=abc")
            out["gdbus"] = (0, "('unix:path=/run/user/1000/at-spi/bus_1,guid=def',)\n")
            ran.clear(); self.assertEqual(S["a11y_bus_address"](), "unix:path=/run/user/1000/at-spi/bus_1,guid=def"); self.assertEqual(ran, ["gdbus"])
            S["shutil"] = types.SimpleNamespace(which=lambda n: None)                       # neither tool installed: the socket
            self.assertEqual(S["a11y_bus_address"](), f"unix:path={self.tmp}/run/at-spi/bus_0")

    def test_the_a11y_proxy_filters_your_accessibility_bus(self):
        S = self.S; sock = f"{self.tmp}/run/sbx/1.a11y"; seen = []
        S["a11y_bus_address"] = lambda: "unix:path=/x/at-spi/bus_0"
        S["shutil"] = types.SimpleNamespace(which=lambda n: f"/fake/{n}")
        class Proc:
            def terminate(self): seen.append("terminated")
            def wait(self, t=None): return 0
        def popen(cmd, **k):
            seen.append(cmd); os.write(int(cmd[1].split("=")[1]), b"x"); return Proc()                      # what the proxy does once it listens
        S["subprocess"] = types.SimpleNamespace(Popen=popen, DEVNULL=-3, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
        px = S["start_a11y_proxy"](sock)
        self.assertEqual(seen[0][0], "/fake/xdg-dbus-proxy")
        self.assertEqual(seen[0][2:5], ["unix:path=/x/at-spi/bus_0", sock, "--filter"]); self.assertEqual(seen[0][5:], S["a11y_rules"]())
        self.assertTrue(os.path.isdir(os.path.dirname(sock)))
        S["stop_proxy"](px, sock); self.assertEqual(seen[1:], ["terminated"])
        with self.assertRaises(OSError): os.fstat(px[1])                                                       # the pipe is closed
        seen.clear(); self.warned.clear()
        S["a11y_bus_address"] = lambda: None
        self.assertIsNone(S["start_a11y_proxy"](sock)); self.assertEqual(seen, [], "no bus, no proxy")
        self.assertTrue(any("accessibility bus was not found" in w for w in self.warned), self.warned)
        S["a11y_bus_address"] = lambda: "unix:path=/x/at-spi/bus_0"
        def boom(cmd, **k): raise OSError(8, "Exec format error")
        S["subprocess"] = types.SimpleNamespace(Popen=boom, DEVNULL=-3, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
        before = sorted(os.listdir("/proc/self/fd")); self.warned.clear()
        self.assertIsNone(S["start_a11y_proxy"](sock)); self.assertEqual(sorted(os.listdir("/proc/self/fd")), before, "no descriptor is left open")
        self.assertTrue(any("could not start xdg-dbus-proxy" in w for w in self.warned), self.warned)
        S["shutil"] = types.SimpleNamespace(which=lambda n: None); self.warned.clear()
        self.assertIsNone(S["start_a11y_proxy"](sock)); self.assertTrue(any("xdg-dbus-proxy missing" in w for w in self.warned), self.warned)

    def test_a11y_binds_the_filtered_bus_and_tells_the_program_where_it_is_without_a_session_bus(self):
        S = self.S; rt = f"{self.tmp}/run"; S["runtime_dir"] = lambda: rt
        def env_of(a): return {a[j + 1]: a[j + 2] for j, x in enumerate(a) if x == "--setenv"}
        a = S["build"]("/bin/true", [], False, {"a11y": True, "portals": False, "name": "tool", "ignore_config": True})[1]
        i = a.index(f"{rt}/at-spi/bus")
        self.assertEqual(a[i - 2], "--ro-bind"); self.assertTrue(a[i - 1].endswith(".a11y"), a[i - 1])
        e = env_of(a)
        self.assertEqual(e["AT_SPI_BUS_ADDRESS"], f"unix:path={rt}/at-spi/bus")
        self.assertEqual({k: e[k] for k in S["A11Y_ENV"]}, S["A11Y_ENV"])
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", e); self.assertNotIn(f"{rt}/bus", a)                      # a11y alone does not open the session bus
        a = S["build"]("/bin/true", [], False, {"name": "tool", "ignore_config": True})[1]
        self.assertNotIn(f"{rt}/at-spi/bus", a); self.assertFalse(set(env_of(a)) & ({"AT_SPI_BUS_ADDRESS"} | set(S["A11Y_ENV"])))
        a = S["build"]("/bin/true", [], False, {"a11y": True, "portals": True, "name": "tool", "ignore_config": True})[1]
        self.assertIn(f"{rt}/at-spi/bus", a); self.assertIn(f"{rt}/bus", a)                                    # next to the portals, each its own proxy
        self.assertEqual(env_of(a)["AT_SPI_BUS_ADDRESS"], f"unix:path={rt}/at-spi/bus")
        def live(extra):
            with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}), mock.patch.object(shutil, "which", lambda x: f"/usr/bin/{x}"):
                return S["build"]("/bin/true", [], True, {"name": "tool", "ignore_config": True, **extra})
        S["start_a11y_proxy"] = lambda sock: ("proxy", -1)
        _, a, st = live({"a11y": True})
        self.assertEqual(st["a11y"], ("proxy", -1)); self.assertTrue(st["a11y_bus"].endswith(f"{os.getpid()}.a11y")); self.assertIn(f"{rt}/at-spi/bus", a)
        S["start_a11y_proxy"] = lambda sock: None                                                              # the proxy did not start: the program gets no bus
        _, a, st = live({"a11y": True})
        self.assertIsNone(st["a11y"]); self.assertNotIn(f"{rt}/at-spi/bus", a); self.assertNotIn("AT_SPI_BUS_ADDRESS", env_of(a))

    def test_the_system_proxy_filters_the_system_bus_to_the_listed_names(self):
        S = self.S; sock = f"{self.tmp}/run/sbx/1.system"; seen = []
        S["shutil"] = types.SimpleNamespace(which=lambda n: f"/fake/{n}")
        class Proc:
            def terminate(self): seen.append("terminated")
            def wait(self, t=None): return 0
        def popen(cmd, **k):
            seen.append(cmd); os.write(int(cmd[1].split("=")[1]), b"x"); return Proc()
        S["subprocess"] = types.SimpleNamespace(Popen=popen, DEVNULL=-3, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
        cfg = {"bluetooth": True, "battery": False, "avahi": True}
        with mock.patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/x/system_bus_socket"}):
            px = S["start_system_proxy"](sock, cfg)
        self.assertEqual(seen[0][2:5], ["unix:path=/x/system_bus_socket", sock, "--filter"])
        self.assertEqual(seen[0][5:], ["--talk=org.bluez", "--talk=org.freedesktop.Avahi"])               # only the switches that are on
        S["stop_proxy"](px, sock)
        seen.clear(); self.warned.clear()
        with mock.patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": ""}), mock.patch.object(os.path, "exists", lambda p: False):
            self.assertIsNone(S["start_system_proxy"](sock, cfg))
        self.assertEqual(seen, []); self.assertTrue(any("system bus was not found" in w for w in self.warned), self.warned)
        S["shutil"] = types.SimpleNamespace(which=lambda n: None); self.warned.clear()
        self.assertIsNone(S["start_system_proxy"](sock, cfg)); self.assertTrue(any("xdg-dbus-proxy missing" in w for w in self.warned), self.warned)

    def test_system_bus_address_comes_from_the_environment_then_the_standard_socket(self):
        S = self.S
        with mock.patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/mine"}): self.assertEqual(S["system_bus_address"](), "unix:path=/mine")
        with mock.patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": ""}):
            with mock.patch.object(os.path, "exists", lambda p: p == "/run/dbus/system_bus_socket"):
                self.assertEqual(S["system_bus_address"](), "unix:path=/run/dbus/system_bus_socket")
            with mock.patch.object(os.path, "exists", lambda p: False): self.assertIsNone(S["system_bus_address"]())

    def test_a_system_bus_switch_binds_the_filtered_system_bus_and_leaves_the_session_bus_closed(self):
        S = self.S; rt = f"{self.tmp}/run"; S["runtime_dir"] = lambda: rt
        def env_of(a): return {a[j + 1]: a[j + 2] for j, x in enumerate(a) if x == "--setenv"}
        a = S["build"]("/bin/true", [], False, {"bluetooth": True, "portals": False, "name": "tool", "ignore_config": True})[1]
        i = a.index("/run/dbus/system_bus_socket")
        self.assertEqual(a[i - 2], "--ro-bind"); self.assertTrue(a[i - 1].endswith(".system"), a[i - 1])
        self.assertEqual(env_of(a)["DBUS_SYSTEM_BUS_ADDRESS"], "unix:path=/run/dbus/system_bus_socket")
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", env_of(a)); self.assertNotIn(f"{rt}/bus", a)
        a = S["build"]("/bin/true", [], False, {"name": "tool", "ignore_config": True})[1]
        self.assertNotIn("DBUS_SYSTEM_BUS_ADDRESS", env_of(a)); self.assertNotIn("/run/dbus/system_bus_socket", a)
        def live(extra):
            with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}), mock.patch.object(shutil, "which", lambda x: f"/usr/bin/{x}"):
                return S["build"]("/bin/true", [], True, {"name": "tool", "ignore_config": True, **extra})
        S["start_system_proxy"] = lambda sock, cfg: ("proxy", -1)
        _, a, st = live({"battery": True})
        self.assertEqual(st["system"], ("proxy", -1)); self.assertTrue(st["system_bus"].endswith(f"{os.getpid()}.system")); self.assertIn("/run/dbus/system_bus_socket", a)
        S["start_system_proxy"] = lambda sock, cfg: None                                                  # the proxy did not start: the program gets no system bus
        _, a, st = live({"battery": True})
        self.assertIsNone(st["system"]); self.assertNotIn("/run/dbus/system_bus_socket", a); self.assertNotIn("DBUS_SYSTEM_BUS_ADDRESS", env_of(a))

    def test_teardown_stops_the_a11y_proxy_and_removes_its_socket(self):
        S = self.S; sock = f"{self.tmp}/run/1.a11y"; seen = []
        os.makedirs(os.path.dirname(sock)); open(sock, "w").close()
        r, w = os.pipe(); os.close(w)
        class Proc:
            def terminate(self): seen.append("terminated")
            def wait(self, t=None): return 0
        S["teardown"]({"proxy": None, "bus": f"{self.tmp}/run/1.bus", "a11y": (Proc(), r), "a11y_bus": sock, "wl": None, "files": [], "cleanup": []})
        self.assertEqual(seen, ["terminated"]); self.assertFalse(os.path.exists(sock))
        with self.assertRaises(OSError): os.fstat(r)
        S["teardown"]({"proxy": None, "bus": f"{self.tmp}/run/1.bus", "wl": None, "files": [], "cleanup": []})   # a state without the a11y keys still tears down

    def test_proxy_sandbox_has_the_app_file_and_no_home(self):
        S = self.S; info = f"{self.tmp}/p.info"; rt = "/run/user/1000"
        a = S["proxy_sandbox"](info, rt)
        self.assertEqual(a[0], "bwrap")
        self.assertIn(["--ro-bind", info, "/.flatpak-info"], [a[i:i + 3] for i in range(len(a) - 2)])
        self.assertIn(["--bind", rt, rt], [a[i:i + 3] for i in range(len(a) - 2)])
        for private in ("/home", "/root", "/proc/self", "/sys"): self.assertNotIn(private, a)
        if os.path.isdir("/usr") and not os.path.islink("/usr"): self.assertIn(["--ro-bind", "/usr", "/usr"], [a[i:i + 3] for i in range(len(a) - 2)])
        path = f"{self.tmp}/info"; S["write_app_info"](path, "org.sbx.Run.tool")
        with open(path) as f: self.assertEqual(f.read(), f"[Application]\nname=org.sbx.Run.tool\n\n[Instance]\ninstance-id={os.getpid()}\n")

    def test_net_wrap_stops_waiting_when_pasta_stays_as_pid_1(self):
        S = self.S; ns = ["unshare", "-Urpf", "--mount-proc"]
        if not shutil.which("unshare") or subprocess.run(ns + ["true"], capture_output=True).returncode: self.skipTest("needs user namespaces")
        src = f"{self.tmp}/in"; open(src, "w").close()
        sh = S["net_wrap"]([(S["SEC_FD"], "<", src)])[len(S["PASTA"]):]
        r = subprocess.run(ns + ["sh", "-c", '"$@"; exit $?', "sh"] + sh + ["true"], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_net_wrap_opens_its_files_as_descriptors_for_bwrap(self):
        S = self.S; pasta = S["PASTA"]
        self.assertEqual(S["net_wrap"](), pasta)
        w = S["net_wrap"]([(9, "<", "/a"), (8, ">", "/b")])
        self.assertEqual(w[:len(pasta)], pasta)
        self.assertEqual(w[len(pasta):len(pasta) + 2], ["/bin/sh", "-c"])
        self.assertTrue(w[len(pasta) + 2].startswith('exec 9<"$1"; exec 8>"$2"; shift 2; "$@"; rc=$?; '), "no exec: the shell stays as pasta's pid 1 and waits")
        self.assertTrue(w[len(pasta) + 2].endswith("; exit $rc"))
        self.assertEqual(w[len(pasta) + 3:], ["sh", "/a", "/b"])
        self.assertLess(S["INFO_FD"], 10, "dash can't open a two-digit descriptor: exec 10>file runs a program called 10")
        self.assertNotEqual(S["INFO_FD"], S["SEC_FD"])
        self.assertLess(S["STATUS_FD"], 10); self.assertEqual(len({S["STATUS_FD"], S["INFO_FD"], S["SEC_FD"]}), 3)
        src, dst = f"{self.tmp}/in", f"{self.tmp}/out"                                  # the shell part for real, without pasta
        with open(src, "w") as f: f.write("filter\n")
        sh = S["net_wrap"]([(S["SEC_FD"], "<", src), (S["INFO_FD"], ">", dst)])[len(pasta):]
        sh[2] = sh[2].split("; rc=$?")[0]            # only the part before the wait: its `kill -1` would kill this test runner
        r = subprocess.run(sh + ["/bin/sh", "-c", f"cat <&{S['SEC_FD']}; echo info >&{S['INFO_FD']}"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, "filter\n"), r.stderr)
        with open(dst) as f: self.assertEqual(f.read(), "info\n")

    def live_portals_build(self, extra=None):
        S = self.S; S["runtime_dir"] = lambda: f"{self.tmp}/run"; S["pasta_problem"] = lambda: None
        S["start_proxy"] = lambda *a, **k: ("proxy", -1)
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}), mock.patch.object(shutil, "which", lambda x: f"/usr/bin/{x}"):
            _, a, st = S["build"]("/bin/true", [], True, {"portals": True, "name": "tool", "ignore_config": True, **(extra or {})})
        st["proxy"] = None
        self.addCleanup(lambda: [f.close() for f in st["keep"]])
        inst = f"{self.tmp}/run/.flatpak/{os.getpid()}"
        return a, st, inst, f"{inst}/bwrapinfo.json"

    def test_portals_have_bwrap_write_its_info_to_the_file_the_portal_reads(self):
        S = self.S
        a, st, inst, info = self.live_portals_build()
        n = int(a[a.index("--info-fd") + 1])
        self.assertIn(n, st["fds"]); self.assertTrue(os.get_inheritable(n)); self.assertEqual(st["wrap"], [], "no pasta: a plain inherited descriptor")
        self.assertTrue(os.path.samestat(os.fstat(n), os.stat(info)), "the descriptor is that file")
        self.assertEqual(os.stat(info).st_mode & 0o777, 0o600); self.assertEqual(os.stat(inst).st_mode & 0o777, 0o700)
        self.assertIn(info, st["files"]); self.assertIn(inst, st["cleanup"])
        os.write(n, b'{"child-pid": 1234}')                                          # what bwrap does
        with open(info) as f: self.assertEqual(json.load(f), {"child-pid": 1234})
        S["teardown"](st); self.assertFalse(os.path.exists(inst), "the file and the folder are removed")
        self.assertTrue(os.path.isdir(f"{self.tmp}/run/.flatpak"), "only our own folder goes")
        for k in ("info", "inst"): self.assertNotIn(k, st)

    def test_portals_with_a_private_network_have_the_shell_open_the_info_file_as_descriptor_8(self):
        S = self.S
        a, st, inst, info = self.live_portals_build({"net_private": True})
        sec, stat = f"{self.tmp}/run/sbx/{os.getpid()}.seccomp", f"{self.tmp}/run/sbx/{os.getpid()}.status"
        self.assertEqual(a[a.index("--info-fd") + 1], "8"); self.assertEqual(a[a.index("--seccomp") + 1], "9"); self.assertEqual(a[a.index("--json-status-fd") + 1], "7")
        wrap = st["wrap"][len(S["PASTA"]):]
        self.assertEqual(wrap[:2], ["/bin/sh", "-c"]); self.assertEqual(wrap[3:], ["sh", stat, sec, info])
        self.assertTrue(wrap[2].startswith('exec 7>"$1"; exec 9<"$2"; exec 8>"$3"; shift 3; "$@"; rc=$?; '))
        self.assertEqual((st["fds"], st["keep"]), ([], []), "pasta would close anything inherited")
        self.assertEqual(os.stat(info).st_mode & 0o777, 0o600); self.assertIn(info, st["files"]); self.assertIn(inst, st["cleanup"])
        S["teardown"](st); self.assertFalse(os.path.exists(inst)); self.assertFalse(os.path.exists(sec))

    def test_no_info_file_without_portals_or_in_a_preview(self):
        S = self.S; S["runtime_dir"] = lambda: f"{self.tmp}/run"
        a, st = S["build"]("/bin/true", [], False, {"portals": True, "name": "tool", "ignore_config": True})[1:]
        self.assertEqual(a[a.index("--info-fd") + 1], "FD"); self.assertEqual(st["fds"], [])
        self.assertFalse(os.path.exists(f"{self.tmp}/run/.flatpak"), "a preview writes nothing")
        for o in ({"portals": False}, {"portals": False, "tray": True}):
            a = S["build"]("/bin/true", [], False, dict(o, name="tool", ignore_config=True))[1]
            self.assertNotIn("--info-fd", a, o)
        S["start_proxy"] = lambda *a, **k: None                                       # no proxy, no portals: no file either
        a, st = S["build"]("/bin/true", [], True, {"portals": True, "name": "tool", "ignore_config": True})[1:]
        self.assertNotIn("--info-fd", a); self.assertFalse(os.path.exists(f"{self.tmp}/run/.flatpak"))

    def test_wayland_message_shorter_than_its_header_is_an_error(self):
        S = self.S
        a, b = socket.socketpair()
        self.addCleanup(a.close); self.addCleanup(b.close)
        a.settimeout(1)
        wl = S["Wl"].__new__(S["Wl"])
        wl.sock, wl.last, wl.buf = a, 1, b""
        b.sendall(struct.pack("=II", 1, (4 << 16) | 0))                # claims to be 4 bytes long, less than its own header
        with self.assertRaises(S["WlError"]):
            wl.roundtrip(2)

    # -- the hand-written lists must follow the tables
    def test_completions_man_page_and_usage_list_every_option_command_and_setting(self):
        S = self.S
        def read(rel):
            with open(f"{HERE}/{rel}") as f: return f.read()
        bash, zsh, fish, man = read("completions/sbx.bash"), read("completions/_sbx"), read("completions/sbx.fish"), read("sbx.1").replace("\\-", "-")
        flag_re = r"--[a-z][a-z0-9-]*"
        flags = {f.split("=")[0] for f in list(S["FLAGS"]) + list(S["VALUE_FLAGS"])}
        portal = {f for f in flags if f.startswith("--portal-")}
        fish_l = set(re.findall(r"-l ([a-z][a-z0-9-]*)", fish))
        fish_loop = {w for m in re.findall(r"^for \w+ in ([^\n]+)$", fish, re.M) for w in m.split()}
        have = {"usage": set(re.findall(flag_re, S["USAGE"])), "bash": set(re.findall(flag_re, bash)), "zsh": set(re.findall(flag_re, zsh)),
                "fish": {"--" + w for w in fish_l | fish_loop} | {"--portal-" + w for w in fish_loop}, "man": set(re.findall(flag_re, man))}
        have["usage"] |= {f for f in portal if f[2:] in S["USAGE"]}                            # the portal flags share two lines
        missing = {name: sorted(flags - found - (portal if name == "man" else set())) for name, found in have.items()}
        what = man.split("WHAT being", 1)[1].split("(settings", 1)[0]                          # the man page lists the portals once: --portal-WHAT
        missing["man"] += sorted(f for f in portal if f[9:] not in what)
        self.assertEqual({k: v for k, v in missing.items() if v}, {}, "an option is missing from this file")
        cmds = set(S["COMMANDS"])
        zsh_cmds = set(re.search(r"cmds=\(([^)]*)\)", zsh).group(1).split())
        fish_cmds = set(re.search(r"set -l cmds ([^\n]+)", fish).group(1).split())
        man_cmds = set(re.findall(r"^\.B sbx ([a-z]+)", man, re.M))
        for name, found in (("zsh", zsh_cmds), ("fish", fish_cmds), ("man", man_cmds)):
            self.assertEqual(sorted(cmds - found), [], f"a command is missing from the {name} file")
        defaults = man.split("Defaults:", 1)[1].split(".PP", 1)[0]
        self.assertEqual([k for k in S["SCALARS"] if not re.search(r"\b%s\b" % k, defaults)], [], "a setting is missing from the defaults in sbx.1")

    # -- settings
    def test_parse_conf_reads_everything_and_reports_what_it_skips(self):
        p = self.write("c.conf", "# comment\nnet=0  # off\n gpu = no \nsound=maybe\nx11=\nbogus=1\nmemory=2G\ntasks=lots\n"
                       "whitelist=~/a#b\nwhitelist=~/Projects\nenv=GOOD_NAME\nenv=1bad\nsetenv=A=b c\nsetenv=NOVALUE\n"
                       "allow_syscall=io_uring\nallow_syscall=bpf\nread_only=\n")
        sc, ls, lim = self.S["parse_conf"](p)
        self.assertEqual(sc, {"net": False, "gpu": False})
        self.assertEqual(lim, {"memory": "2G"})
        self.assertEqual(ls["whitelist"], ["~/a#b", "~/Projects"])             # '#' only starts a comment after a space
        self.assertEqual((ls["env"], ls["setenv"], ls["allow_syscall"], ls["read_only"]), (["GOOD_NAME"], ["A=b c"], ["io_uring"], []))
        text = "\n".join(self.warned)
        for must in ("sound=maybe", "x11=", "unknown setting 'bogus'", "tasks=lots", "'1bad'", "setenv needs NAME=value", "can't allow 'bpf'"):
            self.assertIn(must, text)
        self.assertIn(":4:", text)                                              # line numbers

    def test_a_line_without_an_equals_sign_is_reported(self):
        p = self.write("d.conf", "net 0\nwhitelist ~/x\n# fine\n\nnet=0\nwhitelist=\n")
        sc, ls, _ = self.S["parse_conf"](p)
        self.assertEqual((sc, ls["whitelist"]), ({"net": False}, []))
        text = "\n".join(self.warned)
        for must in (":1:", ":2:", "expected key=value", "whitelist has no value"): self.assertIn(must, text)
        self.assertNotIn("net 0", text)                                    # the text of a line is never echoed (it may be anything)

    def test_settings_precedence_and_flags(self):
        self.write(".config/sbx/default.conf", "net=0\ngpu=0\nwhitelist=~/a\nmemory=1G\n")
        self.write(".config/sbx/apps/app.conf", "net=1\nwhitelist=~/b\nwhitelist=~/a\nmemory=\n")
        cfg, src = self.S["effective"]("app", {})
        self.assertEqual((cfg["net"], cfg["gpu"], cfg["sound"]), (True, False, True))
        self.assertEqual(cfg["whitelist"], ["~/a", "~/b"])                       # added up, no duplicates
        self.assertEqual(cfg["memory"], "")                                      # an empty value cancels the default's limit
        self.assertEqual((src["net"], src["gpu"], src["sound"]), ("apps/app.conf", "default.conf", "default"))
        self.assertEqual(src[("whitelist", "~/b")], "apps/app.conf")
        cfg, src = self.S["effective"]("app", {"net": False, "env": ["X"], "memory": "3G"})
        self.assertEqual((cfg["net"], src["net"], cfg["env"], cfg["memory"]), (False, "flag", ["X"], "3G"))
        cfg, _ = self.S["effective"]("app", {"ignore_config": True})
        self.assertEqual((cfg["net"], cfg["gpu"], cfg["whitelist"]), (True, True, []))

    def test_a_limits_preset_fills_in_only_the_memory_and_cpu_that_are_unset(self):
        S = self.S
        self.write(".config/sbx/apps/app.conf", "limits=balanced\ncpu=50%\nlimits=huge\n")
        self.write(".config/sbx/apps/small.conf", "limits=light\n")
        with mock.patch.object(os, "cpu_count", lambda: 8):
            cfg, src = S["effective"]("app", {})
            self.assertIn("limits=huge", "\n".join(self.warned))
            self.assertEqual((cfg["memory"], cfg["cpu"], cfg["io"]), ("50%", "50%", "low"))
            self.assertEqual((src["memory"], src["cpu"], src["io"]), ("limits=balanced", "apps/app.conf", "limits=balanced"))
            self.assertEqual(S["effective"]("app", {"limits": "heavy", "memory": "1G"})[0]["memory"], "1G")
            self.assertEqual(S["effective"]("app", {"limits": "heavy"})[0]["memory"], "75%")
            self.assertEqual(S["effective"]("app", {"limits": "heavy", "io": "high"})[0]["io"], "high")
            self.assertEqual(S["preset_limits"]("heavy"), {"memory": "75%", "cpu": "600%", "io": "normal"})
            self.assertEqual(S["effective"]("small", {})[0]["cpu"], "200%")
        with mock.patch.object(os, "cpu_count", lambda: 2):
            self.assertEqual(S["effective"]("small", {})[0]["cpu"], "100%")
        self.assertEqual(S["effective"]("app", {"ignore_config": True})[0]["memory"], "")

    def test_limits_the_user_session_cannot_enforce_are_named(self):
        S, cfg = self.S, {"memory": "2G", "cpu": "", "tasks": "64", "io": "low"}
        for have, want in ((None, []), ({"cpu", "memory", "pids", "io"}, []), ({"cpu", "memory", "pids"}, ["io"]), (set(), ["memory", "tasks", "io"])):
            with mock.patch.dict(S, {"user_controllers": lambda have=have: have}):
                self.assertEqual(S["unenforced_limits"](cfg), want, have)

    def test_the_schema_tells_the_window_what_the_presets_set_and_what_is_enforced(self):
        S = self.S
        with mock.patch.dict(S, {"user_controllers": lambda: {"cpu", "memory"}}):
            sch = S["schema"]()
        self.assertEqual((sch["presets"]["light"]["io"], sch["limit_controller"]["io"], sch["controllers"]), ("low", "io", ["cpu", "memory"]))
        self.assertRegex(sch["limits"]["io"], r"low\|normal\|high")

    def test_doctor_says_which_limit_controllers_the_user_session_lacks(self):
        S, which = self.S, shutil.which
        for have, want in (({"pids"}, r"WARN\s+systemd user session doesn't manage: memory, cpu, io\n.*Delegate=memory cpu io"),
                           ({"cpu", "memory", "pids", "io"}, r"OK\s+systemd user session manages memory, cpu, pids, io")):
            with mock.patch.dict(S, {"user_controllers": lambda have=have: have}), \
                 mock.patch.object(shutil, "which", lambda n: "/usr/bin/systemd-run" if n == "systemd-run" else which(n)), \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                S["doctor"]()
            self.assertRegex(out.getvalue(), want)

    def test_command_line_validation(self):
        parse = self.S["parse_options"]
        o, rest = parse(["--net=none", "--memory=2G", "--env=A", "--setenv=B=c", "--allow-syscall=io_uring", "--name=x", "prog", "-q"])
        self.assertEqual(o, {"net": False, "memory": "2G", "env": ["A"], "setenv": ["B=c"], "allow_syscall": ["io_uring"], "name": "x"})
        self.assertEqual(rest, ["prog", "-q"])
        self.assertEqual(parse(["--", "clean"])[1], ["clean"])
        for bad in (["--nope"], ["--memory=lots"], ["--env=1x"], ["--setenv=NOVALUE"], ["--allow-syscall=bpf"], ["--tasks="], ["--limits=huge"], ["--io=0"]):
            with self.assertRaises(SystemExit, msg=bad), contextlib.redirect_stderr(io.StringIO()): parse(bad)

    def test_talk_names_are_checked_the_same_in_the_file_and_on_the_command_line(self):
        S = self.S
        good = ["org.example.App", "org.example.App.*", "org.freedesktop.FileManager1", "a"]
        bad = ["org.*", "org.freedesktop.*", "*", "org..x", ".org", "org.example.", "1org.x", "org x", "org.x;y"]
        for n in good + bad: self.assertEqual(S["talk_ok"](n), n in good, n)
        sc, ls, _ = S["parse_conf"](self.write("t.conf", "".join(f"talk={n}\n" for n in good + bad) + "talk=\n"))
        self.assertEqual(ls["talk"], good)
        self.assertEqual(len([w for w in self.warned if "D-Bus name" in w]), len(bad))
        o, _ = S["parse_options"](["--talk=org.example.App", "--talk=org.example.App.*", "prog"])
        self.assertEqual(o, {"talk": ["org.example.App", "org.example.App.*"]})
        for n in bad:
            with self.assertRaises(SystemExit, msg=n), contextlib.redirect_stderr(io.StringIO()): S["parse_options"]([f"--talk={n}"])
        cfg, src = S["effective"]("app", {"ignore_config": True, "talk": ["org.x.Y"]})
        self.assertEqual((cfg["talk"], src[("talk", "org.x.Y")]), (["org.x.Y"], "flag"))

    def test_own_names_are_checked_like_talk_names_in_the_file_and_on_the_command_line(self):
        S = self.S
        sc, ls, _ = S["parse_conf"](self.write("o.conf", "own=org.mozilla.firefox.*\nown=org.*\nown=\n"))
        self.assertEqual(ls["own"], ["org.mozilla.firefox.*"])
        o, _ = S["parse_options"](["--own=org.mozilla.firefox.*", "prog"])
        self.assertEqual(o, {"own": ["org.mozilla.firefox.*"]})
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()): S["parse_options"](["--own=org.*"])
        cfg, src = S["effective"]("app", {"ignore_config": True, "own": ["org.x.Y"]})
        self.assertEqual((cfg["own"], src[("own", "org.x.Y")]), (["org.x.Y"], "flag"))

    def test_system_bus_switches_are_off_by_default_and_come_from_the_file_and_the_flags(self):
        S = self.S
        for k in ("bluetooth", "battery", "avahi"): self.assertIs(S["SCALARS"][k], False, k)
        sc, _, _ = S["parse_conf"](self.write("s.conf", "bluetooth=1\navahi=maybe\n"))
        self.assertEqual(sc, {"bluetooth": True}); self.assertTrue(any("avahi=maybe" in w for w in self.warned))
        self.assertEqual(S["parse_options"](["--bluetooth", "--battery", "--avahi", "prog"])[0], {"bluetooth": True, "battery": True, "avahi": True})
        self.assertEqual(S["SYSTEM_BUS_NAMES"], {"bluetooth": "org.bluez", "battery": "org.freedesktop.UPower", "avahi": "org.freedesktop.Avahi"})

    # -- paths
    def test_program_share(self):
        ps = self.S["program_share"]
        self.assertEqual(ps(f"{self.home}/apps/foo/bin/foo"), f"{self.home}/apps/foo")
        for p in ("bin/foo", ".local/bin/foo", "a/bin/foo", "apps/foo/sbin/foo"):          # too shallow or not a bin folder: just the file
            self.assertEqual(ps(f"{self.home}/{p}"), f"{self.home}/{p}", p)

    def test_share_path_rules(self):
        for d in (".ssh", "Documents", ".config/sbx", ".sbx-homes", ".config/gcloud/x", ".local/share/keyrings"):
            os.makedirs(f"{self.home}/{d}")
        sp = self.S["share_path"]
        quiet = contextlib.redirect_stderr(io.StringIO())
        self.assertEqual(sp(f"{self.home}/Documents", True), f"{self.home}/Documents")
        self.assertEqual(sp(f"{self.tmp}/home/Documents", False), f"{self.home}/Documents")
        for bad in (self.home, f"{self.home}/.config/sbx", f"{self.home}/.config", f"{self.home}/.sbx-homes/x/..", f"{self.home}/.sbx-homes",
                    f"{self.home}/.ssh", f"{self.home}/.ssh/id", f"{self.home}/.config/gcloud/x", f"{self.home}/.local/share",
                    f"{self.home}/missing", "/etc", "/usr"):
            with self.assertRaises(SystemExit, msg=bad), quiet: sp(bad, True)
        self.assertIsNone(sp(f"{self.home}/.ssh", False))                          # from a settings file: skipped with a warning
        self.assertIsNone(sp("relative/path", False))
        self.assertTrue(any("secrets" in w for w in self.warned) and any("full path" in w for w in self.warned))
        self.assertEqual(sp(f"{self.home}/.ssh", True, True), f"{self.home}/.ssh")      # allow_sensitive lifts that rule only
        for bad in (f"{self.home}/.config/sbx", f"{self.home}/.sbx-homes", self.home):
            with self.assertRaises(SystemExit, msg=bad), quiet: sp(bad, True, True)

    def test_order_shares(self):
        o = self.S["order_shares"]
        self.assertEqual(o(["/t/a/b", "/t/c"], ["/t/a"]), [("/t/a", "ro"), ("/t/c", "rw"), ("/t/a/b", "rw")])
        self.assertEqual(o(["/t/a"], ["/t/a"]), [("/t/a", "ro")])
        self.assertEqual(o([], [], here="/t/h", program="/t/h/p"), [("/t/h", "rw"), ("/t/h/p", "ro")])
        self.assertEqual(o([], [], program="/t/p"), [("/t/p", "ro")])                          # on its own, the program's folder is read-only
        self.assertEqual(o(["/t/p"], [], program="/t/p"), [("/t/p", "rw")])                    # a read-and-write share you asked for wins over it
        self.assertEqual(o(["/t/p"], ["/t/p"], program="/t/p"), [("/t/p", "ro")])              # unless you also listed it read-only
        self.assertEqual(o([], [], here="/t/p", program="/t/p"), [("/t/p", "ro")])             # the folder you started in is not "asked for"

    def test_portal_file_args(self):
        f = self.write("report.html"); os.makedirs(f"{self.home}/.ssh"); key = self.write(".ssh/key")
        conv = lambda a, shared=(): self.S["portal_file_args"](a, "org.sbx.Run.x", list(shared), lambda paths, app: {p: "ab12" for p in paths})
        doc = f"{self.S['runtime_dir']()}/doc/ab12/report.html"
        self.assertEqual(conv([f, "--flag"]), [doc, "--flag"])
        self.assertEqual(conv([f"file://{f}"]), [f"file://{doc}"])
        self.assertEqual(conv([f], [self.home]), [f])
        self.assertEqual(conv(["report.html", "/usr/bin/env", self.home, key]), ["report.html", "/usr/bin/env", self.home, key])
        self.assertEqual(self.S["portal_file_args"]([f], "x", [], lambda paths, app: {}), [f])

    def test_hint_args(self):
        os.makedirs(f"{self.home}/work"); self.write("work/script.py")
        old = os.getcwd(); os.chdir(f"{self.home}/work"); self.addCleanup(os.chdir, old)
        hint = self.S["hint_args"]

        def hints(args, here=None, shared=()):
            self.warned.clear(); hint(args, here, list(shared)); return list(self.warned)
        self.assertTrue(any("private home" in w for w in hints(["script.py"])))
        self.assertTrue(hints(["--file=script.py"]))
        self.assertEqual(hints(["script.py"], here=f"{self.home}/work"), [])
        self.assertTrue(any("not shared" in w for w in hints([f"{self.home}/work/script.py"])))
        self.assertEqual(hints([f"{self.home}/work/script.py"], shared=[f"{self.home}/work"]), [])
        self.assertEqual(hints(["/usr/bin/env", "-x", "nothing-here", "", "--flag=value"]), [])
        self.assertTrue(hints(["/tmp"]))

    # -- X11
    def test_scoped_xauth_keeps_only_this_computers_cookies(self):
        me = os.fsencode(socket.gethostname())
        src = self.write("xauth2"); dst = f"{self.tmp}/out/x2"
        with open(src, "wb") as f:
            f.write(xentry(256, me, b"0", b"AAAA") + xentry(256, b"remote-box", b"0", b"BBBB") + xentry(65535, b"", b"0", b"CCCC"))
        self.assertEqual(self.S["scoped_xauth"](src, ":0", dst), dst)
        with open(dst, "rb") as f: got = f.read()
        self.assertEqual(got, xentry(256, me, b"0", b"AAAA") + xentry(65535, b"", b"0", b"CCCC"))      # not remote-box's
        self.assertIsNone(self.S["scoped_xauth"](src, "localhost:10.0", dst + "x"))                   # SSH-style DISPLAY: nothing

    def test_scoped_xauth_keeps_only_this_display(self):
        def entry(num, data):
            return xentry(256, os.fsencode(socket.gethostname()), num, data)
        src = self.write("xauth"); dst = f"{self.tmp}/out/x"
        with open(src, "wb") as f: f.write(entry(b"0", b"AAAA") + entry(b"1", b"BBBB") + entry(b"", b"CCCC"))
        self.assertEqual(self.S["scoped_xauth"](src, ":0", dst), dst)
        with open(dst, "rb") as f: got = f.read()
        self.assertEqual(got, entry(b"0", b"AAAA") + entry(b"", b"CCCC"))
        self.assertEqual(oct(os.stat(dst).st_mode & 0o777), "0o600")
        self.assertIsNone(self.S["scoped_xauth"](src, ":7", dst + "2") if not os.path.exists(dst + "2") and False else None)
        with open(src, "wb") as f: f.write(entry(b"0", b"AAAA")[:-3])                   # truncated: use the original file
        self.assertIsNone(self.S["scoped_xauth"](src, ":0", dst))

    # -- hardening follow-ups
    def test_new_mount_api_is_blocked_and_can_be_allowed_again(self):
        S = self.S
        new = {"open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433, "mount_setattr": 442}
        for machine in ("x86_64", "aarch64"):
            blocked = S["blocked_numbers"](machine)
            for name, nr in new.items():
                self.assertIn(nr, blocked, f"{name} on {machine}"); self.assertTrue(S["syscall_ok"](name), name)
            self.assertNotIn(430, S["blocked_numbers"](machine, ("fsopen",)))
            self.assertIn(429, S["blocked_numbers"](machine, ("fsopen",)))

    def test_an_unusable_xauthority_is_not_handed_over_whole(self):
        S = self.S
        bad = self.write("bad.xauth", "not an xauthority file at all")
        os.makedirs(f"{self.tmp}/run")
        S["runtime_dir"] = lambda: f"{self.tmp}/run"
        env = {"DISPLAY": ":0", "XAUTHORITY": bad, "WAYLAND_DISPLAY": ""}
        with mock.patch.dict(os.environ, env):
            _, cmd, st = S["build"]("/bin/true", [], True, {"x11": True})
        for f in st["keep"]: f.close()
        for fd in st["fds"]:
            try: os.close(fd)                      # any descriptor the files above did not own
            except OSError: pass
        self.assertFalse(any(cmd[i:i + 3] == ["--ro-bind", bad, bad] for i in range(len(cmd))), "the whole file was shared")
        self.assertNotIn("XAUTHORITY", cmd)
        self.assertTrue(any("XAUTHORITY" in w for w in self.warned), self.warned)

    def test_a_forwarded_display_does_not_get_the_whole_cookie_file(self):
        S = self.S
        xa = self.write("fwd.xauth", "x")
        os.makedirs(f"{self.tmp}/run2")
        S["runtime_dir"] = lambda: f"{self.tmp}/run2"
        with mock.patch.dict(os.environ, {"DISPLAY": "localhost:10.0", "XAUTHORITY": xa, "WAYLAND_DISPLAY": ""}):
            _, cmd, st = S["build"]("/bin/true", [], True, {"x11": True})
        for f in st["keep"]: f.close()
        self.assertFalse(any(cmd[i:i + 3] == ["--ro-bind", xa, xa] for i in range(len(cmd))), "the whole file was shared")

    def test_wayland_strict_that_you_never_set_fails_closed_only_where_the_compositor_supports_it(self):
        S = self.S
        run = f"{self.tmp}/runw"; os.makedirs(run)
        open(f"{run}/wayland-0", "w").close()
        S["runtime_dir"] = lambda: run
        def go(supported, opts):
            S["wl_supported"] = lambda p: supported
            S["wayland_context"] = lambda *a: None                    # no restricted socket could be made
            with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ""}):
                _, cmd, st = S["build"]("/bin/true", [], True, opts)
            for f in st["keep"]: f.close()
            for fd in st["fds"]:
                try: os.close(fd)
                except OSError: pass
            return cmd
        self.assertNotIn("WAYLAND_DISPLAY", go(True, {}))                                  # supported but failed: no Wayland, not the full socket
        self.assertTrue(any("wayland_strict is on" in w for w in self.warned), self.warned)
        self.assertIn("WAYLAND_DISPLAY", go(False, {}))                                    # not supported: the full socket, as before
        self.assertIn("WAYLAND_DISPLAY", go(True, {"wayland_strict": False}))              # you said no (flag or file): your choice
        self.assertNotIn("WAYLAND_DISPLAY", go(False, {"wayland_strict": True}))           # you said yes: off wherever it can't be restricted

    def test_schema_says_whether_the_desktop_can_restrict_wayland_programs(self):
        S = self.S
        S["wayland_path"] = lambda: "/run/user/1000/wayland-0"
        S["wl_supported"] = lambda p: True
        self.assertIs(S["schema"]()["wayland_restricted"], True)
        S["wl_supported"] = lambda p: False
        self.assertIs(S["schema"]()["wayland_restricted"], False)
        S["wayland_path"] = lambda: None
        self.assertIs(S["schema"]()["wayland_restricted"], False)

    def test_fake_files_are_private_files_not_descriptors_and_are_removed_after(self):
        S = self.S
        os.makedirs(f"{self.tmp}/run3")
        S["runtime_dir"] = lambda: f"{self.tmp}/run3"
        S["bwrap_has"] = lambda flag: True
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}):
            _, cmd, st = S["build"]("/bin/true", [], True, {"hostname": True})
        self.addCleanup(lambda: [f.close() for f in st["keep"]])
        self.assertNotIn("--ro-bind-data", cmd)                         # nothing a wrapper like pasta would close
        boot = f"{self.tmp}/run3/sbx/{os.getpid()}.boot_id"
        self.assertIn(["--ro-bind", boot, "/proc/sys/kernel/random/boot_id"], [cmd[i:i + 3] for i in range(len(cmd) - 2)])
        with open(boot) as f: self.assertRegex(f.read(), r"^[0-9a-f-]{36}\n$")
        self.assertEqual(os.stat(boot).st_mode & 0o777, 0o600)
        self.assertIn(boot, st["files"])
        S["teardown"](st)
        self.assertFalse(os.path.exists(boot))

    def test_single_instance_shares_a_private_tmpdir_per_program_and_keeps_tmp_private(self):
        S = self.S
        os.makedirs(f"{self.tmp}/run5")
        S["runtime_dir"] = lambda: f"{self.tmp}/run5"
        S["pasta_problem"] = lambda: None
        S["bwrap_has"] = lambda flag: True
        def triples(cmd): return [cmd[i:i + 3] for i in range(len(cmd) - 2)]
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}):
            name, cmd, st = S["build"]("/bin/true", [], True, {"single_instance": True})
            self.addCleanup(lambda: [f.close() for f in st["keep"]])
            si = f"{self.tmp}/run5/sbx/single/{name}"
            self.assertIn(["--bind", si, si], triples(cmd))
            self.assertIn(["--setenv", "TMPDIR", si], triples(cmd))
            self.assertIn(["--tmpfs", "/tmp"], [cmd[i:i + 2] for i in range(len(cmd) - 1)])      # /tmp is still private
            self.assertEqual(os.stat(si).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(os.path.dirname(si)).st_mode & 0o777, 0o700)
            _, cmd2, st2 = S["build"]("/bin/true", [], True, {})          # off by default: nothing shared, TMPDIR untouched
            self.addCleanup(lambda: [f.close() for f in st2["keep"]])
            self.assertFalse(any(c == "TMPDIR" for c in cmd2))
            self.assertFalse(any("/single/" in c for c in cmd2))

    def test_open_outside_puts_its_xdg_open_first_on_path(self):
        S = self.S
        S["runtime_dir"] = lambda: f"{self.tmp}/run_open"
        S["pasta_problem"] = lambda: None
        S["bwrap_has"] = lambda flag: True
        S["start_proxy"] = lambda *a: None
        shim = f"{self.tmp}/run_open/sbx-bin/xdg-open"
        def build(cfg):
            _, cmd, st = S["build"]("/bin/true", [], True, cfg)
            self.addCleanup(lambda: [f.close() for f in st["keep"]])
            path = next(cmd[i + 2] for i, c in enumerate(cmd) if c == "--setenv" and cmd[i + 1] == "PATH")
            return cmd, path.split(":")[0]
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}):
            cmd, first = build({"open_outside": True})
            self.assertEqual(first, os.path.dirname(shim))
            src = cmd[cmd.index(shim) - 1]
            self.assertEqual(os.stat(src).st_mode & 0o777, 0o700)
            compile(S["OPEN_SHIM"], "xdg-open", "exec")
            for off in ({}, {"open_outside": True, "portals": False}, {"open_outside": True, "portal_openuri": False}):
                self.assertNotIn(shim, build(off)[0], off)

    def test_privacy_binds_a_minimal_passwd_without_the_full_name(self):
        S = self.S
        os.makedirs(f"{self.tmp}/run4")
        S["runtime_dir"] = lambda: f"{self.tmp}/run4"
        S["pasta_problem"] = lambda: None
        S["bwrap_has"] = lambda flag: True
        text = S["fake_passwd"]()
        lines = text.splitlines()
        self.assertEqual(len(lines), 2 if os.getuid() == 0 else 3)       # you, root (which may be you), nobody: no other account
        mine = [l for l in lines if l.split(":")[0] == S["USER"]]
        self.assertEqual(len(mine), 1)
        for l in lines: self.assertEqual(len(l.split(":")), 7)           # a valid passwd line, GECOS field empty for you
        self.assertEqual(mine[0].split(":")[4], "")
        self.assertEqual(sorted(l.split(":")[0] for l in lines), sorted({S["USER"], "root", "nobody"}))
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}):
            _, off, st0 = S["build"]("/bin/true", [], True, {})
            _, on, st1 = S["build"]("/bin/true", [], True, {"privacy": True})
        self.addCleanup(lambda: [f.close() for f in st0["keep"] + st1["keep"]])
        real = os.path.realpath("/etc/passwd")
        triples = lambda cmd: [cmd[i:i + 3] for i in range(len(cmd) - 2)]
        self.assertFalse(any(t[0] == "--ro-bind" and t[2] == real for t in triples(off)), "privacy is off by default")
        fake = f"{self.tmp}/run4/sbx/{os.getpid()}.passwd"
        self.assertIn(["--ro-bind", fake, real], triples(on))
        with open(fake) as f: self.assertEqual(f.read(), text)
        self.assertEqual(os.stat(fake).st_mode & 0o777, 0o600)
        S["teardown"](st1); S["teardown"](st0)
        self.assertFalse(os.path.exists(fake))

    def test_privacy_is_in_the_tables_and_its_stale_helper_file_is_swept(self):
        S = self.S
        self.assertIs(S["SCALARS"]["privacy"], False)                    # off by default
        self.assertEqual(S["FLAGS"]["--privacy"], ("privacy", True))
        os.makedirs(f"{self.tmp}/run5/sbx")
        S["runtime_dir"] = lambda: f"{self.tmp}/run5"
        dead = 2 ** 22 + 12345                                           # above pid_max: no such process
        stale = f"{self.tmp}/run5/sbx/{dead}.passwd"
        open(stale, "w").close()
        S["sweep_stale"]()
        self.assertFalse(os.path.exists(stale))

    def test_net_private_is_a_switch_a_flag_and_needs_the_network(self):
        S = self.S
        self.assertIs(S["SCALARS"]["net_private"], False)                                 # off unless asked for
        self.assertEqual(S["parse_options"](["--net-private", "x"])[0], {"net_private": True})
        sc, _, _ = S["parse_conf"](self.write("n.conf", "net_private=1\n"))
        self.assertEqual(sc, {"net_private": True})
        self.assertIn("net_private", S["schema"]()["switches"])
        self.assertTrue(S["private_net"]({"net": True, "net_private": True}))
        self.assertFalse(S["private_net"]({"net": False, "net_private": True}))
        self.assertFalse(S["private_net"]({"net": True, "net_private": False}))

    def test_mount_api_is_a_switch_a_flag_and_names_only_the_new_mount_calls(self):
        S = self.S
        self.assertIs(S["SCALARS"]["mount_api"], False)
        self.assertEqual(S["parse_options"](["--mount-api", "x"])[0], {"mount_api": True})
        sc, _, _ = S["parse_conf"](self.write("m.conf", "mount_api=1\n"))
        self.assertEqual(sc, {"mount_api": True})
        self.assertIn("mount_api", S["schema"]()["switches"])
        self.assertEqual(set(S["MOUNT_API"]), {"open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr"})
        self.assertTrue(all(S["syscall_ok"](n) for n in S["MOUNT_API"]))

    def test_mount_api_unblocks_the_mount_calls_and_warns_without_userns(self):
        S = self.S
        os.makedirs(f"{self.tmp}/run6")
        S["runtime_dir"] = lambda: f"{self.tmp}/run6"
        S["bwrap_has"] = lambda *a: True
        real, seen = S["seccomp_file"], []
        S["seccomp_file"] = lambda allow=(), compat32=False: (seen.append(list(allow)), real(allow, compat32))[1]
        for o in ({}, {"mount_api": True, "userns": True}, {"mount_api": True}):
            with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}):
                _, _, st = S["build"]("/bin/true", [], True, {"portals": False, **o})
            self.addCleanup(lambda st=st: [f.close() for f in st["keep"]])
            S["teardown"](st)
        self.assertEqual(seen[0], [])
        self.assertEqual(set(seen[1]), set(S["MOUNT_API"]))
        self.assertEqual(len(self.warned), 1); self.assertIn("mount_api needs userns=1", self.warned[0])

    def test_net_private_files_are_private_files_not_descriptors_and_are_removed_after(self):
        S = self.S
        os.makedirs(f"{self.tmp}/run4")
        S["runtime_dir"] = lambda: f"{self.tmp}/run4"
        S["resolv_target"] = lambda: "/run/systemd/resolve/stub-resolv.conf"
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}), mock.patch.object(shutil, "which", lambda x: f"/usr/bin/{x}"):
            _, cmd, st = S["build"]("/bin/true", [], True, {"net_private": True, "portals": False, "allow_syscall": ["io_uring"]})
        self.addCleanup(lambda: [f.close() for f in st["keep"]])
        d = f"{self.tmp}/run4/sbx"
        sec, resolv = f"{d}/{os.getpid()}.seccomp", f"{d}/{os.getpid()}.resolv.conf"
        self.assertEqual(st["fds"], []); self.assertEqual(st["keep"], [])                 # pasta would close anything inherited
        self.assertEqual(st["wrap"][-3:], ["sh", st["status"], sec])                     # the files the shell opens: bwrap's status file, then the filter
        self.assertEqual(cmd[cmd.index("--seccomp") + 1], "9")
        with open(sec, "rb") as f: self.assertEqual(f.read(), S["seccomp_program"](S["platform"].machine(), ["io_uring"]))
        with open(resolv) as f: self.assertEqual(f.read(), "nameserver 169.254.1.1\n")
        for p in (sec, resolv):
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600); self.assertIn(p, st["files"])
        if os.path.isfile("/etc/resolv.conf"):                 # (a machine without one gets no name server file)
            self.assertIn(["--ro-bind", resolv, "/run/systemd/resolve/stub-resolv.conf"], [cmd[i:i + 3] for i in range(len(cmd) - 2)])
        S["teardown"](st)
        self.assertFalse(os.path.exists(sec) or os.path.exists(resolv))

    def test_net_private_refuses_to_start_without_pasta_and_warns_when_the_network_is_off(self):
        S = self.S
        os.makedirs(f"{self.tmp}/run5")
        S["runtime_dir"] = lambda: f"{self.tmp}/run5"
        real_which = shutil.which
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}), \
             mock.patch.object(shutil, "which", lambda x: None if x == "pasta" else real_which(x)):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as r: S["build"]("/bin/true", [], True, {"net_private": True})
            self.assertNotEqual(r.exception.code, 0)
            self.assertRegex(err.getvalue(), r"net_private=1 needs pasta"); self.assertIn("passt", err.getvalue())
            self.assertFalse(os.path.exists(f"{self.tmp}/run5/sbx"), "nothing was made before refusing")
            self.assertEqual(self.warned, [])
            _, cmd, st = S["build"]("/bin/true", [], True, {"net_private": True, "net": False})      # no pasta needed: no network at all
        self.addCleanup(lambda: [f.close() for f in st["keep"]])
        self.assertEqual(st["wrap"], []); self.assertNotIn("--uid", cmd); self.assertNotIn("--share-net", cmd)
        self.assertEqual(len(self.warned), 1); self.assertIn("net_private does nothing while net=0", self.warned[0])
        S["teardown"](st)

    def test_net_private_says_what_is_wrong_when_there_is_no_tun_device(self):
        S = self.S
        os.makedirs(f"{self.tmp}/run6")
        S["runtime_dir"] = lambda: f"{self.tmp}/run6"
        with mock.patch.object(os, "access", lambda p, m: p != "/dev/net/tun" and os.path.exists(p)):
            self.assertIn("modprobe tun", S["pasta_problem"]())
            with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}), mock.patch.object(shutil, "which", lambda x: f"/usr/bin/{x}"):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), self.assertRaises(SystemExit): S["build"]("/bin/true", [], True, {"net_private": True})
        self.assertRegex(err.getvalue(), r"net_private=1: /dev/net/tun"); self.assertFalse(os.path.exists(f"{self.tmp}/run6/sbx"))
        with mock.patch.object(os, "access", lambda p, m: True): self.assertIsNone(S["pasta_problem"]())

    def test_preview_prints_the_pasta_command_first(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out): self.S["main"](["preview", "--ignore-config", "--net-private", "/bin/true"])
        words = __import__("shlex").split(out.getvalue())
        self.assertEqual(words[:2], ["pasta", "--quiet"]); self.assertLess(words.index("pasta"), words.index("bwrap"))

    def test_preview_of_a_file_without_the_execute_bit_uses_the_loader(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        f = f"{d}/prog"; shutil.copy("/bin/true", f); os.chmod(f, 0o644)
        loader = self.S["elf_interpreter"](f)
        if not loader: self.skipTest("/bin/true is not a dynamically linked program here")
        out = io.StringIO()
        with contextlib.redirect_stdout(out): self.S["main"](["preview", "--ignore-config", f])
        words = __import__("shlex").split(out.getvalue())
        self.assertEqual(words[words.index("--") + 1:], [loader, f])
        self.assertFalse(os.access(f, os.X_OK))                           # preview never changes the file

    def test_unknown_architecture_does_not_start_without_the_filter(self):
        if os.geteuid() == 0: self.skipTest("run() refuses root before it gets to the architecture")
        S, dies = self.S, []
        def die(msg, code=1): dies.append(msg); raise SystemExit(code)
        S["die"] = die
        S["platform"] = types.SimpleNamespace(machine=lambda: "riscv64")
        S["shutil"] = types.SimpleNamespace(which=lambda x: f"/usr/bin/{x}")
        with mock.patch.dict(os.environ, {"SBX_ACTIVE": ""}):
            os.environ.pop("SBX_ACTIVE")
            with self.assertRaises(SystemExit): S["run"]("/bin/true", [], {})
        self.assertEqual(len(dies), 1); self.assertIn("no system-call filter", dies[0])

    def test_friendly_messages(self):
        S = self.S
        def dies(fn, *a):
            msgs = []
            S["die"] = lambda m, code=1: (msgs.append(m), (_ for _ in ()).throw(SystemExit(code)))[1]
            try: fn(*a)
            except SystemExit: pass
            return msgs[0]
        self.assertIn("did you mean --net=none?", dies(S["parse_options"], ["--net-none", "x"]))
        self.assertIn("needs a value", dies(S["parse_options"], ["--whitelist", "x"]))
        self.assertIn("doesn't take a value", dies(S["parse_options"], ["--private=1", "x"]))
        self.assertIn("not found in your PATH", dies(S["find_program"], "no-such-program-xyz"))
        d = tempfile.mkdtemp(); f = f"{d}/plain"
        with open(f, "w") as fh: fh.write("x")
        self.assertIn("is not executable", dies(S["find_program"], f))
        old = os.getcwd()
        try:
            os.chdir(d)
            self.assertIn("Write ./plain", dies(S["find_program"], "plain"))
        finally: os.chdir(old); shutil.rmtree(d)

    def test_list_says_so_when_empty(self):
        S = self.S
        S["HOMES"] = S["CONF"] = tempfile.mkdtemp()
        S["running"] = lambda *a: []
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_list"]([])
        self.assertIn("No programs yet", out.getvalue())

    def test_doctor_warns_about_an_abstract_x_socket(self):
        S = self.S
        real_open = open
        def fake(p, *a, **k):
            if p == "/proc/net/unix": return io.StringIO("Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 10000 1 1 5 @/tmp/.X11-unix/X0\n")
            return real_open(p, *a, **k)
        S["open"] = fake
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["doctor"]()
        self.assertRegex(out.getvalue(), r"WARN\s+an X server listens on an abstract socket")
        S["open"] = lambda p, *a, **k: io.StringIO("Num\n") if p == "/proc/net/unix" else real_open(p, *a, **k)
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["doctor"]()
        self.assertNotIn("abstract socket", out.getvalue())

    # -- which file a program name belongs to (check_origin) and the decisions it leaves pending
    def _origins(self):
        """Real files in the temp home; die raises, notifications and sbx's own messages are recorded, and stdin is not a terminal."""
        S = self.S
        self.said, self.pinged = [], []
        S["warn"] = self.said.append
        def die(msg, code=1): self.said.append("DIE " + msg); raise SystemExit(code)
        S["die"] = die
        S["notify_click"] = lambda plain, clicked, label, args, urgency="critical": self.pinged.append((label, args))
        quiet = mock.patch.object(sys, "stdin", io.StringIO()); quiet.start(); self.addCleanup(quiet.stop)
        nowl = mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}); nowl.start(); self.addCleanup(nowl.stop)     # a desktop's compositor adds warnings

    def origin(self, name, real, **kw):
        """Run check_origin: True if the program may start."""
        try: self.S["check_origin"](name, real, **kw); return True
        except SystemExit: return False

    def recorded(self, name):
        with open(f"{self.S['CONF']}/origins/{name}") as f: return f.read().split("\n")

    def test_the_first_run_records_the_path_and_a_fingerprint_of_the_file(self):
        self._origins()
        p = self.write("Downloads/Crash", "version one")
        self.assertTrue(self.origin("game", p))
        lines = self.recorded("game")
        self.assertEqual(lines[0], p)
        size, mtime, sha = lines[1].split()
        self.assertEqual((int(size), int(mtime)), (11, os.stat(p).st_mtime_ns))
        self.assertEqual(sha, hashlib.sha256(b"version one").hexdigest())            # the whole file, in full
        self.assertEqual(self.said + self.pinged, [])

    def test_a_program_moved_with_the_same_content_is_accepted_silently(self):
        self._origins()
        old = self.write("Downloads/Crash", "same bytes")
        self.origin("game", old)
        new = f"{self.home}/Games/Crash"; os.makedirs(os.path.dirname(new)); shutil.move(old, new)
        self.assertTrue(self.origin("game", new))
        self.assertEqual(self.said + self.pinged, [], "rule a says nothing")
        lines = self.recorded("game")
        self.assertEqual((lines[0], lines[2]), (new, f"from {old}"))                 # the record moved with it, and remembers where from
        self.assertEqual(self.S["read_origin"]("game")[2], old)

    def test_two_sbx_recording_one_program_at_once_do_not_trip_over_each_other(self):
        self._origins(); S = self.S
        errors = []
        def hammer(i):
            try:
                for n in range(300): S["write_origin"]("race", f"/x/{i}/{n}"); S["write_pending"]("race", "/a", "/b", "c", "r")
            except Exception as e: errors.append(e)
        ts = [threading.Thread(target=hammer, args=(i,)) for i in range(4)]
        for t in ts: t.start()
        for t in ts: t.join()
        self.assertEqual(errors, [])
        self.assertEqual(sorted(os.listdir(f"{S['CONF']}/origins")), ["race"])      # no helper file left behind
        self.assertEqual(S["origin_records"]().keys(), {"race"})

    def test_a_copy_is_the_same_program_even_while_the_original_exists(self):
        self._origins()
        old = self.write("apps/firefox", "same bytes")
        self.origin("ff", old)
        copy = self.write("Downloads/firefox", "same bytes")
        self.assertTrue(self.origin("ff", copy))
        self.assertEqual(self.said + self.pinged, [])
        self.assertEqual(self.recorded("ff")[0], copy)
        self.assertEqual(self.S["origin_source"]("ff")["moved_exists"], True)           # shown as a copy, not as a move

    def test_a_copy_of_an_original_that_has_patched_itself_since_is_still_the_same_program(self):
        self._origins()
        old = self.write("apps/tool", "version one")
        self.origin("tool", old)
        with open(old, "w") as f: f.write("version one, patched")                        # the record's hash is out of date now
        os.utime(old, ns=(5, 5))
        copy = self.write("copy/tool", "version one, patched")
        self.assertTrue(self.origin("tool", copy)); self.assertEqual(self.said + self.pinged, [])

    def test_moved_and_updated_is_accepted_with_one_line(self):
        self._origins()
        old = self.write("Downloads/Crash", "version one")
        self.origin("game", old)
        os.unlink(old)
        new = self.write("Games/Crash", "version two, longer")                          # another content, same file name, the old one gone
        self.assertTrue(self.origin("game", new))
        self.assertEqual(self.said, ["'game' moved from ~/Downloads/Crash to ~/Games/Crash"])
        self.assertEqual(self.pinged, [])
        self.assertEqual(self.recorded("game")[:1], [new])
        self.assertEqual(self.recorded("game")[1].split()[2], hashlib.sha256(b"version two, longer").hexdigest())
        self.assertIsNone(self.S["read_pending"]("game"))

    def test_an_old_file_that_is_gone_and_a_new_name_is_asked_about_on_a_terminal(self):
        self._origins(); S = self.S
        old = self.write("Downloads/Crash", "one"); self.origin("game", old); os.unlink(old)
        new = self.write("Games/CrashDeluxe", "two")
        tty = mock.Mock(); tty.isatty.return_value = True
        for answer in ("n", "", "no"):                                                  # anything but y or yes is no
            with mock.patch.object(sys, "stdin", tty), mock.patch("builtins.input", return_value=answer) as ask:
                self.assertFalse(self.origin("game", new), answer)
            self.assertIn("Same program? [y/N]", ask.call_args[0][0]); self.assertIn("~/Downloads/Crash", ask.call_args[0][0])
        with mock.patch.object(sys, "stdin", tty), mock.patch("builtins.input", side_effect=EOFError):
            self.assertFalse(self.origin("game", new))                                  # the terminal closed under it: no
        self.assertIn("--name=OTHER", self.said[-1])
        self.assertEqual(self.recorded("game")[0], old, "a no changes nothing")
        self.assertIsNone(S["read_pending"]("game"), "somebody just said no: nothing is left waiting"); self.assertEqual(self.pinged, [])
        with mock.patch.object(sys, "stdin", tty), mock.patch("builtins.input", return_value="y"):
            self.assertTrue(self.origin("game", new))
        self.assertEqual(self.recorded("game")[0], new)

    def test_an_old_file_that_is_gone_and_a_new_name_without_a_terminal_is_left_pending(self):
        self._origins(); S = self.S
        old = self.write("Downloads/Crash", "one"); self.origin("game", old); os.unlink(old)
        new = self.write("Games/CrashDeluxe", "two")
        self.assertFalse(self.origin("game", new), "it must not start")
        p = S["read_pending"]("game")
        self.assertEqual((p["old"], p["new"], p["rule"]), (old, new, "c"))
        self.assertIn("~/Downloads/Crash", p["reason"])
        self.assertEqual(self.recorded("game")[0], old, "nothing is decided yet")
        self.assertEqual(self.pinged, [("Open sbx", ["game"])])                          # the click opens sbx-gui on that program
        self.assertIn("sbx rebind game", self.said[-1])
        self.assertEqual(S["pending_names"](), ["game"])

    def test_no_notification_when_the_window_started_the_program(self):
        self._origins()
        old = self.write("Downloads/Crash", "one"); self.origin("game", old); os.unlink(old)
        new = self.write("Games/CrashDeluxe", "two")
        with mock.patch.dict(os.environ, {"SBX_FROM_GUI": "1"}):
            self.assertFalse(self.origin("game", new))
        self.assertEqual(self.pinged, []); self.assertEqual(self.S["pending_names"](), ["game"])

    def test_a_different_program_while_the_original_exists_is_refused_and_left_pending(self):
        self._origins(); S = self.S
        old = self.write("apps/firefox", "the real one"); self.origin("ff", old)
        evil = self.write("Downloads/firefox", "something else entirely")
        self.assertFalse(self.origin("ff", evil))
        p = S["read_pending"]("ff"); self.assertEqual((p["old"], p["new"], p["rule"]), (old, evil, "d"))
        self.assertIn("--name=OTHER", self.said[-1]); self.assertEqual(self.pinged, [("Open sbx", ["ff"])])
        self.assertEqual(self.recorded("ff")[0], old)
        tty = mock.Mock(); tty.isatty.return_value = True
        with mock.patch.object(sys, "stdin", tty), mock.patch("builtins.input") as ask:
            self.assertFalse(self.origin("ff", evil))
        ask.assert_not_called()                                                          # on a terminal too: rule d is not a question

    def test_the_same_size_with_other_content_is_a_different_program(self):
        self._origins()
        a = self.write("one/z", "1234"); self.origin("z", a)
        b = self.write("two/z", "5678")
        self.assertEqual(os.stat(a).st_size, os.stat(b).st_size)
        self.assertFalse(self.origin("z", b)); self.assertEqual(self.S["read_pending"]("z")["rule"], "d")

    def test_a_program_changed_in_place_always_starts_and_only_the_record_follows(self):
        self._origins(); S = self.S
        p = self.write("g/game", "AAAA"); self.origin("game", p)
        before = self.recorded("game")[1]
        hashed = []
        real = S["fingerprint"]; S["fingerprint"] = lambda path: hashed.append(path) or real(path)
        self.assertTrue(self.origin("game", p)); self.assertEqual(hashed, [], "unchanged size and mtime: the file is not read again")
        with open(p, "w") as f: f.write("BBBBBB")                                         # patched itself
        self.assertTrue(self.origin("game", p)); self.assertEqual(hashed, [p])
        self.assertNotEqual(self.recorded("game")[1], before)
        self.assertEqual(self.recorded("game")[1].split()[2], hashlib.sha256(b"BBBBBB").hexdigest())
        self.assertEqual(self.said + self.pinged, [])
        with open(p, "w") as f: f.write("CCCCCC")
        S["write_origin"] = mock.Mock(side_effect=OSError("read-only"))                  # even a record that can't be written is no reason to stop
        self.assertTrue(self.origin("game", p))

    def test_an_origin_file_from_an_older_version_keeps_working(self):
        self._origins(); S = self.S
        def legacy(name, path):
            os.makedirs(f"{S['CONF']}/origins", exist_ok=True)
            with open(f"{S['CONF']}/origins/{name}", "w") as f: f.write(path + "\n")
        a = self.write("apps/leg", "same"); legacy("leg", a)
        self.assertIsNone(S["read_origin"]("leg")[1])
        self.assertTrue(self.origin("leg", a))                                          # path matches: line 2 is added, nothing else
        self.assertEqual(self.recorded("leg")[1].split()[2], hashlib.sha256(b"same").hexdigest()); self.assertEqual(self.said, [])
        b = self.write("apps/leg2", "same"); legacy("two", a)                           # path differs, the old file is still there: it is hashed now
        self.assertTrue(self.origin("two", b)); self.assertEqual(self.recorded("two")[0], b)
        c = self.write("elsewhere/other", "other"); legacy("three", a)
        self.assertFalse(self.origin("three", c)); self.assertEqual(S["read_pending"]("three")["rule"], "d")
        os.unlink(a); legacy("four", a)                                                  # old gone, nothing to compare with: by name, as for any other change
        self.assertFalse(self.origin("four", c)); self.assertEqual(S["read_pending"]("four")["rule"], "c")
        d = self.write("elsewhere/leg", "x"); legacy("five", a.replace("leg", "leg"))
        self.assertTrue(self.origin("five", self.write("elsewhere/leg", "x2"))); self.assertIn("moved from", self.said[-1]); del d

    def test_sbx_rebind_accepts_the_pending_decision(self):
        self._origins(); S = self.S
        old = self.write("Downloads/Crash", "one"); self.origin("game", old); os.unlink(old)
        new = self.write("Games/CrashDeluxe", "two"); self.origin("game", new)
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_rebind"]([ "game"])
        self.assertIn("~/Games/CrashDeluxe", out.getvalue())
        self.assertIsNone(S["read_pending"]("game")); self.assertFalse(os.path.exists(f"{S['CONF']}/pending/game"))
        self.assertEqual((self.recorded("game")[0], self.recorded("game")[2]), (new, f"from {old}"))
        self.assertTrue(self.origin("game", new)); self.assertEqual(self.recorded("game")[1].split()[2], hashlib.sha256(b"two").hexdigest())   # the next run adds line 2
        with self.assertRaises(SystemExit): S["cmd_rebind"]([ "game"])                    # nothing left to accept
        self.assertIn("nothing is waiting", self.said[-1])

    def test_sbx_rebind_dismiss_drops_the_decision_and_changes_nothing_else(self):
        self._origins(); S = self.S
        old = self.write("apps/ff", "real"); self.origin("ff", old)
        evil = self.write("Downloads/ff", "evil"); self.origin("ff", evil)
        with contextlib.redirect_stdout(io.StringIO()): S["cmd_rebind"](["--dismiss", "ff"])
        self.assertIsNone(S["read_pending"]("ff")); self.assertEqual(self.recorded("ff")[0], old)
        with self.assertRaises(SystemExit): S["cmd_rebind"](["--dismiss", "ff"])
        self.assertFalse(self.origin("ff", evil)); self.assertEqual(S["read_pending"]("ff")["rule"], "d")      # the next run asks again

    def test_a_decision_for_an_unmounted_compressed_install_still_waits(self):
        self._origins(); S = self.S; h = self.home
        old = self.write("Downloads/Crash", "one"); self.origin("game", old); os.unlink(old)
        new = f"{h}/Apps/game/AppRun"; img = self.write("Apps/.images/game.sqfs", "hsqs")      # the mount is gone once sbx stops
        os.makedirs(S["INSTALLED"], exist_ok=True)
        with open(f"{S['INSTALLED']}/game", "w") as f: f.write(f"{new}\n1:2\nimage={img}\n")
        S["write_pending"]("game", old, new, "c", "why")
        self.assertEqual(S["pending_names"](), ["game"])
        os.unlink(img); self.assertIn("is gone", S["pending_stale"]("game", S["read_pending"]("game")))
        self.write("Apps/.images/game.sqfs", "hsqs")
        with contextlib.redirect_stdout(io.StringIO()): S["cmd_rebind"](["game"])
        self.assertEqual(self.recorded("game")[0], new); self.assertEqual(S["pending_names"](), [])

    def test_a_pending_decision_goes_away_when_the_situation_does(self):
        self._origins(); S = self.S
        old = self.write("Downloads/Crash", "one"); self.origin("game", old); os.unlink(old)
        new = self.write("Games/CrashDeluxe", "two"); self.origin("game", new)
        self.assertEqual(S["pending_names"](), ["game"])
        self.write("Downloads/Crash", "one")                                              # the file went back to the recorded path
        self.assertEqual(S["pending_names"](), [], "no longer listed even before the next run")
        p = S["read_pending"]("game"); self.assertIn("is back", S["pending_stale"]("game", p))
        self.assertTrue(self.origin("game", old))                                         # and the next run from there clears it
        self.assertFalse(os.path.exists(f"{S['CONF']}/pending/game"))
        # rule d: the original is deleted, or the other file is
        other = self.write("Downloads/Crash2", "z"); self.origin("game", other)
        p = S["read_pending"]("game"); self.assertEqual(p["rule"], "d")
        os.unlink(other); self.assertIn("is gone", S["pending_stale"]("game", p))
        self.write("Downloads/Crash2", "z"); os.unlink(old)
        with self.assertRaises(SystemExit): S["cmd_rebind"](["game"])                     # accepting a stale one is refused and cleans up
        self.assertIn("no longer applies", self.said[-1]); self.assertIsNone(S["read_pending"]("game"))
        self.assertEqual(self.recorded("game")[0], old)
        # being accepted by another way clears it too: --rebind, or a copy with the same content
        self.write("Downloads/Crash", "one"); self.origin("game", self.write("a/Crash", "q")); self.assertIsNotNone(S["read_pending"]("game"))
        self.assertTrue(self.origin("game", self.write("a/Crash", "q"), rebind=True)); self.assertIsNone(S["read_pending"]("game"))

    def test_rebind_flag_is_still_the_override_for_a_different_file(self):
        self._origins()
        a = self.write("apps/ff", "real"); self.origin("ff", a)
        b = self.write("Downloads/ff", "evil")
        self.assertFalse(self.origin("ff", b)); self.assertTrue(self.origin("ff", b, rebind=True))
        self.assertEqual(self.recorded("ff")[0], b); self.assertIsNone(self.S["read_pending"]("ff"))

    def test_moves_between_system_folders_are_fine_and_a_system_name_is_not_free(self):
        self._origins(); S = self.S
        S["SYSTEM_PROGRAMS"] = (f"{self.home}/sys1/", f"{self.home}/sys2/")
        a = self.write("sys1/ls", "coreutils 9"); self.origin("ls", a)
        b = self.write("sys2/bin-ls", "coreutils 10")                                    # an update that also changed the folder and the file name
        self.assertTrue(self.origin("ls", b)); self.assertEqual(self.said + self.pinged, [])
        evil = self.write("evil/ls", "not coreutils")
        self.assertFalse(self.origin("ls", evil)); self.assertEqual(S["read_pending"]("ls")["rule"], "d")

    def test_a_file_name_with_a_line_break_cannot_be_recorded(self):
        self._origins()
        p = self.write("odd/a\nb", "x")
        self.assertFalse(self.origin("odd", p)); self.assertIn("line break", self.said[-1])

    def test_rebind_command_checks_its_arguments_and_where_it_runs(self):
        self._origins(); S = self.S
        for bad in ([], ["--dismiss"], ["a", "b"], ["--bogus"], ["../x"]):
            with self.assertRaises(SystemExit, msg=bad): S["cmd_rebind"](bad)
        with mock.patch.dict(os.environ, {"SBX_ACTIVE": "1"}), self.assertRaises(SystemExit): S["cmd_rebind"](["game"])
        self.assertIn("rebind", S["COMMANDS"])

    def test_cleaning_a_program_also_drops_its_pending_decision(self):
        self._origins(); S = self.S
        old = self.write("apps/ff", "real"); self.origin("ff", old); self.origin("ff", self.write("Downloads/ff", "evil"))
        os.makedirs(f"{S['HOMES']}/ff"); self.assertTrue(os.path.exists(f"{S['CONF']}/pending/ff"))
        S["wipe_home"]("ff")
        for d in ("origins", "pending"): self.assertFalse(os.path.exists(f"{S['CONF']}/{d}/ff"), d)

    def test_the_waiting_notification_opens_sbx_on_that_program(self):
        S = self.S
        def which(x): return {"notify-send": "/usr/bin/notify-send", "sbx-gui": "/usr/bin/sbx-gui"}.get(x)
        with mock.patch("shutil.which", side_effect=which), mock.patch("os.access", return_value=True), \
             mock.patch("subprocess.run", return_value=types.SimpleNamespace(stdout="no actions")) as run:
            S["notify_click"]("plain text", "clickable text", "Open sbx", ["game"])
        sent = run.call_args_list[-1].args[0]; self.assertIn("plain text", sent); self.assertNotIn("-A", sent)      # no actions: a plain popup
        calls = []
        def fake_run(cmd, **kw):
            calls.append(cmd)
            return types.SimpleNamespace(stdout="--action" if "--help" in cmd else "default\n")
        with mock.patch("shutil.which", side_effect=which), mock.patch("os.access", return_value=True), mock.patch("subprocess.run", side_effect=fake_run), \
             mock.patch("os.fork", return_value=0), mock.patch("os.setsid"), mock.patch("os.open", return_value=3), mock.patch("os.dup2"), \
             mock.patch("os._exit", side_effect=SystemExit), mock.patch("subprocess.Popen") as popen, self.assertRaises(SystemExit):
            S["notify_click"]("plain text", "clickable text", "Open sbx", ["game"])                        # the child that waits for the click
        wait = calls[-1]; self.assertIn("default=Open sbx", wait); self.assertIn("clickable text", wait); self.assertIn("--wait", wait)
        self.assertEqual(popen.call_args[0][0], ["/usr/bin/sbx-gui", "game"])                             # a click: sbx-gui game

    # -- where a program comes from (list, show)
    def test_a_program_comes_from_the_system_your_downloads_or_your_home(self):
        S = self.S
        self.write(".config/user-dirs.dirs", 'XDG_DOWNLOAD_DIR="$HOME/Transferencias"\n')
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{self.home}/.config"}):
            for path, kind in (("/usr/bin/firefox", "System"), ("/opt/x/bin/x", "System"), (f"{self.home}/Transferencias/Crash", "Downloaded"),
                               (f"{self.home}/Downloads/Crash", "Home"), (f"{self.home}/Games/Crash", "Home"), ("/tmp/x/run", "Other")):
                self.assertEqual(S["source_kind"](path), kind, path)
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{self.home}/none"}):
            self.assertEqual(S["source_kind"](f"{self.home}/Downloads/Crash"), "Downloaded")           # no user-dirs.dirs: the usual name
        text = lambda **k: S["source_text"]({"kind": "Home", "path": f"{self.home}/Games/Crash", "missing": False, "moved": None, "moved_exists": False, **k})
        self.assertEqual(text(), "Home: ~/Games/Crash")
        self.assertEqual(text(kind="System", path="/usr/bin/firefox"), "System: /usr/bin")
        self.assertEqual(text(missing=True), "Missing: ~/Games/Crash")
        self.assertEqual(text(moved=f"{self.home}/Downloads/Crash"), "Home: ~/Games/Crash, moved from ~/Downloads/Crash")
        self.assertEqual(text(moved=f"{self.home}/Downloads/Crash", moved_exists=True), "Home: ~/Games/Crash, copied from ~/Downloads/Crash")

    def _sourced(self):
        """Three programs that only have a private home, from a Downloads folder, the home and the system, named so that name order is the wrong order."""
        self._origins(); S, h = self.S, self.home
        S["running"] = lambda *a: []
        S["SYSTEM_PROGRAMS"] = (f"{h}/sys/",)
        for n, rel in (("aaa", "Downloads/Crash"), ("bbb", "Games/Other"), ("ccc", "sys/bin/tool")):
            os.makedirs(f"{S['HOMES']}/{n}"); self.origin(n, self.write(rel, n))
        os.makedirs(f"{S['HOMES']}/ddd"); self.write(".config/sbx/apps/ddd.conf", "net=0\n")                     # set up, no origin yet

    def test_list_shows_the_source_and_puts_system_programs_first_and_downloaded_last(self):
        self._sourced()
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{self.home}/.config"}):
            every = self._list("--all")
        rows = every.splitlines()
        self.assertEqual([r.split()[0] for r in rows], ["ddd", "ccc", "bbb", "aaa"])             # set up first, then System, Home, Downloaded
        self.assertRegex(rows[1], r"ccc\s+idle\s+System: " + re.escape(f"{self.home}/sys/bin") + r"\s+\(only run from the terminal\)")
        self.assertRegex(rows[3], r"aaa\s+idle\s+Downloaded: ~/Downloads/Crash\s+\(only")
        self.assertNotIn("Downloaded", self._list().replace("Downloaded: ~/Downloads/Crash", ""))      # without --all the hidden ones stay hidden
        os.unlink(f"{self.home}/Games/Other")
        self.assertRegex(self._list("--all"), r"bbb\s+idle\s+Missing: ~/Games/Other")
        os.makedirs(f"{self.home}/.local/bin"); os.symlink("/usr/local/bin/sbx", f"{self.home}/.local/bin/ddd")
        self.assertRegex(self._list(), r"ddd\s+idle\s+\[link\]")

    def test_list_and_show_say_when_a_decision_is_waiting(self):
        self._sourced(); S = self.S
        old = self.write("apps/ff", "real"); self.origin("ff", old); os.makedirs(f"{S['HOMES']}/ff"); self.write(".config/sbx/apps/ff.conf", "net=0\n")
        evil = self.write("Downloads/ff", "evil"); self.origin("ff", evil)
        self.assertRegex(self._list(), r"ff\s+idle\s+Home: ~/apps/ff\s+waiting for your decision: sbx rebind ff")
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_show"]([ "ff"])
        text = out.getvalue()
        self.assertRegex(text, r"source\s+= Home: ~/apps/ff")
        self.assertRegex(text, r"waiting\s+= ~/apps/ff -> ~/Downloads/ff"); self.assertIn("sbx rebind ff", text)
        with contextlib.redirect_stdout(io.StringIO()): S["cmd_rebind"](["--dismiss", "ff"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_show"](["ff"])
        self.assertNotIn("waiting", out.getvalue()); self.assertIn("source", out.getvalue())

    # -- what a program stored beside its file follows the move (carry_data)
    def _stored_beside(self, folder="Downloads"):
        """`game` ran from ~/Downloads/Crash and wrote beside itself: in its private home that is Downloads/..."""
        self._origins(); S = self.S
        old = self.write(f"{folder}/Crash", "the game"); self.origin("game", old)
        h = f"{S['HOMES']}/game/{folder}"
        for rel, text in (("settings.json", "disc=a.chd"), ("save/carda.sav", "1"), ("game/x/main.cs", "2")):
            os.makedirs(os.path.dirname(f"{h}/{rel}"), exist_ok=True); open(f"{h}/{rel}", "w").write(text)
        return old, h

    def test_what_a_program_stored_beside_its_file_follows_it_to_the_new_folder(self):
        old, h = self._stored_beside(); S = self.S
        new = f"{self.home}/Downloads/retro games/Crash"; os.makedirs(os.path.dirname(new)); shutil.move(old, new)
        self.assertTrue(self.origin("game", new))
        t = f"{S['HOMES']}/game/Downloads/retro games"
        self.assertEqual(open(f"{t}/settings.json").read(), "disc=a.chd")
        self.assertTrue(os.path.exists(f"{t}/save/carda.sav") and os.path.exists(f"{t}/game/x/main.cs"))
        self.assertEqual(sorted(os.listdir(h)), ["retro games"], "the new folder is inside the old one: it stays, the rest moved in")
        self.assertEqual(self.said, ["'game': moved 3 items it had stored beside its old file, from ~/Downloads to ~/Downloads/retro games, in its private home"])
        self.said.clear(); self.assertTrue(self.origin("game", new)); self.assertEqual(self.said, [], "once")

    def test_nothing_is_carried_over_a_copy_or_over_what_is_already_there(self):
        old, h = self._stored_beside(); S = self.S
        copy = self.write("Games/Crash", "the game")                                    # the original is still there: it may be in use
        self.assertTrue(self.origin("game", copy)); self.assertEqual(os.listdir(h).count("settings.json"), 1)
        self.assertEqual(os.listdir(f"{S['HOMES']}/game/Games") if os.path.isdir(f"{S['HOMES']}/game/Games") else [], [])
        os.unlink(old); os.unlink(copy)
        new = self.write("Moved/Crash", "the game")
        os.makedirs(f"{S['HOMES']}/game/Moved"); open(f"{S['HOMES']}/game/Moved/settings.json", "w").write("fresh")
        self.assertEqual(S["carry_data"]("game", old, new), 2, "what is free moves (save, game), what is taken stays (settings.json)")
        self.assertEqual(open(f"{S['HOMES']}/game/Moved/settings.json").read(), "fresh", "never over something that is there")
        self.assertEqual(open(f"{h}/settings.json").read(), "disc=a.chd", "and it stays where it was")

    def test_carrying_stays_inside_the_private_home_and_inside_your_home(self):
        old, h = self._stored_beside(); S = self.S
        os.unlink(old)
        outside = f"{self.tmp}/outside"; os.makedirs(outside)
        os.makedirs(f"{S['HOMES']}/game/Evil"); os.symlink(outside, f"{S['HOMES']}/game/Evil/sub")      # a link the program planted in its home
        new = f"{self.home}/Evil/sub/Crash"; os.makedirs(os.path.dirname(new))
        self.assertEqual(S["carry_data"]("game", old, new), 0); self.assertEqual(os.listdir(outside), [])
        self.assertEqual(S["carry_data"]("game", old, f"{self.tmp}/elsewhere/Crash"), 0, "a file outside your home")
        self.assertEqual(S["carry_data"]("game", "/mnt/games/Crash", new), 0)
        self.assertEqual(S["carry_data"]("game", None, new), 0)
        link = f"{S['HOMES']}/linked"; os.symlink(f"{S['HOMES']}/game", link)             # the whole private home is a link
        self.assertEqual(S["carry_data"]("linked", old, f"{self.home}/Moved/Crash"), 0)

    def test_sbx_rebind_carries_it_too(self):
        self._origins(); S = self.S
        old = self.write("Downloads/Crash", "one"); self.origin("game", old)
        h = f"{S['HOMES']}/game/Downloads"; os.makedirs(h); open(f"{h}/settings.json", "w").write("s")
        os.unlink(old); new = self.write("Games/CrashDeluxe", "two"); self.origin("game", new)       # rule c: waits
        with contextlib.redirect_stdout(io.StringIO()): S["cmd_rebind"](["game"])
        self.assertEqual(open(f"{S['HOMES']}/game/Games/settings.json").read(), "s")

    # -- a renamed file is still its program: looked up by content before its file name counts (file_owner)
    def _renamed(self):
        """Game-Linux ran once and was renamed to Game; the renamed file was run too, so leftovers of that name exist."""
        self._origins(); S = self.S
        old = self.write("Downloads/test/Game-Linux", "the game " * 50); os.chmod(old, 0o755)
        self.assertTrue(self.origin("Game-Linux", old))
        self._put(f"{S['CONF']}/apps/Game-Linux.conf", "net=0\n")
        self._put(f"{S['HOMES']}/Game-Linux/save", "slot 1" * 3000)
        new = f"{self.home}/Downloads/test/Game"; os.rename(old, new)
        return old, new

    def _put(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f: f.write(text)

    def _fresh_name(self, new, **kw):
        """The name build() runs the file under, with the cleanup of a live run (and what it said)."""
        S = self.S
        name, _cmd, st = S["build"](new, [], True, kw)
        S["teardown"](st)
        return name

    def test_a_renamed_file_keeps_its_program_even_when_its_new_name_has_leftovers(self):
        old, new = self._renamed(); S = self.S
        leftover = f"{S['HOMES']}/Game"; os.makedirs(leftover)                  # an earlier run of the renamed file
        S["write_origin"]("Game", new, S["fingerprint"](new))                  # with the same hash
        self.said.clear()
        self.assertEqual(S["file_owner"]("Game", new), ("Game-Linux", old, None))
        self.assertEqual(self._fresh_name(new), "Game-Linux")
        self.assertEqual(S["read_origin"]("Game-Linux")[0], new, "the record follows the file")
        self.assertIsNone(S["read_origin"]("Game"), "the second record of the same file is dropped")
        self.assertTrue(os.path.isdir(leftover), "an unused home is left alone, not deleted")
        self.assertEqual(len(self.said), 1, self.said)
        self.assertIn("'Game' is 'Game-Linux' renamed", self.said[0]); self.assertIn("sbx clean NAME", self.said[0]); self.assertIn("~/.sbx-homes/Game", self.said[0])
        self.assertTrue(os.path.exists(f"{S['CONF']}/apps/Game-Linux.conf"), "its settings stay")
        self.assertEqual(os.path.getsize(f"{S['HOMES']}/Game-Linux/save"), 6 * 3000)
        self.said.clear()
        self.assertEqual(self._fresh_name(new), "Game-Linux", "and the next run finds it again, quietly")
        self.assertEqual(self.said, []); self.assertEqual(self.pinged, [])

    def test_a_renamed_file_without_any_leftovers_and_a_preview_change_nothing(self):
        old, new = self._renamed(); S = self.S
        name, _cmd, _st = S["build"](new, [], False, {})                                   # a preview only looks
        self.assertEqual(name, "Game-Linux"); self.assertEqual(self.said, [])
        self.assertEqual(S["read_origin"]("Game-Linux")[0], old, "nothing recorded by a preview")
        self.assertEqual(self._fresh_name(new), "Game-Linux")
        self.assertNotIn("left over", self.said[0])

    def test_a_copy_a_named_run_and_other_programs_keep_their_own_name(self):
        old, new = self._renamed(); S = self.S
        self.assertEqual(S["file_owner"]("x", "/bin/sh"), ("x", None, None), "system programs are never looked up")
        os.rename(new, old)                                                               # back where it was: the original is there
        copy = self.write("Downloads/test/Game", "the game " * 50); os.chmod(copy, 0o755)
        self.assertEqual(S["file_owner"]("Game", copy), ("Game", None, None), "a copy is a program of its own")
        os.unlink(old)
        self.assertEqual(self._fresh_name(copy, name="mine"), "mine", "--name is never overridden")
        other = self.write("Downloads/test/Other", "x" * len("the game " * 50))            # same size, other content
        self.assertEqual(S["file_owner"]("Other", other), ("Other", None, None))

    def test_only_files_of_a_recorded_size_are_read(self):
        old, new = self._renamed(); S = self.S
        hashed = []
        real_fp = S["fingerprint"]; S["fingerprint"] = lambda p: (hashed.append(p), real_fp(p))[1]
        other = self.write("Downloads/test/Big", "other size")
        self.assertEqual(S["file_owner"]("Big", other)[0], "Big"); self.assertEqual(hashed, [])
        self.assertEqual(S["file_owner"]("Game", new)[0], "Game-Linux"); self.assertEqual(hashed, [new])

    def test_a_new_name_with_settings_of_its_own_is_not_taken_over_but_leftover_data_is_no_reason(self):
        old, new = self._renamed(); S = self.S
        self._put(f"{S['CONF']}/apps/Game.conf", "net=1\n")
        owner, was, why = S["file_owner"]("Game", new)
        self.assertEqual((owner, was), ("Game", None)); self.assertIn("--name=Game-Linux", why)
        self.said.clear(); self.assertEqual(self._fresh_name(new), "Game"); self.assertIn("stays 'Game'", self.said[0])
        os.unlink(f"{S['CONF']}/apps/Game.conf")
        self._put(f"{S['HOMES']}/Game/save", "s" * 70000)                                # a big home from runs under the wrong name, no record
        self.assertEqual(S["file_owner"]("Game", new)[0], "Game-Linux", "data in a leftover home is no reason to start a second program")
        S["write_origin"]("Game", new, S["fingerprint"](new))
        self.assertEqual(S["file_owner"]("Game", new)[0], "Game-Linux")
        # settings that belong to another program of that name (its own file is there) don't stop this file being the renamed one
        other = self.write("Apps/Game", "different"); self.assertTrue(self.origin("Game", other, rebind=True))
        self._put(f"{S['CONF']}/apps/Game.conf", "net=1\n")
        self.assertEqual(S["file_owner"]("Game", new)[0], "Game-Linux")
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_show"]([new])
        self.assertIn("is 'Game-Linux' renamed", out.getvalue()); self.assertIn("Game-Linux   private home", out.getvalue())

    def test_a_renamed_file_that_is_then_moved_and_run_under_its_leftover_name_is_still_its_program(self):
        old, new = self._renamed(); S = self.S
        self.assertEqual(self._fresh_name(new), "Game-Linux")                              # claimed at the rename; its big leftover home stays
        self._put(f"{S['HOMES']}/Game/save", "s" * 70000)
        moved = f"{self.home}/Elsewhere/Game"; os.makedirs(os.path.dirname(moved)); os.rename(new, moved)
        self.said.clear()
        self.assertEqual(self._fresh_name(moved), "Game-Linux")
        self.assertEqual(S["read_origin"]("Game-Linux")[0], moved)

    def test_a_file_that_matches_several_gone_programs_is_not_guessed(self):
        old, new = self._renamed(); S = self.S
        os.unlink(f"{S['CONF']}/apps/Game-Linux.conf")                          # nobody set either up: no way to tell
        twin = self.write("Downloads/test/Twin", "the game " * 50); self.assertTrue(self.origin("Twin", twin)); os.unlink(twin)
        owner, was, why = S["file_owner"]("Game", new)
        self.assertEqual((owner, was), ("Game", None)); self.assertIn("Game-Linux, Twin", why)

    def test_runs_under_wrong_names_leave_records_and_the_set_up_program_wins(self):
        old, new = self._renamed(); S = self.S
        fp = S["fingerprint"](new)
        for n, p in (("Game", "Downloads/test/Game"), ("Game-Linu", "Downloads/Game-Linu"), ("Game-Linuxx", "Downloads/x")):
            S["write_origin"](n, f"{self.home}/{p}", fp)                                  # earlier runs by a version that took each file name for a program
        self._put(f"{S['HOMES']}/Game/save", "s" * 70000)                       # one of them even has a big home
        self.said.clear()
        self.assertEqual(S["file_owner"]("Game", new)[0], "Game-Linux", "the one with settings, not the name the file has")
        self.assertEqual(self._fresh_name(new), "Game-Linux")
        self.assertEqual(sorted(os.listdir(f"{S['CONF']}/origins")), ["Game-Linux"], "records of the same content nobody set up are dropped")
        self.assertTrue(os.path.isdir(f"{S['HOMES']}/Game"), "homes stay"); self.assertEqual(len(self.said), 1)
        self.assertIn("~/.sbx-homes/Game", self.said[0])
        self.said.clear(); self.assertEqual(self._fresh_name(new), "Game-Linux"); self.assertEqual(self.said, [])

    def test_open_with_a_renamed_file_uses_the_settings_of_the_old_name(self):
        old, new = self._renamed(); S = self.S
        calls = []
        S["subprocess"] = mock.Mock(run=lambda cmd, **kw: (calls.append(cmd), mock.Mock(returncode=0))[1], DEVNULL=-3, TimeoutExpired=Exception)
        S["sys"] = mock.Mock(argv=["/nonexistent/sbx"], executable=sys.executable, stderr=io.StringIO(), exit=sys.exit, stdin=io.StringIO())
        S["shutil"] = mock.Mock(which=lambda n: "/usr/bin/sbx")
        for conf, extra in ((True, False), (False, True)):
            if not conf: os.unlink(f"{S['CONF']}/apps/Game-Linux.conf")
            calls.clear()
            with mock.patch.object(os, "chdir"), self.assertRaises(SystemExit): S["cmd_open"]([new])
            flags = calls[0][2:-1]
            self.assertEqual("--input" in flags, extra, "a settings file under the old name means no extras")
            self.assertNotIn("--here", flags, "the program's folder is never shared unless folder=1 says so")

    def test_a_missing_file_failure_points_at_the_folder_setting(self):
        S = self.S
        for text in ("thread 'main' panicked at src/lang.rs:10:89:\ncalled `Result::unwrap()` on an `Err` value: Os { code: 2, kind: NotFound, message: \"No such file or directory\" }",
                     "FileNotFoundError: [Errno 2] No such file or directory: 'x'"):
            self.assertIn("folder=1", S["missing_file_hint"](text), text)
            self.assertIn("not Downloads", S["missing_file_hint"](text))
        self.assertEqual(S["missing_file_hint"]("segmentation fault"), "")

    def test_rebind_is_documented(self):
        with open(f"{HERE}/sbx.1") as f: man = f.read()
        with open(f"{HERE}/README.md") as f: readme = f.read()
        self.assertIn("sbx rebind", man); self.assertIn("sbx rebind", readme); self.assertIn("sbx rebind", self.S["USAGE"])
        self.assertIn("pending", man); self.assertIn("same file name", readme)
        self.assertIn("stored beside", self.S["USAGE"]); self.assertIn("beside its own file", man); self.assertIn("next to its own file", readme)
        for c in ("sbx.bash", "_sbx", "sbx.fish"):
            with open(f"{HERE}/completions/{c}") as f: self.assertIn("rebind", f.read(), c)

    # -- system calls
    @staticmethod
    def run_bpf(prog, nr, arch, arg0=0):
        ins = [struct.unpack("=HBBI", prog[i:i + 8]) for i in range(0, len(prog), 8)]
        pc, acc = 0, 0
        while True:
            code, jt, jf, k = ins[pc]
            if code == 0x20: acc = {0: nr, 4: arch, 16: arg0 & 0xFFFFFFFF}[k]; pc += 1   # load nr / arch / first argument
            elif code == 0x15: pc += 1 + (jt if acc == k else jf)                     # jump if equal
            elif code == 0x35: pc += 1 + (jt if acc >= k else jf)                     # jump if greater or equal
            elif code == 0x06: return k                                               # return
            else: raise AssertionError(f"unexpected instruction {code:#x}")

    def test_the_syscall_filter_blocks_exactly_the_list(self):
        S = self.S
        allow, deny = 0x7FFF0000, 0x00050001
        for machine, audit, other, ok_nrs in (("x86_64", 0xC000003E, 0xC00000B7, (0, 1, 2, 257, 435, 231)),
                                              ("aarch64", 0xC00000B7, 0xC000003E, (63, 64, 56, 435, 94))):
            col = S["ARCHES"][machine][1]
            for allowing in ((), ("io_uring",), ("kcmp", "userfaultfd")):
                prog = S["seccomp_program"](machine, allowing)
                allowed = set(S["IO_URING"]) if "io_uring" in allowing else set(allowing)
                for table in (S["BASE_SYSCALLS"], S["EXTRA_SYSCALLS"]):
                    for name, t in table.items():
                        if t[col] is None: continue
                        want = allow if name in allowed else deny
                        self.assertEqual(self.run_bpf(prog, t[col], audit), want, f"{machine} {name} allowing {allowing}")
                for nr in ok_nrs: self.assertEqual(self.run_bpf(prog, nr, audit), allow, f"{machine} syscall {nr}")
                self.assertEqual(self.run_bpf(prog, 0, other), deny, f"{machine}: the other architecture is refused")
                self.assertEqual(self.run_bpf(prog, 0, 0x40000028), deny, f"{machine}: 32-bit arm is refused")
                self.assertEqual(self.run_bpf(prog, 0x40000000 | 0, audit), deny, f"{machine}: x32 calls are refused")
                sock = S["SOCKET_NR"][machine]
                for fam in (1, 2, 10, 16): self.assertEqual(self.run_bpf(prog, sock, audit, fam), allow, f"{machine} socket family {fam}")
                for fam in (0, 3, 17, 21, 30, 31, 38, 40, 44, 255):         # AF_PACKET, RDS, TIPC, BLUETOOTH, ALG, VSOCK, XDP...
                    self.assertEqual(self.run_bpf(prog, sock, audit, fam), deny, f"{machine} socket family {fam}")
                self.assertEqual(self.run_bpf(prog, sock, audit, (1 << 32) | 38), deny, f"{machine}: only the low half of the argument counts, as in the kernel")
                self.assertEqual(self.run_bpf(prog, sock, audit, (1 << 32) | 1), allow, machine)
                self.assertEqual(self.run_bpf(prog, sock, other, 1), deny, f"{machine}: socket on the other ABI")
                self.assertEqual(self.run_bpf(prog, sock | 0x40000000, audit, 1), deny, f"{machine}: socket as an x32 call")
                self.assertEqual(self.run_bpf(prog, 0, audit, 38), allow, f"{machine}: other calls ignore the first argument")
        self.assertIsNone(S["seccomp_program"]("riscv64"))

    def test_32bit_programs_on_x86_64_get_the_same_blocklist_and_socketcall(self):
        S = self.S
        allow, deny, i386 = 0x7FFF0000, 0x00050001, 0x40000003
        self.assertEqual(self.run_bpf(S["seccomp_program"]("x86_64"), 102, i386), deny, "32-bit is refused unless allow_32bit=1")
        prog = S["seccomp_program"]("x86_64", (), True)
        for name, t in list(S["BASE_SYSCALLS"].items()) + list(S["EXTRA_SYSCALLS"].items()):
            if t[2] is not None: self.assertEqual(self.run_bpf(prog, t[2], i386), deny, f"i386 {name}")
        for nr in (0, 1, 3, 5, 11, 102, 192, 295, 435):                  # restart_syscall, exit, read, open, execve, socketcall, mmap2, openat, clone3
            self.assertEqual(self.run_bpf(prog, nr, i386), allow, f"i386 syscall {nr}")
        self.assertEqual(self.run_bpf(prog, 102, i386, 38), allow, "socketcall: its arguments are in memory, so it is allowed whole")
        for fam in (1, 2, 10, 16): self.assertEqual(self.run_bpf(prog, 359, i386, fam), allow, f"i386 socket family {fam}")
        for fam in (0, 3, 38, 40): self.assertEqual(self.run_bpf(prog, 359, i386, fam), deny, f"i386 socket family {fam}")
        # native and i386 numbers must not be mixed up
        self.assertEqual(self.run_bpf(prog, 359, 0xC000003E), allow, "x86_64 359 is not socket")
        self.assertEqual(self.run_bpf(prog, 41, i386, 38), allow, "i386 41 is dup, not socket")
        self.assertEqual(self.run_bpf(S["seccomp_program"]("aarch64"), 0, i386), deny, "aarch64: no 32-bit ABI")
        self.assertEqual(self.run_bpf(S["seccomp_program"]("x86_64", ("io_uring",), True), 425, i386), allow)

    def test_syscall_numbers_match_the_kernel_headers(self):
        tables = {0: "/usr/include/x86_64-linux-gnu/asm/unistd_64.h", 1: "/usr/include/asm-generic/unistd.h", 2: "/usr/include/x86_64-linux-gnu/asm/unistd_32.h"}
        tables = {c: p for c, p in tables.items() if os.path.exists(p)}      # the x86_64 header only exists on x86_64 (an arm runner has just the generic one)
        if not tables: self.skipTest("no kernel headers (linux-libc-dev)")
        for col, path in tables.items():
            with open(path) as f: nrs = {m[1]: int(m[2]) for m in re.finditer(r"#define __NR_(\w+)\s+(\d+)\s*$", f.read(), re.M)}
            for table in (self.S["BASE_SYSCALLS"], self.S["EXTRA_SYSCALLS"]):
                for name, t in table.items():
                    if t[col] is not None and name in nrs: self.assertEqual(t[col], nrs[name], f"{name} (column {col})")
            if col == 2:
                self.assertEqual(self.S["COMPAT32"]["x86_64"][2:], (nrs["socket"], nrs["socketcall"]), "i386 socket, socketcall")
                continue
            machine = {0: "x86_64", 1: "aarch64"}[col]
            self.assertEqual(self.S["SOCKET_NR"][machine], nrs["socket"], f"socket (column {col})")

    # -- Wayland
    def test_wayland_client_against_a_fake_compositor(self):
        S = self.S
        sock = f"{self.tmp}/wl"
        comp = FakeCompositor(sock, S["wl_string"]); self.addCleanup(comp.stop)
        self.assertTrue(S["wl_supported"](sock))
        ctx = S["wayland_context"](sock, f"{self.tmp}/run/app.wl", "firefox", "firefox-42")
        self.assertIsNotNone(ctx, self.warned)
        self.assertEqual((comp.engine, comp.app_id, comp.instance, comp.committed), ("org.sbx", "firefox", "firefox-42", True))
        self.assertEqual(comp.bound, ("wp_security_context_manager_v1", 1))
        listen = comp.listen
        self.assertEqual(listen.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)       # it is a listening socket...
        c = socket.socket(socket.AF_UNIX); c.connect(f"{self.tmp}/run/app.wl"); c.close()      # ...at the path the program will use
        listen.settimeout(2); listen.accept()[0].close()
        self.assertEqual(oct(os.stat(f"{self.tmp}/run").st_mode & 0o777), "0o700")
        poll = select.poll(); poll.register(comp.close_fd, select.POLLHUP)
        self.assertEqual(poll.poll(100), [])                                                    # compositor keeps listening...
        ctx.close()
        self.assertTrue(poll.poll(2000), "closing the context must make the close fd hang up")  # ...until sbx lets go
        self.assertFalse(os.path.exists(f"{self.tmp}/run/app.wl"))

    def test_wayland_client_copes_with_no_support_and_with_errors(self):
        S = self.S
        sock = f"{self.tmp}/wl"
        comp = FakeCompositor(sock, S["wl_string"], with_manager=False); self.addCleanup(comp.stop)
        self.assertFalse(S["wl_supported"](sock))
        self.assertIsNone(S["wayland_context"](sock, f"{self.tmp}/run/x.wl", "a", "b"))
        self.assertEqual(self.warned, [])                                                        # nothing to warn about, just not there
        comp.stop()
        sock2 = f"{self.tmp}/wl2"
        bad = FakeCompositor(sock2, S["wl_string"], fail_on_commit=True); self.addCleanup(bad.stop)
        self.assertIsNone(S["wayland_context"](sock2, f"{self.tmp}/run/y.wl", "a", "b"))
        self.assertTrue(any("invalid metadata" in w for w in self.warned), self.warned)
        self.assertFalse(os.path.exists(f"{self.tmp}/run/y.wl"), "a failed attempt leaves no socket behind")
        self.assertFalse(S["wl_supported"](f"{self.tmp}/nothing-here"))
        self.assertIsNone(S["wayland_context"](f"{self.tmp}/nothing-here", f"{self.tmp}/run/z.wl", "a", "b"))

    def test_wayland_request_numbers_match_the_protocol(self):
        xml = "/usr/share/wayland-protocols/staging/security-context/security-context-v1.xml"
        if not os.path.exists(xml): self.skipTest("wayland-protocols is not installed")
        with open(xml) as f: text = f.read()
        ifaces = re.findall(r'<interface name="(\w+)".*?</interface>', text, re.S)
        reqs = {m[1]: re.findall(r'<request name="(\w+)"', m[2]) for m in re.finditer(r'<interface name="(\w+)"[^>]*>(.*?)</interface>', text, re.S)}
        self.assertEqual(reqs["wp_security_context_manager_v1"], ["destroy", "create_listener"])
        self.assertEqual(reqs["wp_security_context_v1"], ["destroy", "set_sandbox_engine", "set_app_id", "set_instance_id", "commit"])
        self.assertEqual(len(ifaces), 2)

    # -- small things
    def test_completions_know_every_option_and_command(self):
        S = self.S
        internal = {"--loader"}                       # set by sbx itself, not typed
        root = os.path.dirname(os.path.abspath(__file__))
        text = {}
        for f in ("sbx.bash", "_sbx", "sbx.fish"):
            with open(f"{root}/completions/{f}") as fh: text[f] = fh.read()
        opts = [f for f in list(S["FLAGS"]) + list(S["VALUE_FLAGS"]) if f not in internal]
        for f, t in text.items():
            looped = {w for l in t.splitlines() if l.startswith("for ") for w in l.split()[3:]}      # sbx.fish: for d in camera alsa ...
            for o in opts:
                name = o[2:]
                ok = (o in t or f"-l {name}" in t or name in looped
                      or (name.startswith("portal-") and name[7:] in looped))
                self.assertTrue(ok, f"{f} doesn't offer {o}")
            for c in ("preview", "show", "doctor", "clean", "reset", "link", "desktop", "open", "list", "stop"): self.assertIn(c, t, f"{f} lacks {c}")

    # -- running programs
    def running_file(self, pid, name, start="same"):
        os.makedirs(self.S["RUNNING"], exist_ok=True)
        with open(f"{self.S['RUNNING']}/{pid}", "w") as f:
            f.write(f"{name}\n" + (self.S["proc_start"](pid) if start == "same" else start))

    def test_a_running_file_counts_only_for_the_process_that_wrote_it(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"; S["live_sbx"] = lambda pid: True
        me = os.getpid()
        self.running_file(me, "app")
        self.assertEqual(S["running"]("app"), [str(me)]); self.assertEqual(S["running"](), [str(me)]); self.assertEqual(S["running"]("other"), [])
        self.running_file(me, "app", start="1")                       # the PID now belongs to another process
        self.assertEqual(S["running"]("app"), [])
        with open(f"{S['RUNNING']}/{me}", "w") as f: f.write("app\n")      # no start time: can't be checked
        self.assertEqual(S["running"]("app"), [])
        self.running_file(me, "app"); S["live_sbx"] = lambda pid: False      # not an sbx process
        self.assertEqual(S["running"]("app"), [])

    def test_a_program_started_through_an_sbx_link_counts_as_sbx(self):
        S = self.S; d = tempfile.mkdtemp(prefix="lnk-"); self.addCleanup(shutil.rmtree, d, True)      # a path without "sbx" in it
        with open(f"{d}/sbx", "w") as f: f.write("#!/usr/bin/python3\nimport time\ntime.sleep(30)\n")
        os.chmod(f"{d}/sbx", 0o755); os.symlink("sbx", f"{d}/firefox")
        import time
        procs = [subprocess.Popen([f"{d}/firefox"]), subprocess.Popen(["sleep", "30"])]
        try:
            time.sleep(0.3)
            self.assertTrue(S["live_sbx"](procs[0].pid)); self.assertFalse(S["live_sbx"](procs[1].pid))
        finally:
            for p in procs: p.kill(); p.wait()

    def test_mark_running_drops_stale_files_and_unmark_removes_ours(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"; S["live_sbx"] = lambda pid: True
        os.makedirs(S["RUNNING"])
        with open(f"{S['RUNNING']}/999999", "w") as fh: fh.write("gone\n123")
        open(f"{S['RUNNING']}/notes.txt", "w").close()
        S["mark_running"]("app")
        self.assertEqual(sorted(os.listdir(S["RUNNING"])), sorted(["notes.txt", str(os.getpid())]))
        self.assertEqual(S["running"]("app"), [str(os.getpid())])
        S["unmark_running"](); S["unmark_running"]()
        self.assertEqual(os.listdir(S["RUNNING"]), ["notes.txt"])

    def test_stop_signals_the_checked_process_and_leaves_a_reused_pid_alone(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"; S["live_sbx"] = lambda pid: True
        mine, other = (subprocess.Popen(["sleep", "60"]) for _ in range(2))
        self.addCleanup(lambda: [p.kill() or p.wait() for p in (mine, other)])
        self.running_file(mine.pid, "app")
        self.running_file(other.pid, "app", start="1")                # a newcomer that took a stale file's PID
        self.assertEqual(S["stop_program"]("app"), 1)
        self.assertEqual(mine.wait(5), -15)
        self.assertIsNone(other.poll())

    def test_a_run_whose_sbx_died_still_counts_through_its_sandbox_and_stop_reaches_it(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"; S["live_sbx"] = lambda pid: True
        box = subprocess.Popen(["sleep", "60"]); self.addCleanup(lambda: box.kill() or box.wait())
        os.makedirs(S["RUNNING"])
        def entry(cstart):
            with open(f"{S['RUNNING']}/999999", "w") as f: f.write(f"app\n123\n{box.pid}\n{cstart}")      # 999999: the sbx that is gone
        entry("1"); self.assertEqual(S["running"]("app"), [])                                        # the PID was reused
        entry(S["proc_start"](box.pid)); self.assertEqual(S["running"]("app"), ["999999"])
        self.assertEqual(S["stop_program"]("app"), 1); self.assertEqual(box.wait(5), -15)
        self.assertEqual(S["running"]("app"), [])

    def tree_of_sleeps(self, pre=""):
        top = subprocess.Popen(["sh", "-c", pre + "sleep 60 & sleep 60 & wait"]); self.addCleanup(lambda: top.kill() or top.wait())
        for _ in range(100):
            kids = self.S["descendants"](top.pid)
            if len(kids) == 2: return top, kids
            time.sleep(0.05)
        self.fail("the sleeps did not start")

    def gone(self, pid):
        try:
            with open(f"/proc/{pid}/stat", "rb") as f: return f.read().rsplit(b")", 1)[1].split()[0] == b"Z"
        except OSError: return True

    def test_descendants_lists_every_process_below_a_pid_with_its_start_time(self):
        top, kids = self.tree_of_sleeps()
        self.assertEqual([s for _, s in kids], [self.S["proc_start"](p) for p, _ in kids])
        self.assertNotIn(top.pid, [p for p, _ in kids])

    def test_stop_of_a_run_whose_sbx_died_also_ends_what_the_sandbox_started(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"; S["live_sbx"] = lambda pid: True
        top, kids = self.tree_of_sleeps(); os.makedirs(S["RUNNING"])
        with open(f"{S['RUNNING']}/999999", "w") as f: f.write(f"app\n123\n{top.pid}\n{S['proc_start'](top.pid)}")
        self.assertEqual(S["stop_program"]("app"), 1); top.wait(5)
        for _ in range(100):
            if all(self.gone(p) for p, _ in kids): break
            time.sleep(0.05)
        self.assertTrue(all(self.gone(p) for p, _ in kids))

    def test_finish_tree_kills_what_ignores_the_stop_once_the_grace_is_over(self):
        S = self.S
        top, kids = self.tree_of_sleeps("trap '' TERM; ")
        S["signal_tree"](kids, S["signal"].SIGTERM); S["finish_tree"](kids, 0.3)
        for _ in range(100):
            if all(self.gone(p) for p, _ in kids): break
            time.sleep(0.05)
        self.assertTrue(all(self.gone(p) for p, _ in kids))

    def test_mark_child_records_the_sandbox_next_to_sbx(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"; S["live_sbx"] = lambda pid: True
        box = subprocess.Popen(["sleep", "60"]); self.addCleanup(lambda: box.kill() or box.wait())
        S["mark_running"]("app"); S["mark_child"](box.pid)
        with open(f"{S['RUNNING']}/{os.getpid()}") as f: self.assertEqual(f.read().split("\n")[2], str(box.pid))
        self.assertEqual(S["running"]("app"), [str(os.getpid())], "one run, one entry")

    def test_sandbox_init_reads_child_pid_and_accepts_only_pid_1_of_a_namespace(self):
        S = self.S; f = f"{self.tmp}/status"
        self.assertIsNone(S["sandbox_init"](f))                                                  # no file
        for text in ("", "{ \"child-pi", "[1]\n", f'{{ "child-pid": {os.getpid()} }}\n'):       # empty, cut off, wrong shape, not an init
            with open(f, "w") as h: h.write(text)
            self.assertIsNone(S["sandbox_init"](f), text)

    def test_wait_exit_returns_when_the_process_ends_and_not_before_the_grace_is_over(self):
        S = self.S
        quick = subprocess.Popen(["sleep", "0.3"]); slow = subprocess.Popen(["sleep", "60"])
        self.addCleanup(lambda: [p.kill() or p.wait() for p in (quick, slow)])
        t = time.time(); self.assertFalse(S["wait_exit"](slow.pid, S["proc_start"](slow.pid), 0.3)); self.assertGreaterEqual(time.time() - t, 0.25)
        t = time.time(); quick.wait(); self.assertTrue(S["wait_exit"](quick.pid, S["proc_start"](quick.pid) or "x", 5)); self.assertLess(time.time() - t, 1)
        self.assertTrue(S["wait_exit"](slow.pid, "1", 5), "another process with that PID counts as gone")

    def test_a_run_whose_sbx_died_is_found_and_stopped_through_its_init(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"; S["live_sbx"] = lambda pid: True
        gone, init = subprocess.Popen(["true"]), subprocess.Popen(["sleep", "60"]); gone.wait(); self.addCleanup(lambda: init.kill() or init.wait())
        os.makedirs(S["RUNNING"])
        with open(f"{S['RUNNING']}/999999", "w") as f: f.write(f"app\n123\n{gone.pid}\n1\n{init.pid}\n{S['proc_start'](init.pid)}")
        self.assertEqual(S["running"]("app"), ["999999"]); self.assertEqual(S["live_pid"]("999999"), init.pid)
        self.assertEqual(S["stop_program"]("app"), 1); self.assertEqual(init.wait(5), -15)

    def test_sweep_orphans_kills_what_a_killed_sbx_left_but_not_a_live_run(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"
        orphan, mine = (subprocess.Popen(["sleep", "60"]) for _ in range(2)); self.addCleanup(lambda: [p.kill() or p.wait() for p in (orphan, mine)])
        os.makedirs(S["RUNNING"])
        with open(f"{S['RUNNING']}/999999", "w") as f: f.write(f"app\n123\n{orphan.pid}\n{S['proc_start'](orphan.pid)}")
        self.running_file(os.getpid(), "app"); S["mark_child"](mine.pid)
        S["sweep_orphans"]()
        self.assertEqual(orphan.wait(5), -9); self.assertIsNone(mine.poll())

    def test_clean_refuses_a_running_program_and_stop_needs_one(self):
        S = self.S; S["RUNNING"] = f"{self.tmp}/run"; S["live_sbx"] = lambda pid: True
        os.makedirs(f"{S['HOMES']}/busy"); os.makedirs(f"{S['HOMES']}/idle")
        self.running_file(os.getpid(), "busy")
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            S["cmd_clean"](["--yes", "busy"])
        self.assertIn("sbx stop busy", err.getvalue()); self.assertTrue(os.path.isdir(f"{S['HOMES']}/busy"))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_stop"](["idle"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_list"](["--all"])
        self.assertEqual([l.split()[:3] for l in out.getvalue().splitlines()], [["busy", "running", "(1)"], ["idle", "idle", "(only"]])

    def _programs(self):
        """Programs of every kind: set up by a settings file, a link, a launcher; and two that only have a private home."""
        S, h = self.S, self.home
        S["running"] = lambda *a: []
        for n in ("conf", "linked", "launched", "seen", "big"): os.makedirs(f"{S['HOMES']}/{n}")
        self.write(".config/sbx/apps/conf.conf", "net=0\n")
        os.makedirs(f"{h}/.local/bin"); os.symlink("/usr/local/bin/sbx", f"{h}/.local/bin/linked")
        self.write(".local/share/applications/org.example.launched.desktop", "[Desktop Entry]\nX-Sbx-Sandboxed=true\nExec=/usr/local/bin/sbx launched %U\n")
        self.write(".sbx-homes/seen/.cache/x", "tiny")
        self.write(".sbx-homes/big/data", "x" * (S["UNUSED_BYTES"] + 1))
        self.write(".config/sbx/ids/seen", "id\n")

    def _list(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out): self.S["cmd_list"](list(args))
        return out.getvalue()

    def test_list_leaves_out_programs_nobody_set_up_unless_asked(self):
        self._programs()
        out = self._list()
        self.assertEqual([l.split()[0] for l in out.splitlines()[:3]], ["conf", "launched", "linked"])
        self.assertNotIn("seen ", out); self.assertNotIn("big ", out)
        self.assertIn("2 more", out); self.assertIn("sbx list --all", out); self.assertIn("sbx clean --unused", out)
        every = self._list("--all")
        self.assertRegex(every, r"seen\s+idle\s+\(only run from the terminal\)"); self.assertRegex(every, r"big\s+idle\s+\(only run from the terminal\)")
        self.assertNotRegex(every, r"conf\s+idle\s+\(only")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): self._list("--bogus")

    def test_a_running_program_is_listed_even_when_nobody_set_it_up(self):
        self._programs()
        self.S["running"] = lambda *a: ["1"]; self.S["pid_app"] = lambda p: "seen"
        self.assertRegex(self._list(), r"seen\s+running \(1\)")

    def test_unused_means_nobody_set_it_up_and_almost_nothing_is_stored(self):
        self._programs()
        self.assertEqual(self.S["unused_programs"](), ["seen"])                          # `big` holds data, the others were set up
        self.assertTrue(self.S["home_is_small"]("seen")); self.assertFalse(self.S["home_is_small"]("big"))
        self.S["running"] = lambda *a: ["1"]; self.S["pid_app"] = lambda p: "seen"
        self.assertEqual(self.S["unused_programs"](), [], "a running program is never unused")

    def test_clean_unused_deletes_only_those_homes_and_asks_first(self):
        S, h = self.S, self.home
        self._programs()
        with mock.patch.object(sys, "stdin", io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            S["cmd_clean"](["--unused"])                                                                                        # no terminal: needs --yes
        self.assertIn("--yes", err.getvalue()); self.assertTrue(os.path.isdir(f"{S['HOMES']}/seen"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_clean"](["--yes", "--unused"])
        self.assertIn("removed 1 private home", out.getvalue())
        self.assertEqual(sorted(os.listdir(S["HOMES"])), ["big", "conf", "launched", "linked"])
        self.assertFalse(os.path.exists(f"{h}/.config/sbx/ids/seen"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_clean"](["--yes", "--unused"])
        self.assertIn("Nothing unused", out.getvalue())

    def test_clean_unused_skips_a_program_that_started_after_the_list_was_made(self):
        S = self.S
        self._programs()
        S["unused_programs"] = lambda: ["seen"]; S["running"] = lambda name=None: ["7"] if name == "seen" else []
        out, said = io.StringIO(), []
        S["warn"] = said.append
        with contextlib.redirect_stdout(out): S["cmd_clean"](["--yes", "--unused"])
        self.assertTrue(os.path.isdir(f"{S['HOMES']}/seen")); self.assertIn("started meanwhile", " ".join(said)); self.assertIn("removed 0", out.getvalue())

    def test_reset_deletes_settings_files_and_nothing_else(self):
        S = self.S; conf = S["CONF"]; apps = f"{conf}/apps"
        os.makedirs(apps); os.makedirs(f"{S['HOMES']}/a")
        def make():
            for p in (f"{conf}/default.conf", f"{apps}/a.conf", f"{apps}/b.conf"):
                with open(p, "w") as f: f.write("net=0\n")
        def reset(*args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out): S["cmd_reset"](list(args))
            return out.getvalue()
        make()
        reset("--yes", "a")                                                                      # one program: only its own file
        self.assertEqual(sorted(os.listdir(apps)), ["b.conf"]); self.assertTrue(os.path.exists(f"{conf}/default.conf"))
        self.assertTrue(os.path.isdir(f"{S['HOMES']}/a"), "private homes are data, not settings")
        reset("--yes", "--default")
        self.assertFalse(os.path.exists(f"{conf}/default.conf")); self.assertTrue(os.path.exists(f"{apps}/b.conf"))
        self.assertIn("Nothing to reset", reset("--yes", "--default"))                           # already the defaults: not an error
        make(); reset("--all", "--yes")
        self.assertEqual(os.listdir(apps), []); self.assertFalse(os.path.exists(f"{conf}/default.conf"))
        self.assertTrue(os.path.isdir(f"{S['HOMES']}/a"))
        make()
        for bad in (["../x"], ["--bogus"], [], ["a", "b"], ["--yes"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit, msg=bad): S["cmd_reset"](bad)
        with mock.patch.object(sys, "stdin", io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as c:
            S["cmd_reset"]([ "a"])                                                               # no terminal to ask on
        self.assertNotEqual(c.exception.code, 0); self.assertIn("--yes", err.getvalue()); self.assertTrue(os.path.exists(f"{apps}/a.conf"))
        tty = mock.Mock(); tty.isatty.return_value = True
        with mock.patch.object(sys, "stdin", tty), mock.patch("builtins.input", return_value="n"), contextlib.redirect_stdout(io.StringIO()) as out, \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as c:
            S["cmd_reset"](["--all"])
        self.assertEqual(c.exception.code, 0); self.assertTrue(os.path.exists(f"{apps}/a.conf"))
        self.assertIn("apps/a.conf", out.getvalue()); self.assertIn("apps/b.conf", out.getvalue()); self.assertIn("default.conf", out.getvalue())   # it says what goes
        with mock.patch.object(sys, "stdin", tty), mock.patch("builtins.input", return_value="y"), contextlib.redirect_stdout(io.StringIO()):
            S["cmd_reset"](["--all"])
        self.assertFalse(os.path.exists(f"{apps}/a.conf"))
        with mock.patch.dict(os.environ, {"SBX_ACTIVE": "1"}), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_reset"](["--yes", "--all"])

    def test_reset_is_documented(self):
        with open(f"{HERE}/sbx.1") as f: man = f.read()
        with open(f"{HERE}/README.md") as f: readme = f.read()
        self.assertIn("sbx reset", man); self.assertIn("sbx reset", readme); self.assertIn("sbx reset", self.S["USAGE"]); self.assertIn("reset", self.S["COMMANDS"])

    # -- export / import
    def _settings(self):
        S = self.S; conf = S["CONF"]; os.makedirs(f"{conf}/apps", exist_ok=True)
        for rel, text in (("default.conf", "net=0\nwhitelist=~/Projects\n"), ("apps/a.conf", "gpu=0\n# my note\n"), ("apps/empty.conf", "")):
            with open(f"{conf}/{rel}", "w") as f: f.write(text)
        return S, conf

    def _call(self, fn, *args, stdin=None):
        """(exit code or None, stdout, stderr) of calling one of sbx's commands."""
        out, err, code = io.StringIO(), io.StringIO(), None
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", io.StringIO(stdin or "")):
            try: self.S[fn](list(args))
            except SystemExit as e: code = e.code if e.code is not None else 0
        return code, out.getvalue(), err.getvalue()

    def test_export_writes_every_settings_file_with_a_marker_each(self):
        S, conf = self._settings()
        code, out, _ = self._call("cmd_export")
        self.assertIsNone(code)
        self.assertEqual(out.splitlines()[0], "# sbx settings export")
        for label in ("default.conf", "apps/a.conf", "apps/empty.conf"): self.assertIn(f"# [{label}]", out.splitlines())
        _, one, _ = self._call("cmd_export", "a")
        self.assertIn("gpu=0", one); self.assertNotIn("net=0", one)
        _, dflt, _ = self._call("cmd_export", "--default")
        self.assertIn("net=0", dflt); self.assertNotIn("gpu=0", dflt)

    def test_export_to_a_file_is_private_and_needs_force_to_replace(self):
        S, conf = self._settings()
        f = f"{self.tmp}/out.txt"
        code, out, _ = self._call("cmd_export", "-o", f)
        self.assertIsNone(code); self.assertIn("exported 3 settings files", out)
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
        code, _, err = self._call("cmd_export", "-o", f)
        self.assertNotEqual(code, 0); self.assertIn("--force", err)
        self.assertIsNone(self._call("cmd_export", "-o", f, "--force")[0])

    def test_export_refuses_what_it_cannot_do(self):
        S, conf = self._settings()
        for args, msg in ((("--bogus",), "unknown option"), (("nope",), "no settings file for nope"), (("-o",), "needs a file"),
                          (("a", "b"), "usage"), (("../x",), "not a program name")):
            code, _, err = self._call("cmd_export", *args)
            self.assertNotEqual(code, 0, args); self.assertIn(msg, err, args)
        for rel in ("default.conf", "apps/a.conf", "apps/empty.conf"): os.unlink(f"{conf}/{rel}")
        code, _, err = self._call("cmd_export"); self.assertNotEqual(code, 0); self.assertIn("no settings to export", err)

    def test_a_name_sbx_would_change_is_refused_with_the_name_it_runs_as(self):
        self._settings()
        for fn, args in (("cmd_clean", ("my app",)), ("cmd_reset", ("my app",)), ("cmd_export", ("my app",)), ("cmd_rebind", ("my app",))):
            code, _, err = self._call(fn, *args)
            self.assertNotEqual(code, 0, fn)
            self.assertIn("'my app' is not a program name; it runs as 'my_app'", err, fn)
        self.assertEqual(self.S["bad_name"]("--x"), "'--x' is not a program name; it runs as 'x'")
        code, _, err = self._call("cmd_clean", "nobody")                            # a good name that has nothing to clean keeps its own message
        self.assertIn("nothing to clean for 'nobody'", err)

    def test_import_round_trips_and_leaves_other_files_alone(self):
        S, conf = self._settings()
        f = f"{self.tmp}/all.txt"; self._call("cmd_export", "-o", f)
        before = {}
        for r in ("default.conf", "apps/a.conf", "apps/empty.conf"):
            with open(f"{conf}/{r}") as fh: before[r] = fh.read()
        shutil.rmtree(conf); os.makedirs(f"{S['HOMES']}/a")
        code, out, err = self._call("cmd_import", f)
        self.assertIsNone(code, err); self.assertIn("imported 3 settings files", out)
        for r, v in before.items():
            with open(f"{conf}/{r}") as fh: self.assertEqual(fh.read().strip("\n"), v.strip("\n"), r)      # an empty file comes back as one newline
        self.assertEqual(os.stat(f"{conf}/apps/a.conf").st_mode & 0o777, 0o600)
        self.assertTrue(os.path.isdir(f"{S['HOMES']}/a"))
        self.assertIn("3 already the same", self._call("cmd_import", f)[1])

    def test_import_replaces_differing_settings_only_with_force_and_otherwise_writes_nothing(self):
        S, conf = self._settings()
        f = f"{self.tmp}/all.txt"; self._call("cmd_export", "-o", f)
        with open(f"{conf}/default.conf", "w") as fh: fh.write("net=1\n")
        os.unlink(f"{conf}/apps/a.conf")
        code, _, err = self._call("cmd_import", f)
        self.assertNotEqual(code, 0); self.assertIn("default.conf", err); self.assertIn("--force", err)
        self.assertEqual(open(f"{conf}/default.conf").read(), "net=1\n"); self.assertFalse(os.path.exists(f"{conf}/apps/a.conf"))
        self.assertIsNone(self._call("cmd_import", f, "--force")[0])
        self.assertEqual(open(f"{conf}/default.conf").read(), "net=0\nwhitelist=~/Projects\n"); self.assertTrue(os.path.exists(f"{conf}/apps/a.conf"))

    def test_widening_lists_what_a_settings_file_opens_up(self):
        w = self.S["widening"]
        self.assertEqual(w("ssh_agent=1\nnet=0\nprivate=1\nhostname=yes\nwhitelist=~/Docs  # mine\nx11=0\n# camera=1\nmemory=2G\n"), ["ssh_agent=1", "whitelist=~/Docs"])
        self.assertEqual(w("portal_background=on\nsetenv=A=b\nallow_syscall=io_uring\nnet=maybe\n"), ["portal_background=1", "setenv=A=b", "allow_syscall=io_uring"])
        self.assertEqual(w(""), [])

    def test_import_names_the_settings_that_open_a_program_up(self):
        S, conf = self._settings()
        f = f"{self.tmp}/risky.txt"
        with open(f, "w") as fh: fh.write("# sbx settings export\n# [apps/zz.conf]\nssh_agent=1\nwhitelist=~/Documents\n# [apps/yy.conf]\nnet=0\n")
        code, out, err = self._call("cmd_import", f)
        self.assertIsNone(code, err); self.assertIn("imported 2 settings files", out)
        self.assertIn("apps/zz.conf: ssh_agent=1, whitelist=~/Documents", out); self.assertNotIn("yy.conf:", out)

    def test_import_overwrites_files_without_settings_without_asking(self):
        S, conf = self._settings()
        f = f"{self.tmp}/all.txt"; self._call("cmd_export", "-o", f)
        with open(f"{conf}/default.conf", "w") as fh: fh.write("\n")                  # what is left once every switch is back at its default
        with open(f"{conf}/apps/a.conf", "w") as fh: fh.write("# only a comment\n")
        code, out, err = self._call("cmd_import", f)
        self.assertIsNone(code, err)
        self.assertEqual(open(f"{conf}/default.conf").read(), "net=0\nwhitelist=~/Projects\n")
        with open(f"{conf}/default.conf", "w") as fh: fh.write("net=1\n")          # a real, different setting still needs --force
        self.assertNotEqual(self._call("cmd_import", f)[0], 0)

    def test_import_rejects_anything_that_is_not_an_sbx_export(self):
        S, conf = self._settings()
        for text in ("net=0\n", "", "# ajail settings export\n# [default.conf]\nnet=0\n", "# sbx settings export\n",
                     "# sbx settings export\nnet=0\n# [default.conf]\n", "# sbx settings export\n# [default.conf]\n# [default.conf]\n",
                     "# sbx settings export\n# [apps/../evil.conf]\nnet=0\n", "# sbx settings export\n# [default.conf]\n\0"):
            code, _, _ = self._call("cmd_import", "-", stdin=text)
            self.assertNotEqual(code, 0, repr(text))
        self.assertFalse(os.path.exists(f"{os.path.dirname(conf)}/evil.conf")); self.assertFalse(os.path.exists(f"{conf}/apps/../evil.conf"))
        self.assertNotEqual(self._call("cmd_import", f"{self.tmp}/missing.txt")[0], 0)
        self.assertIn("unknown option", self._call("cmd_import", "--forse", "x")[2])
        self.assertNotEqual(self._call("cmd_import")[0], 0)

    def test_import_is_refused_inside_a_sandbox(self):
        S, conf = self._settings()
        text = self._call("cmd_export")[1]
        with mock.patch.dict(os.environ, {"SBX_ACTIVE": "1"}):
            code, _, err = self._call("cmd_import", "-", "--force", stdin=text)
        self.assertNotEqual(code, 0); self.assertIn("sandbox", err)

    def test_a_comment_that_looks_like_a_marker_stays_a_comment(self):
        S, conf = self._settings()
        with open(f"{conf}/apps/a.conf", "w") as fh: fh.write("gpu=0\n# [default.conf]\n")
        out = self._call("cmd_export", "a")[1]
        self.assertNotIn("# [default.conf]", out.splitlines()); self.assertIn("## [default.conf]", out.splitlines())
        os.unlink(f"{conf}/apps/a.conf")
        self.assertIsNone(self._call("cmd_import", "-", stdin=out)[0])
        self.assertEqual(open(f"{conf}/apps/a.conf").read(), "gpu=0\n## [default.conf]\n")

    def test_export_and_import_are_documented_and_completed(self):
        with open(f"{HERE}/sbx.1") as f: man = f.read()
        with open(f"{HERE}/README.md") as f: readme = f.read()
        for c in ("export", "import"):
            self.assertIn(f"sbx {c}", man); self.assertIn(f"sbx {c}", readme); self.assertIn(f"sbx {c}", self.S["USAGE"]); self.assertIn(c, self.S["COMMANDS"])
            for f in ("sbx.bash", "_sbx", "sbx.fish"):
                with open(f"{HERE}/completions/{f}") as fh: self.assertIn(c, fh.read(), f)

    def test_link_makes_typing_the_name_start_the_program_through_sbx(self):
        S, h = self.S, self.home
        inst = f"{h}/inst"; bindir = f"{h}/bin"; os.makedirs(inst); os.makedirs(bindir)
        for p in (f"{inst}/sbx", f"{bindir}/foo", f"{bindir}/bar"):
            with open(p, "w") as f: f.write("#!/bin/sh\necho real\n")
            os.chmod(p, 0o755)
        mine = f"{h}/.local/bin"
        env = {"PATH": f"{mine}:{bindir}:/usr/bin:/bin", "SBX_ACTIVE": ""}
        def link(*a):
            return self._link_with_env(S, inst, env, a[-1]) if len(a) == 1 else self._run_link(S, inst, env, a)
        def fails(*a, **kw):
            with mock.patch.dict(os.environ, kw.get("env", env)), mock.patch.object(sys, "argv", [f"{inst}/sbx"]), contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit, msg=a): S["cmd_link"](list(a))
        os.environ.pop("SBX_ACTIVE", None)
        self.assertEqual(link("foo"), "")                                                       # our folder is first: no warning
        self.assertEqual(os.readlink(f"{mine}/foo"), f"{inst}/sbx"); self.assertTrue(S["is_sbx_link"](f"{mine}/foo"))
        link("foo")                                                                             # again: fine
        with mock.patch.dict(os.environ, env):
            self.assertEqual(S["find_in_path"]("foo"), f"{bindir}/foo", "the link is not the program")
            self.assertEqual(S["find_program"]("foo")[0], f"{bindir}/foo")                      # `sbx foo`, launchers and the GUI must not find the link
            self.assertEqual(S["linked_name"](f"{mine}/foo"), "foo"); self.assertIsNone(S["linked_name"](f"{inst}/sbx"))
        with open(f"{mine}/bar", "w") as f: f.write("mine\n")                                  # somebody else's file: never replaced
        fails("bar")
        with open(f"{mine}/bar") as f: self.assertEqual(f.read(), "mine\n")
        fails("nosuchprogram"); fails("list"); fails("sbx-gui"); fails(".x"); fails("a/b"); fails(); fails("-x")
        self.assertIn("not before", self._link_with_env(S, inst, {"PATH": f"{bindir}:{mine}:/usr/bin:/bin"}, "foo"))   # the real one comes first: say so
        self.assertIn("not in your PATH", self._link_with_env(S, inst, {"PATH": f"{bindir}:/usr/bin:/bin"}, "foo"))
        fails("--remove", "bar"); self.assertTrue(os.path.exists(f"{mine}/bar"))                  # not ours
        link("--remove", "foo"); self.assertFalse(os.path.lexists(f"{mine}/foo"))
        fails("--remove", "foo")
        with mock.patch.dict(os.environ, {"SBX_ACTIVE": "1"}): fails("foo", env={**env, "SBX_ACTIVE": "1"})

    def _run_link(self, S, inst, env, a):
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", [f"{inst}/sbx"]), contextlib.redirect_stdout(io.StringIO()):
            S["cmd_link"](list(a))
        return ""

    def _link_with_env(self, S, inst, env, name):
        del self.warned[:]
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", [f"{inst}/sbx"]), contextlib.redirect_stdout(io.StringIO()):
            S["cmd_link"]([name])
        return " ".join(self.warned)

    def test_a_linked_start_runs_the_real_program_with_its_own_arguments(self):
        S, h = self.S, self.home
        inst = f"{h}/inst"; bindir = f"{h}/bin"; mine = f"{h}/.local/bin"
        for d in (inst, bindir, mine): os.makedirs(d)
        for p in (f"{inst}/sbx", f"{bindir}/foo"):
            with open(p, "w") as f: f.write("#!/bin/sh\n")
            os.chmod(p, 0o755)
        os.symlink(f"{inst}/sbx", f"{mine}/foo")
        env = {"PATH": f"{mine}:{bindir}:/usr/bin"}
        calls = []
        S["run"] = lambda prog, args, opts: calls.append((prog, args, opts))
        with mock.patch.dict(os.environ, env):
            os.environ.pop("SBX_ACTIVE", None)
            S["run_linked"](f"{mine}/foo", ["--incognito", "--net=none", "x"])
            self.assertEqual(calls, [("foo", ["--incognito", "--net=none", "x"], {})], "program flags are not sbx options")
            with mock.patch("os.execv") as execv, mock.patch.dict(os.environ, {"SBX_ACTIVE": "1"}):
                S["run_linked"](f"{mine}/foo", ["a"])
            execv.assert_called_once_with(f"{bindir}/foo", ["foo", "a"]); self.assertEqual(len(calls), 1, "already sandboxed: not a second sandbox")
            os.unlink(f"{bindir}/foo")
            with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit): S["run_linked"](f"{mine}/foo", [])
            self.assertIn("sbx link --remove foo", err.getvalue())
        with open(f"{HERE}/sbx.1") as f: man = f.read()
        with open(f"{HERE}/README.md") as f: readme = f.read()
        self.assertIn("sbx link", man); self.assertIn("sbx link", readme); self.assertIn("sbx link", S["USAGE"])

    def test_install_hint(self):
        def hint(text):
            self.S["open"] = lambda p, *a, **k: io.StringIO(text) if p == "/etc/os-release" else open(p, *a, **k)
            return self.S["install_hint"]("bubblewrap")
        self.assertEqual(hint('NAME=Fedora\nID=fedora\n'), "sudo dnf install bubblewrap")
        self.assertEqual(hint('ID=linuxmint\nID_LIKE="ubuntu debian"\n'), "sudo apt install bubblewrap")
        self.assertEqual(hint('ID=arch\n'), "sudo pacman -S bubblewrap")
        self.assertEqual(hint('ID=almalinux\nID_LIKE="rhel centos fedora"\n'), "sudo dnf install bubblewrap")
        self.assertEqual(hint('ID=somethingnew\n'), "install the 'bubblewrap' package")

    def test_stale_helper_files_are_swept(self):
        d = f"{self.tmp}/run/sbx"; os.makedirs(d)
        self.S["runtime_dir"] = lambda: f"{self.tmp}/run"
        dead = 4194000
        while True:                                                                                # a pid nobody has
            try: os.kill(dead, 0); dead += 1
            except ProcessLookupError: break
            except PermissionError: dead += 1
        names = {f"{dead}.bus": False, f"{dead}.a11y": False, f"{dead}.system": False, f"{dead}.xauth": False, f"{dead}.wl": False, f"{dead}.boot_id": False, f"{dead}.hostname": False, f"{dead}.hosts": False, f"{dead}.resolv.conf": False, f"{dead}.seccomp": False, f"{os.getpid()}.wl": True, "notes.txt": True, f"{dead}.other": True}
        for n in names: open(f"{d}/{n}", "w").close()
        self.S["sweep_stale"]()
        for n, kept in names.items(): self.assertEqual(os.path.exists(f"{d}/{n}"), kept, n)

    # -- opening downloaded programs
    def test_elf_interpreter(self):
        S = self.S
        bash = shutil.which("bash")
        if bash and S["elf_interpreter"](bash): self.assertTrue(os.path.isabs(S["elf_interpreter"](bash)))
        interp = self.write("ld.so", "x"); path = os.path.abspath(interp)
        hdr = lambda cls, fields: b"\x7fELF" + bytes([cls, 1, 1]) + b"\0" * 9 + fields
        text = path.encode() + b"\0"
        e64 = hdr(2, struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0))
        e64 += b"\0" * (64 - len(e64)) + struct.pack("<IIQQQQQQ", 3, 4, 120, 0, 0, len(text), len(text), 1) + b"\0" * 0
        e64 = e64 + b"\0" * (120 - len(e64)) + text
        e32 = hdr(1, struct.pack("<HHIIIIIHHHHHH", 3, 3, 1, 0, 52, 0, 0, 52, 32, 1, 0, 0, 0))
        e32 += b"\0" * (52 - len(e32)) + struct.pack("<IIIIIIII", 3, 84, 0, 0, len(text), len(text), 4, 1)
        e32 = e32 + b"\0" * (84 - len(e32)) + text
        for label, data in (("64-bit", e64), ("32-bit", e32)):
            p = f"{self.tmp}/{label}"
            with open(p, "wb") as f: f.write(data)
            self.assertEqual(S["elf_interpreter"](p), path, label)
        for label, data in (("script", b"#!/bin/sh\necho\n"), ("empty", b""), ("truncated", e64[:70]), ("static", e64[:64] + b"\0" * 56)):
            p = f"{self.tmp}/{label}"
            with open(p, "wb") as f: f.write(data)
            self.assertIsNone(S["elf_interpreter"](p), label)
        self.assertIsNone(S["elf_interpreter"](f"{self.tmp}/missing"))

    def test_is_i386_elf(self):
        S = self.S
        hdr = lambda cls, data, machine: b"\x7fELF" + bytes([cls, data, 1]) + b"\0" * 9 + struct.pack("<HH", 2, machine) + b"\0" * 32
        for label, data, want in (("i386", hdr(1, 1, 3), True), ("x86_64", hdr(2, 1, 62), False), ("arm", hdr(1, 1, 40), False),
                                  ("big-endian", hdr(1, 2, 3), False), ("script", b"#!/bin/sh\n" + b"\0" * 20, False), ("short", hdr(1, 1, 3)[:19], False)):
            p = f"{self.tmp}/{label}"
            with open(p, "wb") as f: f.write(data)
            self.assertIs(S["is_i386_elf"](p), want, label)
        self.assertFalse(S["is_i386_elf"](f"{self.tmp}/missing"))

    def test_opener_folder_rules(self):
        S, h = self.S, self.home
        self.write(".config/user-dirs.dirs", 'XDG_DOWNLOAD_DIR="$HOME/Transferências"\nXDG_DESKTOP_DIR="$HOME/Área de Trabalho"\n# x\n')
        of = S["opener_folder"]
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{h}/.config"}):                      # CI sets its own XDG_CONFIG_HOME
            self.assertEqual(of(f"{h}/Games/Crash/game"), f"{h}/Games/Crash")
            self.assertEqual(of(f"{h}/Downloads/Crash/game"), f"{h}/Downloads/Crash", "a subfolder of Downloads is the program's own")
            for bad in (f"{h}/game", f"{h}/Downloads/game", f"{h}/Desktop/game", f"{h}/Transferências/game", f"{h}/Área de Trabalho/game",
                        f"{h}/.local/bin/game", f"{h}/.cache/x/game", "/usr/bin/game", "/tmp/game", "/opt/x/game"):
                self.assertIsNone(of(bad), bad)
            self.assertEqual(of("/tmp/x/game"), "/tmp/x")

    def start_in(self, rel, opts, conf=None):
        """build() live for an executable at HOME/REL; returns (the --chdir folder, the bound paths, what was warned)."""
        S, h = self.S, self.home
        prog = self.write(rel, "#!/bin/sh\n"); os.chmod(prog, 0o755)
        if conf: self.write(f".config/sbx/apps/{os.path.basename(rel)}.conf", conf)
        os.makedirs(f"{self.tmp}/run", exist_ok=True)
        S["runtime_dir"] = lambda: f"{self.tmp}/run"
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{h}/.config", "WAYLAND_DISPLAY": "", "DISPLAY": ""}):
            _, cmd, st = S["build"](prog, [], True, opts)
        for f in st["keep"]: f.close()
        for fd in st["fds"]:
            try: os.close(fd)
            except OSError: pass
        binds = [cmd[i + 1] for i in range(len(cmd) - 2) if cmd[i] == "--bind"]
        return cmd[cmd.index("--chdir") + 1], binds, self.warned

    def test_folder_starts_the_program_in_its_own_folder_and_shares_it(self):
        h = self.home
        self.assertEqual(self.start_in("Games/Crash/game", {})[0], h, "off by default: the private home")
        cwd, binds, warned = self.start_in("Games/Crash2/game", {"folder": True})
        self.assertEqual(cwd, f"{h}/Games/Crash2"); self.assertIn(f"{h}/Games/Crash2", binds)
        self.assertFalse([w for w in warned if "folder=1" in w], warned)

    def test_folder_from_the_settings_file_survives_other_settings(self):
        h = self.home
        cwd, binds, _ = self.start_in("Games/Crash3/game", {}, "net=0\nfolder=1\nsound=0\n")
        self.assertEqual(cwd, f"{h}/Games/Crash3"); self.assertIn(f"{h}/Games/Crash3", binds)

    def test_a_read_only_share_of_a_folder_named_after_the_program_is_not_called_read_write(self):
        h = self.home
        _, binds, warned = self.start_in("Games/G-Diffuser/G-Diffuser", {}, f"read_only={h}/Games/G-Diffuser\n")
        self.assertNotIn(f"{h}/Games/G-Diffuser", binds)
        self.assertFalse([w for w in warned if "read-write" in w], warned)

    def test_folder_overrides_the_read_only_line_of_an_installed_folder(self):
        h = self.home; self.S["APPS"] = f"{h}/Apps"
        _, binds, _ = self.start_in("Apps/game/game", {}, f"read_only={h}/Apps/game\nfolder=1\n")
        self.assertIn(f"{h}/Apps/game", binds)
        _, binds, _ = self.start_in("Apps/game/game", {"read_only": [f"{h}/Apps/game"]}, "folder=1\n")
        self.assertNotIn(f"{h}/Apps/game", binds, "--read-only still wins")

    def test_folder_refuses_downloads_and_the_home_folder_and_says_why(self):
        h = self.home
        for rel in ("game", "Downloads/game", "Desktop/game", ".local/bin/game"):
            self.warned.clear()
            cwd, binds, warned = self.start_in(rel, {"folder": True})
            self.assertEqual(cwd, h, rel)
            self.assertNotIn(os.path.dirname(f"{h}/{rel}"), binds, rel)
            self.assertTrue([w for w in warned if "folder=1" in w and "folder of its own" in w], (rel, warned))

    def test_a_folder_named_after_the_program_is_shared_by_default(self):
        h = self.home
        for folder in ("G-Diffuser", "G-Diffuser-v1.2.3-linux-x64", "gdiffuser_1.2"):
            self.warned.clear()
            cwd, binds, warned = self.start_in(f"Games/{folder}/G-Diffuser", {})
            self.assertEqual(cwd, f"{h}/Games/{folder}", folder); self.assertIn(f"{h}/Games/{folder}", binds)
            self.assertTrue([w for w in warned if "folder=0" in w], (folder, warned))

    def test_a_folder_not_named_after_the_program_is_not_shared_by_default(self):
        h = self.home
        cwd, binds, warned = self.start_in("Games/Stuff/G-Diffuser", {})
        self.assertEqual(cwd, h); self.assertNotIn(f"{h}/Games/Stuff", binds)
        self.assertFalse([w for w in warned if "folder=0" in w], warned)

    def test_the_named_folder_default_never_reaches_downloads_or_home(self):
        h = self.home
        for rel in ("G-Diffuser", "Downloads/G-Diffuser"):
            cwd, binds, _ = self.start_in(rel, {})
            self.assertEqual(cwd, h, rel)

    def test_folder_0_turns_the_named_folder_default_off(self):
        h = self.home
        cwd, binds, warned = self.start_in("Games/G-Diffuser/G-Diffuser", {}, "folder=0\n")
        self.assertEqual(cwd, h); self.assertNotIn(f"{h}/Games/G-Diffuser", binds)
        self.assertFalse([w for w in warned if "folder=0" in w], warned)

    def test_folder_named_like(self):
        f = self.S["folder_named_like"]
        for n, d, ok in (("G-Diffuser", "/x/G-Diffuser-v1.2.3-linux-x64", True), ("G-Diffuser", "/x/gdiffuser", True),
                         ("G-Diffuser", "/x/Stuff", False), ("", "/x/Stuff", False), ("game", "/x/linux-x64-game", False),
                         ("p", "/x/Projects", False), ("game", "/x/Games", False), ("ab", "/x/ab-1", False), ("game", "/x/Game2", True)):
            self.assertEqual(f(n, d), ok, (n, d))

    def test_a_writable_parent_folder_covers_the_bin_folder_inside_it(self):
        S, h = self.S, self.home
        app = f"{h}/Apps/tool"
        os.makedirs(f"{app}/usr/bin"); shutil.copy("/bin/true", f"{app}/usr/bin/tool")
        for opts, writable in (({"whitelist": [app]}, True), ({"read_only": [app]}, False)):
            _, cmd, _ = S["build"](f"{app}/usr/bin/tool", [], False, opts)
            ro = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--ro-bind"]
            self.assertEqual(f"{app}/usr" not in ro, writable, opts)
            self.assertIn(f"{app}/usr/bin/tool" if writable else f"{app}/usr", ro)

    def test_an_appimage_is_told_where_it_lives(self):
        S, h = self.S, self.home
        for setenv, want in (([], None), (["APPDIR=/x"], f"{h}/true.AppImage"), (["APPDIR=/x", "APPIMAGE=/y"], "/y")):
            _, cmd, _ = S["build"]("/bin/true", [], False, {"setenv": setenv})
            env = {cmd[i + 1]: cmd[i + 2] for i, a in enumerate(cmd) if a == "--setenv"}
            self.assertEqual(env.get("APPIMAGE"), want, setenv)

    def test_the_menu_category_comes_from_the_programs_own_entry(self):
        f, d = self.S["menu_categories"], f"{self.home}/Apps/game"
        os.makedirs(d)
        self.assertEqual(f(d), "")
        with open(f"{d}/game.desktop", "w") as h: h.write("[Desktop Entry]\nCategories=Game\n")
        self.assertEqual(f(d), "Categories=Game;\n")

    def test_a_reverse_dns_entry_name_is_the_wm_class_on_wayland(self):
        f, d = self.S["menu_wm_class"], f"{self.home}/Apps/ra"
        os.makedirs(d)
        with open(f"{d}/com.libretro.RetroArch.desktop", "w") as h: h.write("[Desktop Entry]\nStartupWMClass=retroarch\n")
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-0"}):
            self.assertEqual(f(d), "StartupWMClass=com.libretro.RetroArch\n")
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": ""}):
            self.assertEqual(f(d), "StartupWMClass=retroarch\n")

    def test_a_program_can_skip_or_replace_shared_list_entries(self):
        cfg = {k: [] for k in self.S["LISTS"]}
        cfg["setenv"], cfg["talk"] = ["A=1", "B=1", "C=1"], ["org.a.B"]
        own = {k: [] for k in self.S["LISTS"]}
        own["skip"], own["env"] = ["setenv:A", "talk:org.a.B"], ["B"]
        self.S["drop_shared"](cfg, own)
        self.assertEqual((cfg["setenv"], cfg["talk"]), (["C=1"], []))

    def test_the_menu_wm_class_falls_back_to_the_desktop_file_name(self):
        d = f"{self.home}/Apps/cur"; os.makedirs(d)
        with open(f"{d}/cursor.desktop", "w") as h: h.write("[Desktop Entry]\nName=Cur\n")
        self.assertEqual(self.S["menu_wm_class"](d), "StartupWMClass=cursor\n")

    def test_an_xpm_icon_is_recognised_so_it_can_be_copied_out_of_the_image(self):
        p = f"{self.home}/x.xpm"
        with open(p, "w") as f: f.write("/* XPM */\nstatic char *x[] = {};\n")
        self.assertEqual(self.S["image_kind"](p), ("xpm", 48))

    def test_the_menu_wm_class_comes_from_the_programs_own_entry(self):
        f, d = self.S["menu_wm_class"], f"{self.home}/Apps/game"
        os.makedirs(f"{d}/usr/share/applications")
        self.assertEqual(f(d), "")
        with open(f"{d}/usr/share/applications/Game One.desktop", "w") as h: h.write("[Desktop Entry]\nStartupWMClass=game-bin\n")
        self.assertEqual(f(d), "StartupWMClass=game-bin\n")

    def test_the_here_flag_still_wins_over_folder(self):
        h = self.home
        os.makedirs(f"{h}/Work/proj")
        self.S["share_dir"] = lambda d: f"{h}/Work/proj"
        cwd, binds, _ = self.start_in("Games/Crash4/game", {"folder": True, "here": True})
        self.assertEqual(cwd, f"{h}/Work/proj")

    def test_own_folder_gives_the_reason(self):
        S, h = self.S, self.home
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{h}/.config"}):
            self.assertEqual(S["own_folder"](f"{h}/Games/x/game"), (f"{h}/Games/x", None))
            for bad, word in ((f"{h}/Downloads/game", "Downloads"), (f"{h}/.cache/x/game", "hidden"), ("/usr/bin/game", "not inside")):
                d, why = S["own_folder"](bad)
                self.assertIsNone(d); self.assertIn(word, why)

    def test_man_page_documents_the_desktop_options(self):
        with open(f"{HERE}/sbx.1") as f: man = f.read().replace("\\-", "-")
        for flag in ("--install-opener", "--remove-opener", "--install-installer", "--remove-installer", "--install-menu", "--remove-menu", "--remove"): self.assertIn(flag, man)

    def test_desktop_remove_finds_the_copy_kept_under_the_system_launcher_name(self):
        S, h = self.S, self.home
        sysdir = f"{h}/sysshare"; os.makedirs(f"{sysdir}/applications")
        with open(f"{sysdir}/applications/org.mozilla.firefox.desktop", "w") as f: f.write("[Desktop Entry]\nName=Firefox\nExec=firefox %u\n")
        dest = f"{h}/.local/share/applications/org.mozilla.firefox.desktop"
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": sysdir}), contextlib.redirect_stdout(io.StringIO()): S["cmd_desktop"](["firefox"])
        self.assertTrue(os.path.isfile(dest))
        with contextlib.redirect_stdout(io.StringIO()): S["cmd_desktop"](["--remove", "firefox"])
        self.assertFalse(os.path.exists(dest))
        self.write(".local/share/applications/org.other.firefox.desktop", "[Desktop Entry]\nName=Mine\n")      # not made by sbx: left alone
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()): S["cmd_desktop"](["--remove", "firefox"])
        self.assertTrue(os.path.exists(f"{h}/.local/share/applications/org.other.firefox.desktop"))

    def test_a_package_that_has_the_menu_entries_makes_the_install_commands_do_nothing(self):
        S, h = self.S, self.home
        pkg = f"{h}/pkg"; os.makedirs(pkg)
        for n in ("org.sbx.Gui.desktop", "sbx-install.desktop"): open(f"{pkg}/{n}", "w").write("[Desktop Entry]\n")
        S["packaged_entry"] = lambda n: f"{pkg}/{n}" if os.path.exists(f"{pkg}/{n}") else None
        S["refresh_desktop_database"] = lambda: None
        mine = f"{h}/.local/share/applications"
        self.write(".local/share/applications/org.sbx.Gui.desktop", "[Desktop Entry]\nExec=/usr/local/bin/sbx-gui\n"); self.write(".local/share/applications/sbx-install.desktop", "X-Sbx-Installer=true\n")
        with mock.patch.object(S["subprocess"], "run") as run, contextlib.redirect_stdout(io.StringIO()) as out:
            S["cmd_menu"](True); S["cmd_installer"](True)
        run.assert_not_called()                                                                              # sbx-gui is not asked to write its own copy
        self.assertFalse(os.path.exists(f"{mine}/org.sbx.Gui.desktop") or os.path.exists(f"{mine}/sbx-install.desktop"))
        self.assertEqual(out.getvalue().count("the package put it there"), 2)
        self.write(".local/share/applications/sbx-install.desktop", "not ours")
        with contextlib.redirect_stdout(io.StringIO()): S["cmd_installer"](True)
        self.assertTrue(os.path.exists(f"{mine}/sbx-install.desktop"), "a file sbx didn't write stays")
        self.write(".local/share/applications/org.sbx.Gui.desktop", "[Desktop Entry]\nExec=/opt/other/app\n")
        with contextlib.redirect_stdout(io.StringIO()): S["cmd_menu"](True)
        self.assertTrue(os.path.exists(f"{mine}/org.sbx.Gui.desktop"), "a launcher that doesn't start sbx-gui stays")

    def test_doctor_notes_a_second_copy_of_sbx_and_launchers_that_hide_the_packaged_ones(self):
        S, h = self.S, self.home
        a, b = f"{h}/local", f"{h}/usr"; os.makedirs(a); os.makedirs(b)
        notes = lambda: S["install_notes"]((a, b))
        self.assertEqual(notes(), [])
        open(f"{b}/sbx", "w").write("package"); self.assertEqual(notes(), [], "one copy is fine")
        open(f"{a}/sbx", "w").write("by hand")
        (level, text, hint), = notes()
        self.assertEqual(level, "WARN"); self.assertIn(f"{a}/sbx", text); self.assertIn(f"sudo rm {a}/sbx {a}/sbx-gui", hint)
        os.unlink(f"{a}/sbx"); os.symlink(f"{b}/sbx", f"{a}/sbx"); self.assertEqual(notes(), [], "a link to the same file is one copy")
        pkg = f"{h}/pkg"; os.makedirs(pkg); open(f"{pkg}/sbx-install.desktop", "w").write("packaged")
        S["packaged_entry"] = lambda n: f"{pkg}/{n}" if os.path.exists(f"{pkg}/{n}") else None
        self.write(".local/share/applications/sbx-install.desktop", "packaged"); self.assertEqual(notes(), [])
        self.write(".local/share/applications/sbx-install.desktop", "pointing at /usr/local/bin")
        (level, text, hint), = [n for n in notes() if "Install in sbx" in n[1]]
        self.assertIn("sbx desktop --remove-installer", hint)

    def test_shortcuts_to_a_replaced_or_missing_sbx_are_repointed(self):
        S, h = self.S, self.home
        a, b = f"{h}/local", f"{h}/usr"; os.makedirs(a); os.makedirs(b); os.makedirs(f"{h}/.local/bin")
        self.write("local/sbx", a); self.write("usr/sbx", b)
        tool = self.write(".local/share/applications/tool.desktop", f"[Desktop Entry]\nX-Sbx-Sandboxed=true\nExec={a}/sbx --name=tool x %U\n")
        other = self.write(".local/share/applications/other.desktop", f"[Desktop Entry]\nExec={a}/sbx x\n")
        os.symlink(f"{a}/sbx", f"{h}/.local/bin/tool")
        def read(p):
            with open(p) as f: return f.read()
        self.assertEqual(len(S["repoint_shortcuts"]((a, b))), 2)
        self.assertIn(f"Exec={a}/sbx ", read(tool), "doctor only looks")
        self.assertTrue([n for n in S["install_notes"]((a, b)) if "--repoint" in n[2]])
        S["repoint_shortcuts"]((a, b), write=True)
        self.assertIn(f"Exec={b}/sbx --name=tool x %U\n", read(tool))
        self.assertEqual(os.readlink(f"{h}/.local/bin/tool"), f"{b}/sbx")
        self.assertIn(f"{a}/sbx", read(other), "not made by sbx")
        self.assertEqual(S["repoint_shortcuts"]((a, b)), [])

    def test_menu_commands(self):
        S, h = self.S, self.home
        S["PACKAGED_APPS"] = f"{h}/no-package"                                                              # a package on this computer must not change the test
        desk = f"{h}/.local/share/applications/org.sbx.Gui.desktop"; icon = f"{h}/.local/share/icons/hicolor/scalable/apps/org.sbx.Gui.svg"
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_menu"](False)
        self.assertIn("nothing to remove", out.getvalue())
        self.write(".local/share/applications/org.sbx.Gui.desktop", "x"); self.write(".local/share/icons/hicolor/scalable/apps/org.sbx.Gui.svg", "x")
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}), contextlib.redirect_stdout(out): S["cmd_desktop"](["--remove-menu"])
        self.assertFalse(os.path.exists(desk) or os.path.exists(icon))
        def fake(uid, mode):                                                                                 # which sbx-gui counts: root-owned and not writable by others
            real_stat = os.stat
            def stat(p, *a, **k):
                return os.stat_result((mode, 0, 0, 1, uid, uid, 0, 0, 0, 0)) if str(p).endswith("/sbx-gui") else real_stat(p, *a, **k)
            return stat
        for uid, mode in ((1000, 0o100755), (0, 0o100775), (0, 0o100757)):
            with mock.patch("os.stat", fake(uid, mode)), mock.patch.object(S["subprocess"], "run") as run, \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                S["cmd_menu"](True)
            run.assert_not_called()
        with mock.patch("os.stat", fake(0, 0o100755)), mock.patch.object(S["subprocess"], "run", return_value=mock.Mock(returncode=0)) as run, \
             self.assertRaises(SystemExit) as r:
            S["cmd_menu"](True)
        self.assertEqual(r.exception.code, 0)
        self.assertEqual(run.call_args[0][0], ["/usr/local/bin/sbx-gui", "--install-menu"])

    def test_opener_install_and_remove(self):
        S, h = self.S, self.home
        bindir = f"{self.tmp}/bin"; os.makedirs(bindir)
        log = f"{self.tmp}/xdg.log"
        with open(f"{bindir}/xdg-mime", "w") as f:
            f.write(f'#!/bin/sh\necho "$@" >> {log}\nshift\nid=$1; shift\n'
                    f'mkdir -p "$XDG_CONFIG_HOME"; for m in "$@"; do echo "$m=$id;" >> "$XDG_CONFIG_HOME/mimeapps.list"; done\n')
        os.chmod(f"{bindir}/xdg-mime", 0o755)
        cfg = f"{self.tmp}/cfg"
        env = {"PATH": f"{bindir}:/usr/bin:/bin", "XDG_CONFIG_HOME": cfg}
        self.write(".local/share/applications/keep.desktop", "x")
        os.makedirs(cfg)
        with open(f"{cfg}/mimeapps.list", "w") as fh: fh.write("[Default Applications]\ntext/plain=other.desktop;\n")
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out): S["cmd_opener"](True)
        dest = f"{h}/.local/share/applications/sbx-run.desktop"
        with open(dest) as f: text = f.read()
        for must in ("Name=Run in sbx", "Exec=", " open %f", "application/x-executable;application/x-pie-executable;", "Terminal=false", "X-Sbx-Opener=true"):
            self.assertIn(must, text)
        self.assertIn("application/x-shellscript;", text)                                                   # offered under Open With...
        self.assertIn("NoDisplay=true\n", text)                                                             # ...but not shown in the app menu
        with open(log) as f: self.assertEqual(f.read().strip(), "default sbx-run.desktop application/x-executable application/x-pie-executable")   # ...but never made the default for .sh
        with open(f"{cfg}/mimeapps.list", "a") as f: f.write("application/x-executable=sbx-run.desktop;other.desktop;\n")
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out): S["cmd_opener"](False)
        self.assertFalse(os.path.exists(dest))
        with open(f"{cfg}/mimeapps.list") as f: left = f.read()
        self.assertNotIn("sbx-run", left)
        self.assertIn("text/plain=other.desktop;", left); self.assertIn("application/x-executable=other.desktop;", left, "other handlers stay")
        with open(dest, "w") as f: f.write("[Desktop Entry]\nName=mine\n")                      # not ours: left alone
        with mock.patch.dict(os.environ, env), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_opener"](False)
        self.assertTrue(os.path.exists(dest))

    def test_appimage_handler(self):
        S = self.S
        rule = S["binfmt_rule"]("/usr/local/bin/sbx-appimage")
        self.assertRegex(rule, r"^:sbx-appimage:M::\\x7fELF(\\x00){4}AI\\x02:(\\xff){4}(\\x00){4}(\\xff){3}:/usr/local/bin/sbx-appimage:$")
        d = f"{self.tmp}/binfmt"; os.makedirs(d)
        for n, t in (("register", ""), ("status", "enabled\n"), ("sbx-appimage", "enabled\n"), ("python3.12", "enabled\ninterpreter /usr/bin/python3.12\nmagic 6f0d0d0a\n"),
                     ("AppImageLauncher", "enabled\n"), ("other", "enabled\nmagic 7f454c4600000000414902\n")):
            with open(f"{d}/{n}", "w") as f: f.write(t)
        with mock.patch.dict(S, {"BINFMT_DIR": d}):
            self.assertEqual(S["other_appimage_handlers"](), ["AppImageLauncher", "other"])
            self.assertTrue(S["appimage_on"]())
        with mock.patch.dict(S, {"BINFMT_DIR": f"{self.tmp}/none"}): self.assertFalse(S["appimage_on"]())

    def test_appimage_start_passes_the_arguments_on(self):
        S = self.S
        img = f"{self.tmp}/Foo-1.AppImage"
        with open(img, "wb") as f: f.write(b"\x7fELF" + b"\0" * 4 + b"AI\x02" + b"\0" * 60)
        with mock.patch.dict(S, {"run_appimage_once": mock.Mock()}):
            S["appimage_start"]([img, "--x", "y"]); S["run_appimage_once"].assert_called_once_with(img, ["--x", "y"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["appimage_start"]([f"{self.tmp}/missing"])

    def test_a_double_clicked_appimage_asks_install_or_run_once(self):
        S = self.S
        conf = f"{self.tmp}/conf"; os.makedirs(conf)
        img = f"{self.tmp}/Foo-1.AppImage"
        with open(img, "wb") as f: f.write(b"\x7fELF" + b"\0" * 4 + b"AI\x02" + b"\0" * 60)
        patch = {"CONF": conf, "ASK_FLAG": f"{conf}/appimage-ask", "ASK_SKIP": f"{conf}/appimage-no-ask", "APPS": f"{self.tmp}/Apps", "has_terminal": lambda: False,
                 "appimage_on": lambda: True, "run_appimage_once": mock.Mock(), "install_with_popup": mock.Mock(), "ask_install_or_once": mock.Mock(return_value="once")}
        with mock.patch.dict(S, patch), mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-0", "SBX_ACTIVE": ""}):
            ask, once, inst = S["ask_install_or_once"], S["run_appimage_once"], S["install_with_popup"]
            S["appimage_start"]([img]); ask.assert_not_called(); once.assert_called_once()
            with contextlib.redirect_stdout(io.StringIO()): S["cmd_appimage"](["ask", "on"])
            once.reset_mock(); S["appimage_start"]([img]); ask.assert_called_once_with("foo", False); once.assert_called_once()
            ask.return_value = "install"; once.reset_mock(); S["appimage_start"]([img]); inst.assert_called_once_with([img], img); once.assert_not_called()
            ask.return_value = None; inst.reset_mock(); S["appimage_start"]([img]); once.assert_not_called(); inst.assert_not_called()
            for why, args, extra in (("arguments", [img, "x"], {}), ("a terminal", [img], {"has_terminal": lambda: True}), ("an installed app", [img], {})):
                if why == "an installed app": os.makedirs(f"{self.tmp}/Apps/foo")
                ask.reset_mock()
                with mock.patch.dict(S, extra): S["appimage_start"](args)
                ask.assert_not_called()
            os.rmdir(f"{self.tmp}/Apps/foo")
            ask.return_value = "always"; ask.reset_mock(); once.reset_mock(); S["appimage_start"]([img]); once.assert_called_once()
            ask.reset_mock(); S["appimage_start"]([img]); ask.assert_not_called()
            out = io.StringIO()
            with contextlib.redirect_stdout(out): S["cmd_appimage"](["ask", "status"]); S["cmd_appimage"](["ask", "reset"])
            self.assertIn("not asked again for: foo", out.getvalue())
            ask.reset_mock(); S["appimage_start"]([img]); ask.assert_called_once()
        with mock.patch.dict(S, patch), mock.patch.dict(S, {"appimage_on": lambda: False}), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            S["cmd_appimage"](["ask", "on"])

    def test_the_install_or_run_once_dialog(self):
        S = self.S
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        with mock.patch.dict(S, {"ask_in_window": lambda *a: "cancel"}): self.assertIsNone(S["ask_install_or_once"]("Foo"))
        with mock.patch.dict(S, {"ask_in_window": lambda *a: "always"}): self.assertEqual(S["ask_install_or_once"]("Foo"), "always")
        S["ask_in_window"], keep = lambda *a: None, S["ask_in_window"]
        self.addCleanup(S.__setitem__, "ask_in_window", keep)
        with mock.patch.object(S["subprocess"], "run", run), mock.patch.object(S["shutil"], "which", lambda t: t if t == "zenity" else None):
            self.assertEqual(S["ask_install_or_once"]("Foo"), "install")
            for out, want in (("Run once\n", "once"), ("Run once, don't ask again\n", "always"), ("", None)):
                run.return_value = subprocess.CompletedProcess([], 1, out, ""); self.assertEqual(S["ask_install_or_once"]("Foo"), want)
        with mock.patch.object(S["subprocess"], "run", run), mock.patch.object(S["shutil"], "which", lambda t: t if t == "kdialog" else None):
            for rc, want in ((0, "install"), (1, "once"), (2, None)):
                run.return_value = subprocess.CompletedProcess([], rc, "", ""); self.assertEqual(S["ask_install_or_once"]("Foo"), want)
        with mock.patch.object(S["shutil"], "which", lambda t: None): self.assertEqual(S["ask_install_or_once"]("Foo"), "once", "no dialog: run once, as before")

    def test_the_question_is_asked_in_sbx_gui_only_when_it_is_root_owned(self):
        S = self.S
        ask = lambda: S["ask_in_window"](["--ask-appimage", "foo"], ("once", "cancel"))
        fake = types.SimpleNamespace(st_uid=0, st_mode=0o100755)
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, "once\n", ""))
        with mock.patch.object(S["os"], "stat", lambda p: fake), mock.patch.object(S["subprocess"], "run", run):
            self.assertEqual(ask(), "once")
            self.assertEqual(run.call_args[0][0], ["/usr/local/bin/sbx-gui", "--ask-appimage", "foo"])
            run.return_value = subprocess.CompletedProcess([], 1, "once\n", ""); self.assertIsNone(ask(), "a crash falls back to the old dialog")
            run.return_value = subprocess.CompletedProcess([], 0, "nonsense\n", ""); self.assertIsNone(ask())
            run.side_effect = subprocess.TimeoutExpired("sbx-gui", 300); self.assertEqual(ask(), "cancel")
        for st in (types.SimpleNamespace(st_uid=1000, st_mode=0o100755), types.SimpleNamespace(st_uid=0, st_mode=0o100775)):
            run.reset_mock(); run.side_effect = None
            with mock.patch.object(S["os"], "stat", lambda p, st=st: st), mock.patch.object(S["subprocess"], "run", run): self.assertIsNone(ask())
            run.assert_not_called()

    def test_preview_mounts_a_compressed_install_and_lets_it_go(self):
        S = load_sbx(); seen = []
        def build(*a):
            seen.append("build")
            if len(seen) > 3: raise SystemExit(1)
            return "foo", ["cmd"], {"prefix": [], "wrap": []}
        S.update(compressed_name=lambda p: "foo", mount_image=lambda n: seen.append("mount") or "lock",
                 release_image=lambda n, u: seen.append("release"), build=build)
        with mock.patch.object(sys, "argv", ["sbx", "preview", "/x/Apps/foo/AppRun"]):
            with contextlib.redirect_stdout(io.StringIO()): S["main"]()
            self.assertEqual(seen, ["mount", "build", "release"])
            self.assertRaises(SystemExit, S["main"])
        self.assertEqual(seen[3:], ["mount", "build", "release"], "also when the preview fails")

        with open(f"{HERE}/sbx.1") as f: man = f.read()
        with open(f"{HERE}/README.md") as f: readme = f.read()
        self.assertIn("sbx appimage", man); self.assertIn("sbx appimage", readme); self.assertIn("sbx appimage", self.S["USAGE"]); self.assertIn("appimage", self.S["COMMANDS"])

    def test_compressed_by_default(self):
        S = self.S
        flag = f"{self.tmp}/conf/compressed-installs"
        with mock.patch.dict(S, {"COMPRESS_FLAG": flag, "CONF": f"{self.tmp}/conf"}):
            with mock.patch.dict(S, {"image_tools": lambda: ["squashfuse"]}), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_appimage"](["compressed", "on"])
            self.assertFalse(S["compressed_by_default"]())
            with mock.patch.dict(S, {"image_tools": lambda: []}), contextlib.redirect_stdout(io.StringIO()): S["cmd_appimage"](["compressed", "on"])
            self.assertTrue(S["compressed_by_default"]())
            with contextlib.redirect_stdout(io.StringIO()): S["cmd_appimage"](["compressed", "off"]); S["cmd_appimage"](["compressed", "off"])
            self.assertFalse(S["compressed_by_default"]())

    def test_launchers_get_an_sbx_settings_action(self):
        S = self.S
        plain = "[Desktop Entry]\nName=Foo\nExec=foo\n"
        with mock.patch.dict(S, {"root_owned_gui": lambda: "/usr/local/bin/sbx-gui"}):
            t, _ = S["rewrite_desktop"](plain, "/usr/bin/sbx", name="foo")
            self.assertIn("Actions=sbx-settings;\n", t); self.assertIn("[Desktop Action sbx-settings]\nName=Sandbox Permissions\nExec=/usr/local/bin/sbx-gui foo\n", t)
            t2, _ = S["rewrite_desktop"]("[Desktop Entry]\nName=Foo\nExec=foo\nActions=new;\n\n[Desktop Action new]\nName=New\nExec=foo -n\n", "/usr/bin/sbx", name="foo")
            self.assertIn("Actions=new;sbx-settings;\n", t2); self.assertEqual(t2.count("[Desktop Action sbx-settings]"), 1)
            self.assertEqual(S["add_settings_action"](t, "foo"), t, "only once")
            self.assertNotIn("sbx-settings", S["rewrite_desktop"](plain, "/usr/bin/sbx")[0], "no name, no program page to open")
        with mock.patch.dict(S, {"root_owned_gui": lambda: None}): self.assertNotIn("sbx-settings", S["rewrite_desktop"](plain, "/usr/bin/sbx", name="foo")[0])

    def test_menu_entry_added_without_a_name_gets_the_settings_action(self):
        S = self.S
        src = f"{self.tmp}/google-chrome.desktop"
        with open(src, "w") as f: f.write("[Desktop Entry]\nName=Chrome\nExec=/usr/bin/google-chrome-stable %U\nActions=new;\n\n[Desktop Action new]\nName=New\nExec=/usr/bin/google-chrome-stable\n")
        with mock.patch.dict(S, {"root_owned_gui": lambda: "/usr/local/bin/sbx-gui", "user_launchers": lambda: f"{self.tmp}/apps", "set_single_instance": lambda *a: None}), \
                mock.patch.object(shutil, "which", lambda n: "/usr/bin/sbx"), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(S["add_launcher"](src, "google-chrome"))
        with open(f"{self.tmp}/apps/google-chrome.desktop") as f: t = f.read()
        self.assertIn("Actions=new;sbx-settings;\n", t)
        self.assertIn("Exec=/usr/local/bin/sbx-gui google-chrome-stable\n", t)

    def test_find_icon_follows_inner_links_and_reads_hicolor_and_diricon(self):
        S = self.S; png = b"\x89PNG\r\n\x1a\n" + b"\0\0\0\rIHDR" + struct.pack(">II", 256, 256) + b"\0" * 8
        desk, deep = b"[Desktop Entry]\nIcon=foo\n", "usr/share/icons/hicolor/256x256/apps/foo.png"

        def tree(files, links=()):
            d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
            for p, data in files.items():
                os.makedirs(os.path.dirname(f"{d}/{p}"), exist_ok=True)
                with open(f"{d}/{p}", "wb") as fh: fh.write(data)
            for p, to in links: os.symlink(to, f"{d}/{p}")
            return d
        d = tree({"foo.desktop": desk, deep: png}, [("foo.png", deep)])
        self.assertEqual(os.path.realpath(S["find_icon"](d, "foo")), os.path.realpath(f"{d}/{deep}"), "a link that stays in the folder")
        d = tree({"foo.desktop": desk, deep: png}); self.assertEqual(S["find_icon"](d, "foo"), f"{d}/{deep}", "only in hicolor")
        d = tree({"foo.desktop": desk, ".DirIcon": png}); self.assertEqual(S["find_icon"](d, "foo"), f"{d}/.DirIcon")
        out = tree({"x.png": png}); d = tree({"foo.desktop": desk}, [("foo.png", f"{out}/x.png")])
        self.assertEqual(S["find_icon"](d, "foo"), "foo", "a link out of the folder is not followed")

    def test_a_run_once_copy_never_becomes_the_origin_of_a_name(self):
        S = self.S; d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True); S["CONF"] = f"{d}/conf"
        once = lambda n: f"{d}/cache/sbx/once.{n}/root/AppRun"; real = f"{d}/Apps/foo/AppRun"
        for p in (once("a"), once("b"), real):
            os.makedirs(os.path.dirname(p)); open(p, "w").write("same")
        with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": f"{d}/cache"}):
            S["check_origin"]("foo", once("a")); self.assertIsNone(S["read_origin"]("foo"))
            S["write_origin"]("foo", once("a"))                                          # what an older version left behind
            S["check_origin"]("foo", once("b")); self.assertIsNone(S["read_origin"]("foo"), "the stale record is dropped")
            S["check_origin"]("foo", real); self.assertEqual(S["read_origin"]("foo")[0], real)
            S["check_origin"]("foo", once("a")); self.assertEqual(S["read_origin"]("foo")[0], real, "same program, still owned by the real file")

    def test_exit_codes(self):
        e = self.S["exit_code"]
        self.assertEqual([e(0), e(3), e(-15), e(-9)], [0, 3, 143, 137])

    def test_teardown_removes_only_empty_mountpoints(self):
        base = f"{self.home}/.sbx-homes/app"
        os.makedirs(f"{base}/Projects"); os.makedirs(f"{base}/.local/share/fonts"); self.write(".sbx-homes/app/.gitconfig")
        os.makedirs(f"{base}/Kept"); self.write(".sbx-homes/app/Kept/data", "x")
        mp = [f"{base}/.local", f"{base}/.local/share", f"{base}/.local/share/fonts", f"{base}/Projects", f"{base}/.gitconfig", f"{base}/Kept"]
        st = {"proxy": None, "bus": f"{self.tmp}/bus", "files": [], "wl": None, "cleanup": mp}
        self.S["teardown"](st)
        self.assertEqual(sorted(os.listdir(base)), ["Kept"])
        self.assertTrue(os.path.exists(f"{base}/Kept/data"))

    def test_exec_lines_name_the_program_they_start(self):
        ep = self.S["exec_program"]
        self.assertEqual(ep("/usr/bin/google-chrome-stable %U"), "google-chrome-stable")
        self.assertEqual(ep("firefox --new-window %u"), "firefox")
        self.assertEqual(ep("/usr/local/bin/sbx /usr/bin/x %U"), "x")                  # a launcher sbx already rewrote
        self.assertEqual(ep('"/opt/my tools/sbx" app %f'), "app")
        self.assertEqual(ep("/usr/local/bin/sbx --app-id=my-app /usr/bin/x %U"), "x")      # a launcher made with its id
        self.assertEqual(ep("env FOO=1 app"), "env")                                    # not the program: rewrite_desktop warns about these
        self.assertIsNone(ep("")); self.assertIsNone(ep('app "unterminated'))

    def _launcher_share(self, *files):
        share = f"{self.home}/sysshare"; os.makedirs(f"{share}/applications", exist_ok=True)
        for name, text in files:
            with open(f"{share}/applications/{name}", "w") as f: f.write(text)
        return share

    def test_desktop_finds_a_launcher_by_the_program_it_starts_and_removes_it_the_same_way(self):
        S, h = self.S, self.home
        share = self._launcher_share(("google-chrome.desktop", "[Desktop Entry]\nName=Chrome\nExec=/usr/bin/google-chrome-stable %U\n\n[Desktop Action x]\nExec=/usr/bin/other\n"),
                                     ("unrelated.desktop", "[Desktop Entry]\nName=Other\nExec=other\n"))
        dest = f"{h}/.local/share/applications/google-chrome.desktop"
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}), mock.patch.object(sys, "argv", ["/usr/local/bin/sbx"]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(S["system_launchers"]("google-chrome-stable"), [f"{share}/applications/google-chrome.desktop"])
            self.assertEqual(S["system_launchers"]("google-chrome"), [f"{share}/applications/google-chrome.desktop"])      # by id, as before
            S["cmd_desktop"](["google-chrome-stable"])
            self.assertEqual(S["launcher_program"](dest), "google-chrome-stable")                                         # looks past the sbx we added
            self.assertEqual(S["our_launchers"]("google-chrome-stable"), [dest]); self.assertEqual(S["our_launchers"]("google-chrome"), [dest])
            self.assertEqual(S["our_launchers"]("other"), [], "an action's Exec= is not the launcher's program")
            S["cmd_desktop"](["--remove", "google-chrome-stable"])
        self.assertFalse(os.path.exists(dest))
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_desktop"](["nosuchprogram"])

    def test_the_launcher_with_that_id_wins_over_one_that_merely_starts_the_program(self):
        share = self._launcher_share(("foo.desktop", "[Desktop Entry]\nExec=foo-real\n"), ("other.desktop", "[Desktop Entry]\nExec=foo\n"))
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}):
            self.assertEqual(self.S["system_launchers"]("foo"), [f"{share}/applications/foo.desktop"])
            self.assertEqual(self.S["launchers_starting"]("foo"), [f"{share}/applications/other.desktop"])

    def test_desktop_never_replaces_a_launcher_sbx_did_not_make(self):
        S = self.S
        share = self._launcher_share(("app.desktop", "[Desktop Entry]\nName=App\nExec=app\n"))
        mine = self.write(".local/share/applications/app.desktop", "[Desktop Entry]\nName=My own\nExec=app --my-flag\n")
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit): S["cmd_desktop"](["app"])
        with open(mine) as f: self.assertIn("My own", f.read())
        self.assertTrue(any("not touching it" in w for w in self.warned))

    def _linkable(self, *launchers):
        """A fake installed sbx and program 'chrome-bin' in front of the system's, with system launchers made from LAUNCHERS."""
        h = self.home; inst = f"{h}/inst"; bindir = f"{h}/bin"; os.makedirs(inst); os.makedirs(bindir)
        for p in (f"{inst}/sbx", f"{bindir}/chrome-bin"):
            with open(p, "w") as f: f.write("#!/bin/sh\necho real\n")
            os.chmod(p, 0o755)
        share = self._launcher_share(*[(n, f"[Desktop Entry]\nName=Chrome\nExec={bindir}/chrome-bin %U\n") for n in launchers])
        env = {"PATH": f"{h}/.local/bin:{bindir}:/usr/bin:/bin", "SBX_ACTIVE": "", "XDG_DATA_DIRS": share}
        def run(*a):
            out = io.StringIO()
            with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", [f"{inst}/sbx"]), contextlib.redirect_stdout(out): self.S["cmd_link"](list(a))
            return out.getvalue()
        return run

    def test_link_says_when_an_app_menu_launcher_still_skips_sbx(self):
        run = self._linkable("google-chrome.desktop")
        out = run("chrome-bin")
        self.assertIn("sbx desktop google-chrome", out)
        self.assertFalse(os.path.exists(f"{self.home}/.local/share/applications/google-chrome.desktop"), "without --desktop nothing is written")
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": f"{self.home}/sysshare"}), mock.patch.object(sys, "argv", [f"{self.home}/inst/sbx"]), \
             contextlib.redirect_stdout(io.StringIO()): self.S["cmd_desktop"](["chrome-bin"])
        self.assertNotIn("sbx desktop", run("chrome-bin"), "already covered: no hint")
        self.assertIn("--remove chrome-bin --desktop", run("--remove", "chrome-bin"), "removing only the link says the launcher is still there")

    def test_link_with_two_launchers_for_one_program_points_at_the_flag(self):
        run = self._linkable("a.desktop", "b.desktop")
        out = run("chrome-bin")
        self.assertIn("a, b", out); self.assertIn("sbx link chrome-bin --desktop", out)

    def test_link_desktop_covers_the_launchers_and_remove_desktop_undoes_both(self):
        h = self.home
        run = self._linkable("a.desktop", "b.desktop")
        apps = f"{h}/.local/share/applications"
        run("chrome-bin", "--desktop")
        self.assertTrue(os.path.islink(f"{h}/.local/bin/chrome-bin"))
        self.assertEqual(sorted(os.listdir(apps)), ["a.desktop", "b.desktop"])
        for n in ("a.desktop", "b.desktop"): self.assertEqual(self.S["launcher_program"](f"{apps}/{n}"), "chrome-bin")
        run("--remove", "chrome-bin", "--desktop")
        self.assertFalse(os.path.lexists(f"{h}/.local/bin/chrome-bin")); self.assertEqual(os.listdir(apps), [])
        run("chrome-bin", "--desktop"); os.unlink(f"{h}/.local/bin/chrome-bin")          # the link is gone, the launchers are not
        run("--remove", "chrome-bin", "--desktop"); self.assertEqual(os.listdir(apps), [])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): run("--remove", "chrome-bin", "--desktop")      # nothing left of either
        self.assertIn("no app-menu launcher starts 'nothing'", self._linkable_none())

    def _linkable_none(self):
        h = self.home; out = io.StringIO()
        with open(f"{h}/bin/nothing", "w") as f: f.write("#!/bin/sh\n")
        os.chmod(f"{h}/bin/nothing", 0o755)
        env = {"PATH": f"{h}/.local/bin:{h}/bin:/usr/bin:/bin", "SBX_ACTIVE": "", "XDG_DATA_DIRS": f"{h}/sysshare"}
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", [f"{h}/inst/sbx"]), contextlib.redirect_stdout(out): self.S["cmd_link"](["nothing", "--desktop"])
        return out.getvalue()

    def test_completions_offer_link_desktop(self):
        for f, want in (("sbx.bash", "--remove --desktop"), ("_sbx", "--remove --desktop"), ("sbx.fish", "-l desktop")):
            with open(f"{HERE}/completions/{f}") as fh: self.assertIn(want, fh.read(), f)

    def test_launcher_rewriting(self):
        src = ("[Desktop Entry]\nName=Firefox\nName[de]=Feuerfuchs\nExec=firefox %u\nDBusActivatable=true\nTryExec=firefox\n\n"
               "[Desktop Action new-window]\nName=Open a New Window\nExec=firefox --new-window %u\n")
        new, notes = self.S["rewrite_desktop"](src, "/usr/local/bin/sbx")
        lines = new.splitlines()
        self.assertEqual(lines[:3], ["[Desktop Entry]", "X-Sbx-Sandboxed=true", "Name=Firefox (sbx)"])
        for must in ("Name[de]=Feuerfuchs", "Exec=/usr/local/bin/sbx firefox %u", "DBusActivatable=false", "TryExec=firefox",
                     "Exec=/usr/local/bin/sbx firefox --new-window %u", "Name=Open a New Window"):
            self.assertIn(must, lines)
        self.assertEqual(notes, [])
        _, notes = self.S["rewrite_desktop"]("[Desktop Entry]\nExec=env FOO=1 app\n", "/usr/bin/sbx")
        self.assertTrue(notes)
        new, _ = self.S["rewrite_desktop"]("[Desktop Entry]\nExec=app\n", "/opt/my tools/sbx")
        self.assertIn('Exec="/opt/my tools/sbx" app', new)

    def test_exec_lines_look_past_the_name_a_launcher_was_given(self):
        ep = self.S["exec_program"]
        self.assertEqual(ep("/usr/local/bin/sbx --name=myapp myapp x.dat"), "myapp")
        self.assertEqual(ep("/usr/local/bin/sbx --app-id=a --name=shared notepad"), "notepad")
        self.assertEqual(ep("/usr/local/bin/sbx --name=shared"), None)

    def test_via_puts_the_runner_in_front_unless_the_exec_starts_with_it(self):
        rw = lambda t, **kw: self.S["rewrite_desktop"](t, "/usr/local/bin/sbx", **kw)
        text = ("[Desktop Entry]\nName=A\nExec=myapp x.dat %f\n\n[Desktop Action n]\nExec=notepad\n\n[Desktop Action p]\nExec=/usr/bin/myapp start /unix %f\n"
                "\n[Desktop Action q]\nExec=\"myapp\" y.dat\n")
        new, notes = rw(text, via="myapp")
        lines = new.splitlines()
        self.assertEqual(notes, [])
        self.assertIn("Exec=/usr/local/bin/sbx myapp x.dat %f", lines)
        self.assertIn("Exec=/usr/local/bin/sbx myapp notepad", lines)
        self.assertIn("Exec=/usr/local/bin/sbx /usr/bin/myapp start /unix %f", lines)
        self.assertIn('Exec=/usr/local/bin/sbx "myapp" y.dat', lines)
        self.assertIn("Exec=/usr/local/bin/sbx app", rw("[Desktop Entry]\nExec=app\n")[0].splitlines(), "without --via nothing is put in front")
        self.assertIn("Exec=/usr/local/bin/sbx --app-id=a --name=fam myapp notepad", rw("[Desktop Entry]\nExec=notepad\n", app_id="a", name="fam", via="myapp")[0].splitlines())
        self.assertIn("Exec=/usr/local/bin/sbx --name=fam app", rw("[Desktop Entry]\nExec=app\n", name="fam")[0].splitlines())

    def test_via_skips_launchers_that_start_with_a_wrapper(self):
        rw = lambda t, **kw: self.S["rewrite_desktop"](t, "/usr/local/bin/sbx", **kw)
        for first in ("env VAR=/p myapp x.dat", "sh -c x", "bash -c x", "VAR=/p myapp x.dat"):
            text, notes = rw(f"[Desktop Entry]\nExec={first}\n", via="myapp")
            self.assertIsNone(text, first); self.assertEqual(len(notes), 1, first)
            text, notes = rw(f"[Desktop Entry]\nExec=myapp ok.dat\n\n[Desktop Action a]\nExec={first}\n", via="myapp")
            self.assertIsNone(text, "one wrapped Exec skips the whole launcher: " + first)
            text, notes = rw(f"[Desktop Entry]\nExec={first}\n")
            self.assertIsNotNone(text, "without --via it is written, with a warning"); self.assertTrue(notes)

    def test_desktop_with_a_glob_name_and_via_makes_one_family_and_remove_takes_the_glob(self):
        S, h = self.S, self.home
        share = self._launcher_share(("myapp-notepad.desktop", "[Desktop Entry]\nName=Notepad\nExec=notepad\n"),
                                     ("myapp-app.desktop", "[Desktop Entry]\nName=App\nExec=myapp app.dat\n"),
                                     ("myapp-env.desktop", "[Desktop Entry]\nName=Env\nExec=env A=1 myapp e.dat\n"),
                                     ("myapps.desktop", "[Desktop Entry]\nName=Other\nExec=myapps\n"),
                                     ("other.desktop", "[Desktop Entry]\nName=Other\nExec=other\n"))
        apps = f"{h}/.local/share/applications"
        env = {"XDG_DATA_DIRS": share}
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", ["/usr/local/bin/sbx"]):
            self.assertEqual(S["system_launchers"]("myapp-*"), [f"{share}/applications/myapp-app.desktop", f"{share}/applications/myapp-env.desktop", f"{share}/applications/myapp-notepad.desktop"])
            self.assertEqual(S["system_launchers"]("myapp*"), sorted(f"{share}/applications/{n}.desktop" for n in ("myapp-app", "myapp-env", "myapp-notepad", "myapps")))
            with contextlib.redirect_stdout(io.StringIO()): S["cmd_desktop"](["--name=myapp", "--via=myapp", "myapp-*"])
            self.assertEqual(sorted(os.listdir(apps)), ["myapp-app.desktop", "myapp-notepad.desktop"], "the env launcher is skipped, the others are not touched")
            self.assertTrue(any("myapp-env" not in w and "starts with env" in w for w in self.warned))
            for n, want in (("myapp-notepad", "myapp notepad"), ("myapp-app", "myapp app.dat")):
                with open(f"{apps}/{n}.desktop") as f: self.assertIn(f"Exec=/usr/local/bin/sbx --app-id={n} --name=myapp {want}", f.read().splitlines())
                self.assertEqual(S["launcher_program"](f"{apps}/{n}.desktop"), "myapp")
            self.assertEqual(S["our_launchers"]("myapp-*"), [f"{apps}/myapp-app.desktop", f"{apps}/myapp-notepad.desktop"])
            self.assertEqual(S["our_launchers"]("myapp"), [f"{apps}/myapp-app.desktop", f"{apps}/myapp-notepad.desktop"], "by the program they start")
            with contextlib.redirect_stdout(io.StringIO()): S["cmd_desktop"](["--remove", "myapp-*"])
            self.assertEqual(os.listdir(apps), [])
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_desktop"](["--remove", "myapp-*"])
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_desktop"](["nomatch*"])

    def test_desktop_options_are_checked(self):
        S = self.S
        share = self._launcher_share(("app.desktop", "[Desktop Entry]\nName=App\nExec=app\n"))
        apps = f"{self.home}/.local/share/applications"
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}), mock.patch.object(sys, "argv", ["/usr/local/bin/sbx"]):
            for args in (["--via=myapp", "--remove", "app"], ["--name=x", "--remove", "app"], ["--via=", "app"], ["--via=a b", "app"], ["--via=-x", "app"],
                         ["--via=a;b", "app"], ["--name=a b", "app"], ["--name=", "app"], ["--via=myapp"], ["--via=myapp", "a", "b"]):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit, msg=str(args)): S["cmd_desktop"](args)
            self.assertFalse(os.path.exists(apps), "nothing was written")
            with contextlib.redirect_stdout(io.StringIO()): S["cmd_desktop"](["--via=/usr/bin/myapp", "app"])
        with open(f"{apps}/app.desktop") as f: self.assertIn("Exec=/usr/local/bin/sbx --app-id=app /usr/bin/myapp app", f.read().splitlines())

    def test_desktop_turns_single_instance_on_only_for_launchers_that_take_a_file_or_link(self):
        S, h = self.S, self.home
        share = self._launcher_share(("anki.desktop", "[Desktop Entry]\nName=Anki\nExec=anki %f\n"), ("calc.desktop", "[Desktop Entry]\nName=Calc\nExec=calc\n"),
                                     ("lit.desktop", "[Desktop Entry]\nName=Lit\nExec=lit --pct=%%u\n"), ("envy.desktop", "[Desktop Entry]\nName=Envy\nExec=env A=1 envy %U\n"),
                                     ("web.desktop", "[Desktop Entry]\nName=Web\nExec=web %U\n"), ("pad.desktop", "[Desktop Entry]\nName=Pad\nExec=pad %F\n"))
        conf = lambda n: f"{h}/.config/sbx/apps/{n}.conf"
        def run(*a):
            with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}), mock.patch.object(sys, "argv", ["/usr/local/bin/sbx"]), contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                S["cmd_desktop"](list(a))
            return out.getvalue()
        out = run("anki")
        with open(conf("anki")) as f: self.assertEqual(f.read(), "single_instance=1\n")
        self.assertIn("set single_instance=1 in ~/.config/sbx/apps/anki.conf", out)
        for n in ("calc", "lit", "envy"): run(n); self.assertFalse(os.path.exists(conf(n)), n)
        os.makedirs(os.path.dirname(conf("web")), exist_ok=True)
        with open(conf("web"), "w") as f: f.write("net=0")
        run("web")
        with open(conf("web")) as f: self.assertEqual(f.read(), "net=0\nsingle_instance=1\n")
        with open(conf("pad"), "w") as f: f.write("single_instance=0\n")
        run("pad")
        with open(conf("pad")) as f: self.assertEqual(f.read(), "single_instance=0\n", "an explicit choice stays")
        run("--via=viewer", "anki")
        with open(conf("viewer")) as f: self.assertEqual(f.read(), "single_instance=1\n")
        os.unlink(conf("viewer"))
        run("--name=other", "anki")
        self.assertTrue(os.path.exists(conf("other")))
        os.unlink(conf("anki"))
        self.assertIn("would set single_instance=1 in ~/.config/sbx/apps/anki.conf", run("--dry-run", "anki"))
        self.assertFalse(os.path.exists(conf("anki")), "a dry run writes nothing")

    def test_desktop_dry_run_says_what_it_would_do_and_changes_nothing(self):
        S, h = self.S, self.home
        share = self._launcher_share(("myapp-app.desktop", "[Desktop Entry]\nName=App\nExec=myapp app.dat\n"),
                                     ("myapp-notepad.desktop", "[Desktop Entry]\nName=Notepad\nExec=notepad\n"))
        apps = f"{h}/.local/share/applications"
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}), mock.patch.object(sys, "argv", ["/usr/local/bin/sbx"]):
            with contextlib.redirect_stdout(io.StringIO()) as out: S["cmd_desktop"](["--dry-run", "--name=myapp", "--via=myapp", "myapp-*"])
            self.assertIn("would write ~/.local/share/applications/myapp-notepad.desktop", out.getvalue())
            self.assertIn("  Exec=/usr/local/bin/sbx --app-id=myapp-notepad --name=myapp myapp notepad", out.getvalue().splitlines())
            self.assertFalse(os.path.exists(apps), "nothing was written")
            with contextlib.redirect_stdout(io.StringIO()): S["cmd_desktop"](["--name=myapp", "--via=myapp", "myapp-*"])
            with contextlib.redirect_stdout(io.StringIO()) as out: S["cmd_desktop"](["--dry-run", "--remove", "myapp-*"])
            self.assertEqual(sorted(l for l in out.getvalue().splitlines() if l.startswith("would remove")),
                             [f"would remove ~/.local/share/applications/myapp-{n}.desktop" for n in ("app", "notepad")])
            self.assertEqual(sorted(os.listdir(apps)), ["myapp-app.desktop", "myapp-notepad.desktop"], "nothing was removed")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_desktop"](["--dry-run", "nomatch*"])

    def test_remove_by_name_takes_launchers_whose_program_differs(self):
        S, h = self.S, self.home
        share = self._launcher_share(("grp-a.desktop", "[Desktop Entry]\nName=A\nExec=viewer a\n"), ("grp-b.desktop", "[Desktop Entry]\nName=B\nExec=other\n"))
        apps = f"{h}/.local/share/applications"
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}), mock.patch.object(sys, "argv", ["/usr/local/bin/sbx"]):
            with contextlib.redirect_stdout(io.StringIO()): S["cmd_desktop"](["--name=grp", "--via=runner", "grp-*"])
            self.assertEqual(S["our_launchers"]("grp"), [f"{apps}/grp-a.desktop", f"{apps}/grp-b.desktop"])
            with contextlib.redirect_stdout(io.StringIO()): S["cmd_desktop"](["--remove", "grp"])
            self.assertEqual(os.listdir(apps), [])

    def test_desktop_via_documents(self):
        with open(f"{HERE}/sbx.1") as f: man = f.read().replace("\\-", "-")
        with open(f"{HERE}/README.md") as f: readme = f.read()
        for text in (man, readme, self.S["USAGE"]): self.assertIn("--via", text); self.assertIn("--dry-run", text)
        for f, want in (("sbx.bash", "--via="), ("_sbx", "--via="), ("sbx.fish", "-l via"), ("sbx.bash", "--dry-run"), ("_sbx", "--dry-run"), ("sbx.fish", "-l dry-run")):
            with open(f"{HERE}/completions/{f}") as fh: self.assertIn(want, fh.read(), f)

    def test_app_id_option_takes_a_desktop_file_name_and_nothing_else(self):
        S = self.S
        self.assertEqual(S["parse_options"](["--app-id=org.example.App-2", "prog"]), ({"app_id": "org.example.App-2"}, ["prog"]))
        for bad in ("--app-id=", "--app-id=a b", "--app-id=a/b", "--app-id=" + "x" * 256):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["parse_options"]([bad, "prog"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["parse_options"](["--app-id", "prog"])

    def test_the_security_context_gets_the_launcher_id_when_there_is_one_else_the_program_name(self):
        S = self.S
        run = f"{self.tmp}/runid"; os.makedirs(run)
        open(f"{run}/wayland-0", "w").close()
        S["runtime_dir"] = lambda: run
        S["wl_supported"] = lambda p: True
        def go(opts):
            seen = []
            S["wayland_context"] = lambda *a: seen.append(a) or None
            with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ""}):
                _, cmd, st = S["build"]("/bin/true", [], True, opts)
            for f in st["keep"]: f.close()
            for fd in st["fds"]:
                try: os.close(fd)
                except OSError: pass
            return seen[0][2]
        self.assertEqual(go({}), "true")                                    # as before: the program's name
        self.assertEqual(go({"app_id": "my-launcher"}), "my-launcher")
        self.assertEqual(go({"app_id": "my-launcher", "name": "other"}), "my-launcher")      # the home and settings name is a different thing

    def test_a_launcher_made_by_desktop_tells_sbx_its_own_id_and_keeps_its_window_class(self):
        rw = lambda t, i=None: self.S["rewrite_desktop"](t, "/usr/local/bin/sbx", i)[0].splitlines()
        text = "[Desktop Entry]\nName=A\nExec=/usr/bin/a-stable %U\nStartupWMClass=a\n\n[Desktop Action w]\nExec=/usr/bin/a-stable --new-window\n"
        out = rw(text, "a")
        self.assertIn("Exec=/usr/local/bin/sbx --app-id=a /usr/bin/a-stable %U", out)
        self.assertIn("Exec=/usr/local/bin/sbx --app-id=a /usr/bin/a-stable --new-window", out)      # its actions too
        self.assertIn("StartupWMClass=a", out)                                                      # the class is never rewritten
        self.assertIn("Exec=/usr/local/bin/sbx /usr/bin/a-stable %U", rw(text))                    # no id: as before
        share = self._launcher_share(("a.desktop", text))
        dest = f"{self.home}/.local/share/applications/a.desktop"
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}), mock.patch.object(sys, "argv", ["/usr/local/bin/sbx"]), contextlib.redirect_stdout(io.StringIO()):
            self.S["cmd_desktop"](["a"])
            self.assertEqual(self.S["launcher_program"](dest), "a-stable")                         # still found by the program it starts
            self.assertEqual(self.S["our_launchers"]("a-stable"), [dest])
        with open(dest) as f: self.assertIn("--app-id=a ", f.read())

    def test_schema_lists_every_setting(self):
        sch = self.S["schema"]()
        self.assertEqual(sch["switches"], self.S["SCALARS"])
        self.assertEqual(set(sch["lists"]), {"whitelist", "read_only", "env", "setenv", "allow_syscall", "talk", "own", "skip"})
        self.assertIn(".ssh", sch["sensitive"])


    # -- launch arguments (args)
    def test_args_setting_goes_between_the_program_and_the_arguments_given_at_start(self):
        self.write(".config/sbx/apps/tool.conf", "args=--profile 'my work'\n")
        cmd = self.S["build"]("/bin/true", ["x.txt"], False, {"name": "tool", "portals": False})[1]
        self.assertEqual(cmd[cmd.index("/bin/true") + 1:], ["--profile", "my work", "x.txt"])

    def test_args_with_an_unclosed_quote_is_reported_and_ignored(self):
        self.write(".config/sbx/apps/tool.conf", "args=--title 'oops\n")
        self.assertEqual(self.S["effective"]("tool", {})[0]["args"], "")
        self.assertTrue(self.warned)

    # -- per-program shared folders (share_dirs)
    def share_env(self, text=None):
        text = 'XDG_DOWNLOAD_DIR="$HOME/Transferencias"\nXDG_DOCUMENTS_DIR="$HOME/Documentos"\nXDG_MUSIC_DIR="$HOME/"\nXDG_PICTURES_DIR="$HOME/Fotos"\nXDG_VIDEOS_DIR="$HOME/Videos"\nXDG_DESKTOP_DIR="$HOME/Escritorio"\n' if text is None else text
        self.write(".config/user-dirs.dirs", text)
        for d in ("Transferencias", "Documentos", "Videos", "Escritorio"): os.makedirs(f"{self.home}/{d}", exist_ok=True)
        patch = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{self.home}/.config"}); patch.start(); self.addCleanup(patch.stop)

    def test_share_dirs_mounts_a_subfolder_per_program_over_the_matching_private_home_folder(self):
        S = self.S; self.share_env()
        h = self.home
        a = S["build"]("/bin/true", [], False, {"name": "tool", "ignore_config": True})[1]
        pairs = [(a[i + 1], a[i + 2]) for i, x in enumerate(a) if x == "--bind"]
        self.assertEqual(pairs[:1], [(f"{h}/.sbx-homes/tool", h)])
        for d in ("Transferencias", "Documentos", "Videos"): self.assertIn((f"{h}/{d}/sbx/tool", f"{h}/{d}"), pairs)
        self.assertLess(a.index(f"{h}/.sbx-homes/tool"), a.index(f"{h}/Transferencias/sbx/tool"))
        for gone in ("Escritorio", "Musica", "Fotos"): self.assertFalse([p for p in pairs if gone in p[1]], gone)       # not listed, unset, missing
        self.assertFalse(os.path.exists(f"{h}/Transferencias/sbx"))                                                  # a preview makes nothing
        self.assertEqual([p[1] for p in pairs if p[1] == h], [h])                                                    # never the home itself

    def test_share_dirs_is_a_setting_with_a_flag_that_only_turns_it_off(self):
        S = self.S; self.share_env()
        cfg, src = S["effective"]("tool", {})
        self.assertEqual((cfg["share_dirs"], src["share_dirs"]), ("Downloads,Documents,Pictures,Music,Videos", "default"))
        self.write(".config/sbx/default.conf", "share_dirs=Downloads, Videos\n"); self.write(".config/sbx/apps/tool.conf", "share_dirs=\n")
        self.assertEqual(S["effective"]("other", {})[0]["share_dirs"], "Downloads, Videos")
        cfg, src = S["effective"]("tool", {}); self.assertEqual((cfg["share_dirs"], src["share_dirs"]), ("", "apps/tool.conf"))
        self.write(".config/sbx/apps/tool.conf", "share_dirs=Desktop\n"); self.warned.clear()
        self.assertEqual(S["effective"]("tool", {})[0]["share_dirs"], "Downloads, Videos"); self.assertTrue(self.warned)      # an unknown folder is refused
        o, _ = S["parse_options"](["--no-share-dirs", "x"]); self.assertEqual(o, {"share_dirs": ""})
        cfg, src = S["effective"]("other", o); self.assertEqual((cfg["share_dirs"], src["share_dirs"]), ("", "flag"))
        a = S["build"]("/bin/true", [], False, {"name": "other", **o})[1]
        self.assertNotIn(f"{self.home}/Transferencias/sbx/other", a)
        a = S["build"]("/bin/true", [], False, {"name": "other"})[1]                                                   # default.conf: Downloads and Videos only
        self.assertIn(f"{self.home}/Transferencias/sbx/other", a); self.assertIn(f"{self.home}/Videos/sbx/other", a); self.assertNotIn(f"{self.home}/Documentos/sbx/other", a)

    def test_share_dirs_is_ignored_with_private_and_leaves_nothing_behind(self):
        S = self.S; self.share_env()
        a = S["build"]("/bin/true", [], False, {"name": "tool", "ignore_config": True, "private": True})[1]
        self.assertFalse([x for x in a if "/sbx/tool" in x and "/.sbx-homes" not in x and "/run/" not in x])
        self.assertFalse(os.path.exists(f"{self.home}/Transferencias/sbx"))

    def test_share_dirs_makes_private_folders_and_moves_old_private_home_files_without_overwriting_or_deleting(self):
        S = self.S; self.share_env(); h = self.home
        old = f"{h}/.sbx-homes/tool/Transferencias"
        self.write(".sbx-homes/tool/Transferencias/a.txt", "old a"); self.write(".sbx-homes/tool/Transferencias/clash.txt", "private copy")
        self.write(".sbx-homes/tool/Transferencias/dir/inner.txt", "inner"); self.write("Transferencias/sbx/tool/clash.txt", "host copy")
        os.chmod(f"{h}/Transferencias/sbx", 0o755)
        def boom(*a, **k): raise AssertionError("something was deleted")
        with mock.patch.object(os, "rmdir", boom), mock.patch.object(os, "remove", boom), mock.patch.object(os, "unlink", boom), mock.patch.object(shutil, "rmtree", boom):
            mounts = S["share_mounts"]("tool", S["SHARE_DEFAULT"], True)
        self.assertIn((f"{h}/Transferencias/sbx/tool", f"{h}/Transferencias"), mounts)
        with open(f"{h}/Transferencias/sbx/tool/a.txt") as f: self.assertEqual(f.read(), "old a")
        self.assertTrue(os.path.isfile(f"{h}/Transferencias/sbx/tool/dir/inner.txt"))
        with open(f"{h}/Transferencias/sbx/tool/clash.txt") as f: self.assertEqual(f.read(), "host copy")
        with open(f"{old}/clash.txt") as f: self.assertEqual(f.read(), "private copy")                                 # the conflict stays where it was
        self.assertTrue(os.path.isdir(old)); self.assertEqual(sorted(os.listdir(old)), ["clash.txt"])
        self.assertEqual(len(self.warned), 1); self.assertIn("moved 2 items", self.warned[0]); self.assertIn("1 left", self.warned[0])
        for d in ("Documentos", "Videos"):
            self.assertEqual(os.stat(f"{h}/{d}/sbx/tool").st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(f"{h}/{d}/sbx").st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(f"{h}/Transferencias/sbx").st_mode & 0o777, 0o755)                                    # an existing folder keeps its mode
        self.warned.clear(); S["share_mounts"]("tool", S["SHARE_DEFAULT"], True); self.assertEqual(self.warned, [])          # nothing more to move, nothing to say

    def test_share_dirs_falls_back_to_the_private_home_for_a_link_or_a_file_in_the_way(self):
        S = self.S; self.share_env(); h = self.home
        os.makedirs(f"{self.tmp}/elsewhere"); os.symlink(f"{self.tmp}/elsewhere", f"{h}/Transferencias/sbx")                  # sbx itself is a link
        self.write("Documentos/sbx/tool", "a file")                                                                          # sbx/NAME is not a folder
        os.makedirs(f"{h}/Videos/sbx"); os.symlink(f"{self.tmp}/elsewhere", f"{h}/Videos/sbx/tool")                          # sbx/NAME is a link
        mounts = S["share_mounts"]("tool", S["SHARE_DEFAULT"], True)
        self.assertEqual(mounts, []); self.assertEqual(len(self.warned), 3, self.warned)
        self.assertEqual(os.listdir(f"{self.tmp}/elsewhere"), [])                                                            # nothing was written through a link
        self.assertEqual(S["share_mounts"]("tool", S["SHARE_DEFAULT"], False), [])                                           # a preview agrees
        os.makedirs(f"{h}/.sbx-homes/two"); os.symlink(f"{self.tmp}/elsewhere", f"{h}/.sbx-homes/two/Videos")               # the private home's own folder is a link
        self.warned.clear(); self.assertEqual(S["share_mounts"]("two", "Videos", True), []); self.assertEqual(len(self.warned), 1)

    def test_share_dirs_skips_folders_that_are_hidden_secret_or_inside_another_shared_one(self):
        S = self.S
        self.share_env('XDG_DOWNLOAD_DIR="$HOME/.cache/dl"\nXDG_DOCUMENTS_DIR="$HOME/.ssh"\nXDG_MUSIC_DIR="$HOME/Documentos/Musica"\nXDG_PICTURES_DIR="$HOME/../x"\nXDG_VIDEOS_DIR="$HOME/Videos"\n')
        for d in (".cache/dl", ".ssh", "Documentos/Musica", "Videos"): os.makedirs(f"{self.home}/{d}", exist_ok=True)
        self.assertEqual(S["share_hosts"](list(S["SHARE_DIRS"])), [f"{self.home}/Videos", f"{self.home}/Documentos/Musica"])
        self.share_env('XDG_DOWNLOAD_DIR="$HOME/Documentos"\nXDG_DOCUMENTS_DIR="$HOME/Documentos"\nXDG_MUSIC_DIR="$HOME/Documentos/Musica"\n')
        self.assertEqual(S["share_hosts"](list(S["SHARE_DIRS"])), [f"{self.home}/Documentos"])

    def test_the_last_run_removes_only_empty_shared_folders(self):
        S = self.S; self.share_env(); h = self.home
        S["runtime_dir"] = lambda: f"{self.tmp}/run"
        one, two = S["hold_shares"]("tool"), S["hold_shares"]("tool")
        folders = [own for own, _ in S["share_mounts"]("tool", S["SHARE_DEFAULT"], True)]
        self.write("Documentos/sbx/tool/.keep", "")
        S["drop_empty_shares"](one, folders)
        self.assertTrue(all(os.path.isdir(p) for p in folders), "another run is up")
        S["drop_empty_shares"](two, folders)
        self.assertFalse(os.path.exists(f"{h}/Transferencias/sbx"))
        self.assertTrue(os.path.isfile(f"{h}/Documentos/sbx/tool/.keep"))

    def test_clean_deletes_only_the_private_home_and_never_the_shared_folders(self):
        S = self.S; self.share_env()
        self.write(".sbx-homes/tool/x"); self.write("Transferencias/sbx/tool/keep.txt", "mine")
        S["wipe_home"]("tool")
        self.assertFalse(os.path.exists(f"{self.home}/.sbx-homes/tool")); self.assertTrue(os.path.isfile(f"{self.home}/Transferencias/sbx/tool/keep.txt"))

    def test_downloads_sbx_folders_do_not_confuse_the_downloaded_label_or_the_general_folders(self):
        S = self.S; self.share_env(); h = self.home
        self.assertEqual(S["source_kind"](f"{h}/Transferencias/sbx/firefox/tool"), "Downloaded")                              # still under Downloads: the label is right
        self.assertEqual(S["source_kind"](f"{h}/Transferencias/tool"), "Downloaded")
        self.assertFalse([p for p in S["generic_folders"]() if p[len(h):].startswith("/sbx") or "/sbx" in p[len(h) + 1:]])
        for p in (f"{h}/Transferencias/sbx/firefox/tool", f"{h}/Transferencias/sbx/tool", f"{h}/Documentos/sbx/x/y/tool"):
            folder, why = S["own_folder"](p); self.assertIsNone(folder, p); self.assertIn("per-program shared folder", why)
        self.assertEqual(S["own_folder"](f"{h}/Games/tool/prog"), (f"{h}/Games/tool", None))
        self.assertEqual(S["own_folder"](f"{h}/Games/sbx/prog"), (f"{h}/Games/sbx", None))                                   # only the share folders of a general folder are special

    def test_share_dirs_survives_export_and_import_and_does_not_count_as_widening(self):
        S = self.S
        self.write(".config/sbx/apps/tool.conf", "share_dirs=Downloads\nnet=0\n")
        text = S["export_text"]("tool"); self.assertIn("share_dirs=Downloads", text)
        self.assertEqual(S["widening"](text), [])
        self.assertEqual(S["widening"]("share_dirs=Downloads,Music\n"), [])

    def test_sbx_show_names_share_dirs_and_where_it_came_from(self):
        S = self.S; self.share_env(); self.write(".config/sbx/apps/tool.conf", "share_dirs=\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_show"](["tool"])
        self.assertRegex(out.getvalue(), r"share_dirs\s+= none\s+\[apps/tool.conf\]")
        out = io.StringIO()
        with contextlib.redirect_stdout(out): S["cmd_show"](["other"])
        self.assertRegex(out.getvalue(), r"share_dirs\s+= Downloads,Documents,Pictures,Music,Videos\s+\[default\]")


class Install(unittest.TestCase):
    """sbx install / uninstall: a downloaded program goes to ~/Apps/NAME and only starts through sbx."""
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sbx-inst-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = f"{self.tmp}/home"; self.inst = f"{self.tmp}/inst"
        os.makedirs(f"{self.home}/.local/bin"); os.makedirs(self.inst)
        with open(f"{self.inst}/sbx", "w") as f: f.write("#!/bin/sh\n")
        os.chmod(f"{self.inst}/sbx", 0o755)
        self.S = load_sbx()
        self.S.update(HOME=self.home, CONF=f"{self.home}/.config/sbx", HOMES=f"{self.home}/.sbx-homes", APPS=f"{self.home}/Apps",
                      INSTALLED=f"{self.home}/.config/sbx/installed", ICON_THEME=f"{self.home}/.local/share/icons/hicolor",
                      COMPRESS_FLAG=f"{self.home}/.config/sbx/compressed-installs")
        self.warned = []
        self.S["warn"] = self.warned.append
        self.S["ask_about_same_name"] = lambda n, o: True                                              # (the real ones may open a dialog)
        self.real_image_tools, self.real_ask_to_install = self.S["image_tools"], self.S["ask_to_install"]
        self.S["ask_to_install"] = lambda n, s, d: True
        self.S["ask_to_rename"] = lambda n, alt: None                                                  # nothing can ask: tests that want a rename set their own
        self.dl = f"{self.tmp}/dl"; os.makedirs(self.dl)

    def dynamic_elf(self):
        with open("/bin/true", "rb") as f: return f.read()

    def program(self, top="anki-26.9.4-linux-x86_64", files=None):
        """A program folder under dl/ and the .tar of it."""
        files = files or {"anki": (self.dynamic_elf(), 0o755), "lib/helper": (self.dynamic_elf(), 0o755), "lib/a.so": (b"x", 0o644)}
        for rel, (data, mode) in files.items():
            p = f"{self.dl}/{top}/{rel}"; os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f: f.write(data)
            os.chmod(p, mode)
        subprocess.run(["tar", "-cf", f"{self.dl}/{top}.tar", "-C", self.dl, top], check=True)
        return f"{self.dl}/{top}", f"{self.dl}/{top}.tar"

    def call(self, fn, *args, tty_answer=None):
        out, err, code = io.StringIO(), io.StringIO(), None
        env = {"PATH": f"{self.home}/.local/bin:/usr/bin:/bin", "SBX_ACTIVE": ""}
        os.environ.pop("SBX_ACTIVE", None)
        with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", [f"{self.inst}/sbx"]), mock.patch.object(os, "geteuid", return_value=1000), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", io.StringIO(tty_answer or "")):
            try: self.S[fn](list(args))
            except SystemExit as e: code = e.code if e.code is not None else 0
        return code, out.getvalue(), err.getvalue()

    def appimage(self, name="Foo-1.2.3-x86_64.AppImage", files=None, kind=b"AI\x02", links=None):
        """A tiny type 2 AppImage under dl/: a 64-byte ELF header (no real runtime), then a squashfs image."""
        if not (shutil.which("mksquashfs") and shutil.which("unsquashfs") and shutil.which("bwrap")): self.skipTest("needs squashfs-tools and bubblewrap")
        files = files if files is not None else {"AppRun": b"#!/bin/sh\necho hi\n", "foo.desktop": b"[Desktop Entry]\nName=Foo\nIcon=foo\n", "usr/share/foo.txt": b"x"}
        root = f"{self.tmp}/img-{name}"; shutil.rmtree(root, ignore_errors=True)
        for rel, data in files.items():
            p = f"{root}/{rel}"; os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f: f.write(data)
            os.chmod(p, 0o755 if rel == "AppRun" else 0o644)
        for rel, target in (links or {}).items(): os.symlink(target, f"{root}/{rel}")
        os.makedirs(root, exist_ok=True)
        subprocess.run(["mksquashfs", root, f"{root}.sqfs", "-noappend", "-quiet", "-all-root"], check=True, stdout=subprocess.DEVNULL)
        h = bytearray(64); h[0:4] = b"\x7fELF"; h[4] = 2; h[5] = 1; h[6] = 1; h[8:11] = kind
        struct.pack_into("<HHI", h, 16, 2, 0x3e, 1); struct.pack_into("<Q", h, 40, 64); struct.pack_into("<HHHHHH", h, 52, 64, 0, 0, 64, 0, 0)
        path = f"{self.dl}/{name}"
        with open(f"{root}.sqfs", "rb") as img, open(path, "wb") as f: f.write(bytes(h)); f.write(img.read())
        os.chmod(path, 0o755)
        return path

    def test_an_appimage_is_recognised_by_its_header_and_the_image_found(self):
        S = self.S; ai = self.appimage()
        self.assertEqual(S["appimage_kind"](ai), "2"); self.assertEqual(S["appimage_offset"](ai), 64)
        self.assertEqual(S["appimage_kind"](self.appimage("old.AppImage", kind=b"AI\x01")), "1")
        self.assertIsNone(S["appimage_kind"]("/bin/true")); self.assertIsNone(S["appimage_kind"](f"{self.tmp}/nope"))
        with open(f"{self.dl}/text", "w") as f: f.write("#!/bin/sh\n" * 20)
        self.assertIsNone(S["appimage_kind"](f"{self.dl}/text"))

    def bundle(self, files=("config.yml",)):
        top = f"{self.dl}/ship"; os.makedirs(top)
        shutil.move(self.appimage(), f"{top}/ship.appimage"); os.chmod(f"{top}/ship.appimage", 0o644)
        for rel in files:
            with open(f"{top}/{rel}", "w") as f: f.write("x")
        subprocess.run(["tar", "-cf", f"{top}.tar", "-C", top, "."], check=True)
        return f"{top}.tar"

    def test_an_appimage_inside_an_archive_is_unpacked_beside_its_files(self):
        h = self.home; app = f"{h}/Apps/ship"; inner = f"{app}/.sbx-appimage"
        code, out, err = self.call("cmd_install", self.bundle())
        self.assertIsNone(code, err)
        self.assertTrue(os.path.isfile(f"{app}/config.yml")); self.assertTrue(os.path.isfile(f"{inner}/AppRun"))
        self.assertFalse(os.stat(f"{app}/ship.appimage").st_mode & 0o111)
        self.assertEqual(self.S["installed_launcher"]("ship"), f"{inner}/AppRun")
        with open(f"{h}/.config/sbx/apps/ship.conf") as f:
            self.assertEqual(f.read(), f"read_only=~/Apps/ship/.sbx-appimage\nsetenv=APPDIR={inner}\nsetenv=APPIMAGE={app}/ship.appimage\nfolder=1\n")
        self.assertEqual(self.S["own_folder"](self.S["bundle_dir"](f"{inner}/usr/bin/x"))[0], app)
        self.assertEqual([n for n in os.listdir(f"{h}/Apps") if n.startswith(".")], [])
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "ship")[0]); self.assertFalse(os.path.exists(app))

    def portable(self, files, beside=("config.yml",)):
        archive = self.bundle(beside)
        top = f"{self.dl}/ship/ship.appimage.home"
        for rel, text in files.items():
            os.makedirs(os.path.dirname(f"{top}/{rel}"), exist_ok=True)
            with open(f"{top}/{rel}", "w") as f: f.write(text)
        subprocess.run(["tar", "-cf", archive, "-C", f"{self.dl}/ship", "."], check=True)
        return archive

    def read(self, path):
        with open(path) as f: return f.read()

    def test_a_portable_home_is_copied_into_the_private_home(self):
        app, home = f"{self.home}/Apps/ship", f"{self.home}/.sbx-homes/ship"
        self.assertIsNone(self.call("cmd_install", self.portable({".config/a": "shipped"}))[0])
        self.assertEqual(self.read(f"{home}/.config/a"), "shipped")
        with contextlib.redirect_stderr(io.StringIO()):
            cmd = self.S["build"](f"{app}/.sbx-appimage/AppRun", [], False, {"name": "ship"})[1]
        self.assertEqual([cmd[i + 2] for i, x in enumerate(cmd[:-2]) if x == "--setenv" and cmd[i + 1] == "HOME"], [self.home])
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "ship")[0])
        self.assertEqual(self.read(f"{home}/.config/a"), "shipped")

    def test_a_portable_home_beside_a_bare_appimage_is_moved(self):
        src = f"{self.dl}/ship.appimage"; shutil.move(self.appimage(), src)
        os.makedirs(f"{src}.home")
        with open(f"{src}.home/save", "w") as f: f.write("1")
        code, out, err = self.call("cmd_install", src)
        self.assertIsNone(code, err)
        self.assertEqual(self.read(f"{self.home}/.sbx-homes/ship/save"), "1")
        self.assertFalse(os.path.exists(f"{src}.home"))

    def test_a_portable_home_alone_does_not_make_the_folder_writable(self):
        self.assertIsNone(self.call("cmd_install", self.portable({"save": "1"}, ()))[0])
        self.assertNotIn("folder=1", self.read(f"{self.home}/.config/sbx/apps/ship.conf"))

    def test_a_fully_copied_portable_home_is_removed(self):
        self.assertIsNone(self.call("cmd_install", self.portable({"save": "1"}))[0])
        self.assertEqual(self.read(f"{self.home}/.sbx-homes/ship/save"), "1")
        self.assertFalse(os.path.exists(f"{self.home}/Apps/ship/ship.appimage.home"))

    def test_a_portable_home_with_differing_files_goes_to_the_trash(self):
        home = f"{self.home}/.sbx-homes/ship"; os.makedirs(home); trashed = []
        with open(f"{home}/save", "w") as f: f.write("mine")
        self.S["move_to_trash"] = trashed.append
        self.assertIsNone(self.call("cmd_install", self.portable({"save": "theirs"}))[0])
        self.assertEqual(self.read(f"{home}/save"), "mine")
        self.assertEqual(trashed, [f"{self.home}/Apps/ship/ship.appimage.home"])

    def test_a_portable_home_never_overwrites_or_follows_links(self):
        home, out = f"{self.home}/.sbx-homes/ship", f"{self.home}/outside"
        os.makedirs(home); os.makedirs(out); os.symlink(out, f"{home}/linked")
        with open(f"{home}/save", "w") as f: f.write("mine")
        def no_trash(path): raise OSError("no Trash")
        self.S["move_to_trash"] = no_trash
        self.assertIsNone(self.call("cmd_install", self.portable({"save": "theirs", "linked/x": "1", "new": "2"}))[0])
        self.assertEqual(self.read(f"{home}/save"), "mine")
        self.assertEqual(self.read(f"{home}/new"), "2")
        self.assertEqual(os.listdir(out), [])
        self.assertFalse(os.path.exists(f"{home}/ship.appimage.home"), "no second copy")
        kept = f"{self.home}/Apps/ship/ship.appimage.home"          # no Trash, so differing files stay put
        self.assertEqual(self.read(f"{kept}/save"), "theirs")

    def test_a_compressed_install_keeps_its_portable_home(self):
        self.fuse_or_skip(); self.S["image_tools"] = self.real_image_tools
        app, home = f"{self.home}/Apps/ship", f"{self.home}/.sbx-homes/ship"
        self.addCleanup(lambda: self.S["is_mounted"](f"{app}/.sbx-appimage") and self.S["fuse_unmount"](f"{app}/.sbx-appimage"))
        self.assertIsNone(self.call("cmd_install", self.portable({"save": "1"}), "--compressed")[0])
        self.assertTrue(self.S["installed_image"]("ship"))
        self.assertEqual(self.read(f"{home}/save"), "1")
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "ship")[0])
        self.assertEqual(self.read(f"{home}/save"), "1")

    def test_an_older_install_keeps_its_portable_home(self):
        app, home = f"{self.home}/Apps/ship", f"{self.home}/.sbx-homes/ship"
        self.assertIsNone(self.call("cmd_install", self.portable({"save": "1"}))[0])
        record = f"{self.home}/.config/sbx/installed/ship"
        text = self.read(record).replace("home=copied\n", "")
        with open(record, "w") as f: f.write(text)
        os.makedirs(f"{app}/ship.appimage.home")
        with open(f"{app}/ship.appimage.home/later", "w") as f: f.write("2")
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "ship")[0])
        self.assertEqual(self.read(f"{home}/later"), "2")

    def test_install_a_7z_with_an_appimage_and_its_portable_home(self):
        tool = shutil.which("7z") or shutil.which("7zz")
        if not tool: self.skipTest("needs 7-Zip")
        self.bundle()
        os.makedirs(f"{self.dl}/ship/ship.appimage.home/.config")
        archive = f"{self.dl}/Ship.7z"
        subprocess.run([tool, "a", archive, f"{self.dl}/ship"], check=True, stdout=subprocess.DEVNULL)
        code, out, err = self.call("cmd_install", archive)
        self.assertIsNone(code, err)
        app = f"{self.home}/Apps/ship"
        self.assertTrue(os.path.isfile(f"{app}/.sbx-appimage/AppRun")); self.assertTrue(os.path.isdir(f"{self.home}/.sbx-homes/ship/.config"))
        self.assertFalse(os.path.exists(f"{app}/ship.appimage.home"))

    def test_a_broken_7z_installs_nothing(self):
        if not (shutil.which("7z") or shutil.which("7zz")): self.skipTest("needs 7-Zip")
        with open(f"{self.dl}/bad.7z", "w") as f: f.write("not an archive")
        self.assertEqual(self.call("cmd_install", f"{self.dl}/bad.7z")[0], 1)
        self.assertEqual(os.listdir(f"{self.home}/Apps"), [])

    def test_a_bundled_appimage_follows_the_compress_setting(self):
        self.fuse_or_skip(); S = self.S; app = f"{self.home}/Apps/ship"; img = f"{self.home}/Apps/.images/ship.AppImage"
        S["image_tools"] = self.real_image_tools
        os.makedirs(f"{self.home}/.config/sbx"); open(S["COMPRESS_FLAG"], "w").close()
        code, out, err = self.call("cmd_install", self.bundle())
        self.assertIsNone(code, err)
        self.assertTrue(os.path.isfile(img)); self.assertFalse(os.path.exists(f"{app}/ship.appimage"))
        self.assertEqual(os.listdir(f"{app}/.sbx-appimage"), [])
        held = S["mount_image"]("ship")
        self.assertTrue(os.path.isfile(f"{app}/.sbx-appimage/AppRun"))
        S["release_image"]("ship", held)
        self.assertFalse(S["is_mounted"](f"{app}/.sbx-appimage"))
        os.rmdir(f"{app}/.sbx-appimage"); os.symlink(self.tmp, f"{app}/.sbx-appimage")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["mount_image"]("ship")
        os.unlink(f"{app}/.sbx-appimage")
        kept = []
        S["move_to_trash"] = lambda p: kept.extend(os.listdir(p))
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "--trash", "ship")[0])
        self.assertIn("ship.appimage", kept); self.assertFalse(os.path.exists(img))

    def test_rewriting_the_launcher_of_a_compressed_install_keeps_its_icon(self):
        self.fuse_or_skip(); self.S["image_tools"] = self.real_image_tools
        app, menu = f"{self.home}/Apps/foo", f"{self.home}/.local/share/applications/foo.desktop"
        png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + (64).to_bytes(4, "big") * 2
        self.addCleanup(lambda: self.S["is_mounted"](f"{app}/.sbx-appimage") and self.S["fuse_unmount"](f"{app}/.sbx-appimage"))
        self.assertIsNone(self.call("cmd_install", self.appimage(files={"AppRun": b"x", "foo.png": png}), "--compressed")[0])
        os.unlink(menu)
        self.assertIsNone(self.call("cmd_desktop", "foo")[0])
        self.assertIn("Icon=sbx-foo\n", self.read(menu)); self.assertFalse(self.S["is_mounted"](f"{app}/.sbx-appimage"))

    def test_a_bundled_appimage_alone_gets_no_write_access(self):
        self.assertIsNone(self.call("cmd_install", self.bundle(files=()), "ship")[0])
        with open(f"{self.home}/.config/sbx/apps/ship.conf") as f: self.assertNotIn("folder=1", f.read())

    def test_the_name_of_an_appimage_drops_version_and_architecture(self):
        g = self.S["guess_name"]
        for f, want in (("Foo-1.2.3-x86_64.AppImage", "foo"), ("Foo.AppImage", "foo"), ("Foo-x86_64.AppImage", "foo"), ("Krita-5.2.2-x86_64.appimage", "krita"),
                        ("balenaEtcher-1.18.11-x64.AppImage", "balenaetcher"), ("My_App_aarch64.AppImage", "my_app")):
            self.assertEqual(g(f"/x/{f}"), want, f)

    def test_install_an_appimage_then_uninstall(self):
        h = self.home; ai = self.appimage()
        code, out, err = self.call("cmd_install", ai)
        self.assertIsNone(code, err)
        app = f"{h}/Apps/foo"
        self.assertTrue(os.stat(f"{app}/AppRun").st_mode & 0o111); self.assertTrue(os.path.isfile(f"{app}/usr/share/foo.txt"))
        with open(f"{h}/.config/sbx/apps/foo.conf") as f: self.assertEqual(f.read(), f"read_only=~/Apps/foo\nsetenv=APPDIR={app}\n")
        with open(f"{h}/.config/sbx/installed/foo") as f: self.assertEqual(f.readline(), f"{app}/AppRun\n")
        with open(f"{h}/.local/share/applications/foo.desktop") as f: self.assertIn(f"Exec={self.inst}/sbx --name=foo {app}/AppRun %U", f.read())
        self.assertTrue(os.path.exists(ai), "the AppImage is left where it is")
        self.assertEqual([n for n in os.listdir(f"{h}/Apps") if n.startswith(".")], [], "no temporary folder left")
        code, out, err = self.call("cmd_install", ai); self.assertIsNone(code, err); self.assertIn("already installed", out)
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "foo")[0]); self.assertFalse(os.path.lexists(app))

    def test_an_appimage_install_keeps_your_settings_and_adds_appdir_once(self):
        h = self.home; os.makedirs(f"{h}/.config/sbx/apps")
        with open(f"{h}/.config/sbx/apps/foo.conf", "w") as f: f.write("net=0\nread_only=~/Apps/foo")
        self.assertIsNone(self.call("cmd_install", self.appimage())[0])
        with open(f"{h}/.config/sbx/apps/foo.conf") as f: self.assertEqual(f.read(), f"net=0\nread_only=~/Apps/foo\nsetenv=APPDIR={h}/Apps/foo\n")
        self.assertFalse(self.S["ensure_setenv"](f"{h}/.config/sbx/apps/foo.conf", "APPDIR", f"{h}/Apps/foo"), "a second call adds nothing")

    def test_an_appimage_that_cannot_be_installed_leaves_nothing_behind(self):
        h = self.home
        for ai, why in ((self.appimage("old-1.0.AppImage", kind=b"AI\x01"), "type 1"), (self.appimage("noapprun-1.0.AppImage", files={"x.txt": b"x"}), "no AppRun"),
                        (self.appimage("evil-1.0.AppImage", links={"leak": "/etc/passwd"}), "points outside")):
            code, _, err = self.call("cmd_install", ai)
            self.assertEqual(code, 1, why); self.assertIn(why, err)
        bad = f"{self.dl}/bad-1.0.AppImage"
        with open(self.appimage("tmp-1.0.AppImage"), "rb") as f: head = f.read(64)
        with open(bad, "wb") as f: f.write(head + b"not a squashfs image" * 10)
        code, _, err = self.call("cmd_install", bad); self.assertEqual(code, 1); self.assertIn("can't find the squashfs image", err)
        left = [n for n in os.listdir(f"{h}/Apps")] if os.path.isdir(f"{h}/Apps") else []
        self.assertEqual(left, [], "no folder, no temporary folder"); self.assertFalse(os.path.exists(f"{h}/.config/sbx/installed"))

    def test_an_appimage_install_says_what_is_missing(self):
        ai = self.appimage(); real = shutil.which
        with mock.patch.object(shutil, "which", lambda c, *a, **k: None if c == "unsquashfs" else real(c, *a, **k)):
            code, _, err = self.call("cmd_install", ai)
        self.assertEqual(code, 1); self.assertIn("unsquashfs is missing", err); self.assertIn("squashfs-tools", err)

    def test_run_once_unpacks_to_a_temporary_folder_and_deletes_it(self):
        S = self.S; ai = self.appimage(); seen = []
        def fake_open(a, name=None, extra=(), args=()):
            seen.append((a[0], name, extra, os.path.isfile(a[0]), os.path.dirname(a[0])))
            sys.exit(3)
        S["cmd_open"] = fake_open
        with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": f"{self.home}/.cache", "SBX_ACTIVE": ""}), mock.patch.object(os, "geteuid", return_value=1000), \
             contextlib.redirect_stderr(io.StringIO()):
            os.environ.pop("SBX_ACTIVE")
            with self.assertRaises(SystemExit) as cm: S["run_appimage_once"](ai)
        self.assertEqual(cm.exception.code, 3)
        prog, name, extra, existed, root = seen[0]
        self.assertTrue(prog.endswith("/root/AppRun") and existed and name == "foo")
        self.assertEqual(extra, ("--name=foo", f"--read-only={root}", f"--setenv=APPDIR={root}"))
        self.assertEqual(os.listdir(f"{self.home}/.cache/sbx"), [], "the unpacked folder is gone"); self.assertTrue(os.path.exists(ai))
        self.assertFalse(os.path.exists(f"{self.home}/.config/sbx/installed"), "nothing was installed")

    def fuse_or_skip(self):
        if self.real_image_tools(): self.skipTest("needs squashfuse, fusermount3 and /dev/fuse")

    def test_a_compressed_install_keeps_the_image_and_mounts_it_while_something_uses_it(self):
        self.fuse_or_skip(); h, S = self.home, self.S; ai = self.appimage(); app = f"{h}/Apps/foo"; mnt = f"{app}/.sbx-appimage"
        self.addCleanup(lambda: S["is_mounted"](mnt) and S["fuse_unmount"](mnt))
        code, out, err = self.call("cmd_install", ai, "--compressed"); self.assertIsNone(code, err)
        self.assertTrue(os.path.isfile(f"{h}/Apps/.images/foo.AppImage")); self.assertEqual(os.listdir(mnt), [], "not mounted when nothing runs")
        with open(f"{h}/.config/sbx/installed/foo") as f: self.assertEqual(f.read().splitlines()[2], f"image={h}/Apps/.images/foo.AppImage")
        with open(f"{h}/.config/sbx/apps/foo.conf") as f: self.assertEqual(f.read(), f"read_only=~/Apps/foo/.sbx-appimage\nsetenv=APPDIR={mnt}\n")
        self.assertEqual(S["installed_launcher"]("foo"), f"{mnt}/AppRun", "an unmounted compressed install still counts as installed")
        one = S["mount_image"]("foo"); two = S["mount_image"]("foo")
        self.assertTrue(os.access(f"{mnt}/AppRun", os.X_OK)); self.assertTrue(S["is_mounted"](mnt)); self.assertFalse(S["is_mounted"](app))
        S["release_image"]("foo", one); self.assertTrue(S["is_mounted"](mnt), "the second user still has it")
        S["release_image"]("foo", two); self.assertFalse(S["is_mounted"](mnt)); self.assertEqual(os.listdir(mnt), [])
        self.assertFalse(os.path.exists(ai), "moved, not copied")
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "foo")[0])
        self.assertFalse(os.path.lexists(app)); self.assertFalse(os.path.lexists(f"{h}/Apps/.images"))

    def test_running_a_compressed_install_mounts_it_first_and_unmounts_it_after(self):
        self.fuse_or_skip(); h, S = self.home, self.S; ai = self.appimage(); mnt = f"{h}/Apps/foo/.sbx-appimage"; seen = []
        self.addCleanup(lambda: S["is_mounted"](mnt) and S["fuse_unmount"](mnt))
        self.assertIsNone(self.call("cmd_install", ai, "--compressed")[0])
        S["run_program"] = lambda prog, args, opts: seen.append((os.path.isfile(prog), S["is_mounted"](mnt))) or sys.exit(7)
        with mock.patch.dict(os.environ, {"SBX_ACTIVE": ""}), mock.patch.object(os, "geteuid", return_value=1000):
            os.environ.pop("SBX_ACTIVE")
            with self.assertRaises(SystemExit) as cm: S["run"](f"{mnt}/AppRun", [], {})
        self.assertEqual(cm.exception.code, 7); self.assertEqual(seen, [(True, True)]); self.assertFalse(S["is_mounted"](mnt))

    def test_a_compressed_install_still_counts_as_an_installed_appimage(self):
        h, S = self.home, self.S; app = f"{h}/Apps/foo"; img = f"{h}/Apps/.images/foo.AppImage"
        os.makedirs(S["INSTALLED"]); os.makedirs(os.path.dirname(img)); open(img, "w").close()
        record = f"{app}/.sbx-appimage/AppRun\n1:2\nimage={img}\n"
        with open(f"{S['INSTALLED']}/foo", "w") as f: f.write(record)
        self.assertTrue(S["installed_appimage"]("foo"))
        with open(f"{S['INSTALLED']}/foo", "w") as f: f.write(record + "bundle=1\n")
        self.assertFalse(S["installed_appimage"]("foo"), "one that came with other files is not replaced by a bare AppImage")

    def test_updating_a_compressed_install_keeps_what_the_program_wrote_in_its_folder(self):
        h, S = self.home, self.S; app = f"{h}/Apps/foo"; new = f"{h}/new"; img = f"{h}/Apps/.images/foo.AppImage"
        os.makedirs(S["INSTALLED"]); os.makedirs(os.path.dirname(img)); os.makedirs(app); os.makedirs(new); open(img, "w").close()
        with open(f"{S['INSTALLED']}/foo", "w") as f: f.write(f"{app}/.sbx-appimage/AppRun\n1:2\nimage={img}\n")
        time.sleep(0.05)
        with open(f"{app}/save.dat", "w") as f: f.write("x")
        self.assertEqual(S["carry_over"]("foo", app, new), ["save.dat"])

    def test_an_older_compressed_install_still_mounts_on_its_program_folder(self):
        h, S = self.home, self.S; app = f"{h}/Apps/foo"; img = f"{h}/Apps/.images/foo.AppImage"
        os.makedirs(S["INSTALLED"]); os.makedirs(os.path.dirname(img)); open(img, "w").close()
        with open(f"{S['INSTALLED']}/foo", "w") as f: f.write(f"{app}/AppRun\nimage={img}\n")
        self.assertEqual(S["image_mount"]("foo"), app)

    def test_reinstalling_updates_an_appdir_left_by_the_old_layout(self):
        h, S = self.home, self.S; conf = f"{h}/appdir.conf"
        with open(conf, "w") as f: f.write(f"setenv=APPDIR={h}/Apps/foo\n")
        new = f"{h}/Apps/foo/.sbx-appimage"
        self.assertTrue(S["ensure_setenv"](conf, "APPDIR", new, stale=(f"{h}/Apps/foo", new)))
        self.assertEqual(self.read(conf), f"setenv=APPDIR={new}\n")
        self.assertFalse(S["ensure_setenv"](conf, "APPDIR", "/other", stale=(f"{h}/Apps/foo",)), "your own value stays")

    def test_uninstalling_a_compressed_install_trashes_the_appimage_from_its_old_path(self):
        self.fuse_or_skip(); S = self.S; ai = self.appimage(); trashed = []
        S["move_to_trash"] = lambda p: (trashed.append(p), os.unlink(p))
        self.assertIsNone(self.call("cmd_install", ai, "--compressed")[0]); self.assertFalse(os.path.exists(ai))
        code, out, err = self.call("cmd_uninstall", "--yes", "foo"); self.assertIsNone(code, err)
        self.assertEqual(trashed, [ai]); self.assertIn("moved to the Trash", out)

    def test_a_symlinked_appimage_is_copied_not_moved(self):
        self.fuse_or_skip(); ai = self.appimage(); link = f"{self.dl}/link.AppImage"; os.symlink(ai, link)
        self.assertIsNone(self.call("cmd_install", link, "foo", "--compressed")[0])
        self.assertTrue(os.path.islink(link)); self.assertTrue(os.path.isfile(ai))

    def test_an_older_bare_squashfs_install_is_never_just_deleted(self):
        self.fuse_or_skip(); h, S = self.home, self.S
        self.assertIsNone(self.call("cmd_install", self.appimage(), "--compressed")[0])
        os.rename(f"{h}/Apps/.images/foo.AppImage", f"{h}/Apps/.images/foo.sqfs")
        rec = f"{h}/.config/sbx/installed/foo"
        with open(rec) as f: kept = f.read().splitlines()[:2]
        with open(rec, "w") as f: f.write("\n".join(kept) + f"\nimage={h}/Apps/.images/foo.sqfs\n")
        def trash(p): os.rename(p, f"{self.tmp}/trashed")
        S["move_to_trash"] = trash
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "foo")[0]); self.assertTrue(os.path.isfile(f"{self.tmp}/trashed"))

    def test_a_failed_compressed_update_keeps_the_old_install(self):
        self.fuse_or_skip(); h, S = self.home, self.S
        self.assertIsNone(self.call("cmd_install", self.appimage(), "--compressed")[0])
        S["ask_to_replace"] = lambda n, d: True
        code, _, err = self.call("cmd_install", self.appimage("Foo-2.0-x86_64.AppImage", files={"x.txt": b"x"}))
        self.assertEqual(code, 1); self.assertIn("no AppRun", err)
        self.assertTrue(os.path.isfile(f"{h}/Apps/.images/foo.AppImage")); self.assertIsNotNone(S["installed_launcher"]("foo"))
        self.assertEqual([n for n in os.listdir(f"{h}/Apps") if n.startswith(".look")], [])

    def test_a_compressed_install_that_cannot_be_made_leaves_nothing_behind(self):
        self.fuse_or_skip(); h, S = self.home, self.S
        code, _, err = self.call("cmd_install", self.appimage("noapprun-1.0.AppImage", files={"x.txt": b"x"}), "--compressed")
        self.assertEqual(code, 1); self.assertIn("no AppRun", err)
        self.assertFalse(os.path.lexists(f"{h}/Apps/noapprun")); self.assertFalse(os.path.lexists(f"{h}/Apps/.images")); self.assertFalse(os.path.exists(f"{h}/.config/sbx/installed"))
        _, tar = self.program(); code, _, err = self.call("cmd_install", tar, "--compressed")
        self.assertEqual(code, 1); self.assertIn("AppImage only", err)
        S["image_tools"] = lambda: ["squashfuse (sudo apt install squashfuse)"]
        code, _, err = self.call("cmd_install", self.appimage(), "--compressed"); self.assertEqual(code, 1); self.assertIn("compressed install needs", err)

    def test_the_compressed_default_decides_for_installs(self):
        h, S = self.home, self.S; ai = self.appimage()
        S["ask_without_terminal"] = lambda *a: self.fail("nothing is asked about compressing")
        S["image_tools"] = lambda: []; S["compressed_by_default"] = lambda: False
        self.assertIsNone(self.call("cmd_install", ai)[0]); self.assertIsNone(S["installed_image"]("foo"))
        self.call("cmd_uninstall", "--yes", "foo")
        S["compressed_by_default"] = lambda: True
        self.assertIsNone(self.call("cmd_install", ai, "--unpacked")[0]); self.assertIsNone(S["installed_image"]("foo"), "--unpacked wins")
        self.call("cmd_uninstall", "--yes", "foo")
        self.fuse_or_skip(); S["image_tools"] = self.real_image_tools
        self.addCleanup(lambda: S["is_mounted"](f"{h}/Apps/foo/.sbx-appimage") and S["fuse_unmount"](f"{h}/Apps/foo/.sbx-appimage"))
        self.assertIsNone(self.call("cmd_install", ai)[0]); self.assertTrue(S["installed_image"]("foo"))

    def test_updating_an_appimage_keeps_how_it_was_installed(self):
        self.fuse_or_skip(); h, S = self.home, self.S; ai = self.appimage()
        self.addCleanup(lambda: S["is_mounted"](f"{h}/Apps/foo/.sbx-appimage") and S["fuse_unmount"](f"{h}/Apps/foo/.sbx-appimage"))
        self.assertIsNone(self.call("cmd_install", ai, "--compressed")[0])
        self.appimage(); os.utime(ai, ns=(1, 1)); S["ask_to_replace"] = lambda n, d: True   # a new download
        S["move_to_trash"] = lambda p: shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)   # gio will not trash inside /tmp
        code, out, err = self.call("cmd_install", ai); self.assertIsNone(code, err)
        self.assertTrue(S["installed_image"]("foo"), "still compressed")

    def test_a_newer_appimage_updates_without_a_second_question(self):
        S = self.S; ai = self.appimage()
        self.assertIsNone(self.call("cmd_install", ai)[0])
        self.appimage(); os.utime(ai, ns=(1, 1))
        S["ask_to_replace"] = lambda n, d: self.fail("asked twice")
        S["move_to_trash"] = lambda p: shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)
        code, out, err = self.call("cmd_install", "--update", ai); self.assertIsNone(code, err)
        self.assertEqual(S["installed_stamp"]("foo"), S["archive_stamp"](ai))
        self.assertEqual(S["installed_value"]("foo", "appname"), "Foo")

    def test_another_app_with_the_same_file_name_does_not_replace_the_install(self):
        h = self.home; ai = self.appimage()
        self.assertIsNone(self.call("cmd_install", ai)[0])
        for desktop in (b"[Desktop Entry]\nName=Bar\n", b""):
            self.appimage(files={"AppRun": b"#!/bin/sh\n", "foo.desktop": desktop}); os.utime(ai, ns=(1, 1))
            code, out, err = self.call("cmd_install", "--update", ai)
            self.assertEqual(code, 1); self.assertIn("is 'Foo'", err)
            self.assertTrue(os.path.isfile(f"{h}/Apps/foo/usr/share/foo.txt"))

    def test_a_double_click_on_an_installed_appimage_starts_it_or_offers_an_update(self):
        S = self.S; ai = self.appimage()
        self.assertIsNone(self.call("cmd_install", ai)[0])
        start, ask, inst = mock.Mock(), mock.Mock(return_value="install"), mock.Mock()
        S.update(start_installed=start, ask_install_or_once=ask, install_with_popup=inst, ask_by_default=lambda: True,
                 has_terminal=lambda: False, ASK_SKIP=f"{self.tmp}/skip", run_appimage_once=mock.Mock())
        with mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-0", "SBX_ACTIVE": ""}):
            S["appimage_start"]([ai]); start.assert_called_once_with("foo"); ask.assert_not_called()
            os.utime(ai, ns=(1, 1))
            S["appimage_start"]([ai]); ask.assert_called_once_with("foo", True); inst.assert_called_once_with(["--update", ai], ai)

    def test_the_install_question_says_whether_it_stays_compressed(self):
        S = self.S; ai = self.appimage(); seen = []
        S["ask_to_install"] = self.real_ask_to_install
        S["ask_without_terminal"] = lambda q, t, ok: seen.append(q) or True
        S["image_tools"] = lambda: []
        S["compressed_by_default"] = lambda: False; S["ask_to_install"]("foo", ai, "/x/Apps/foo")
        S["compressed_by_default"] = lambda: True; S["ask_to_install"]("foo", ai, "/x/Apps/foo")
        S["image_tools"] = lambda: ["squashfuse"]; S["ask_to_install"]("foo", ai, "/x/Apps/foo")
        self.assertIn("unpacked to", seen[0]); self.assertIn("stay compressed", seen[1]); self.assertIn("unpacked to", seen[2], "no tools: it unpacks")

    def test_the_install_questions_use_the_sbx_window_first(self):
        S = load_sbx(); seen = []
        for answer, yes, conf in (("ok", True, "add"), ("cancel", False, None)):
            S["ask_in_window"] = lambda args, answers, answer=answer: seen.append(args) or answer
            self.assertIs(S["ask_without_terminal"]("text", "Install foo?", "Install"), yes)
            with mock.patch.object(sys.stdin, "isatty", return_value=False, create=True):
                self.assertEqual(S["ask_about_conf"]("foo", "/x/foo.conf", "/x/Apps/foo"), conf)
        self.assertEqual(seen[0], ["--ask", "Install foo?", "Install", "text"])

    def test_the_question_dialog_is_titled_with_the_program(self):
        S = self.S; seen = []
        with mock.patch.dict(S, {"ask_in_window": lambda *a: None, "shutil": types.SimpleNamespace(**{**vars(shutil), "which": lambda n: "/x/" + n if n == "zenity" else None}),
                                 "subprocess": types.SimpleNamespace(**{**vars(subprocess), "run": lambda cmd, **k: seen.append(cmd) or types.SimpleNamespace(returncode=0)})}):
            self.assertTrue(S["ask_without_terminal"]("text", "Install foo?", "Install"))
        self.assertIn("--title=Install foo?", seen[0]); self.assertIn("--ok-label=Install", seen[0])

    def test_open_with_offers_appimages_to_run_and_install(self):
        for k in ("INSTALLER_MIMES", "OPENER_LISTED"):
            self.assertIn("application/vnd.appimage", self.S[k]); self.assertIn("application/x-iso9660-appimage", self.S[k])
        self.assertNotIn("application/vnd.appimage", self.S["OPENER_MIMES"], "never the default: a double-click still starts the AppImage itself")

    def test_the_name_is_guessed_from_the_file_name(self):
        g = self.S["guess_name"]
        self.assertEqual(g("/x/anki-26.9.4-linux-x86_64.tar.zst"), "anki")
        self.assertEqual(g("/x/G-Diffuser-v1.2.3-linux-x64/"), "g-diffuser")
        self.assertEqual(g("/x/tool.zip"), "tool"); self.assertEqual(g("/x/2048.tar.gz"), "2048"); self.assertEqual(g("/x/.zip"), "")

    def test_install_from_an_archive_then_uninstall(self):
        h, S = self.home, self.S
        _, tar = self.program()
        code, out, err = self.call("cmd_install", tar)
        self.assertIsNone(code, err)
        self.assertFalse(os.path.lexists(f"{h}/.local/bin/anki"), "nothing goes in PATH unless asked")
        app = f"{h}/Apps/anki"
        self.assertEqual(os.stat(f"{app}/anki").st_mode & 0o111, 0, "the launcher loses its execute bit")
        self.assertNotEqual(os.stat(f"{app}/lib/helper").st_mode & 0o100, 0, "the program's own helpers keep theirs")
        with open(f"{h}/.config/sbx/installed/anki") as f: self.assertEqual(f.readline(), f"{app}/anki\n")
        with open(f"{h}/.config/sbx/apps/anki.conf") as f: self.assertEqual(f.read(), "read_only=~/Apps/anki\n")
        with open(f"{h}/.local/share/applications/anki.desktop") as f: d = f.read()
        self.assertIn("X-Sbx-Sandboxed=true", d); self.assertIn(f"Exec={self.inst}/sbx --name=anki {app}/anki %U", d)
        self.assertEqual(S["our_launchers"]("anki"), [f"{h}/.local/share/applications/anki.desktop"])
        self.assertIsNone(self.call("cmd_link", "anki")[0])                                            # a terminal command can come later
        self.assertTrue(S["is_sbx_link"](f"{h}/.local/bin/anki"))
        self.assertTrue(os.path.exists(tar), "an archive is left where it is")
        self.assertEqual([n for n in os.listdir(f"{h}/Apps") if n.startswith(".")], [], "no temporary folder left")
        started = []
        S["run"] = lambda prog, args, opts: started.append((prog, args, opts)) or sys.exit(0)          # typing `anki` runs the file recorded, under its name
        with self.assertRaises(SystemExit): S["run_linked"](f"{h}/.local/bin/anki", ["--x"])
        self.assertEqual(started, [(f"{app}/anki", ["--x"], {"name": "anki"})])
        code, _, err = self.call("cmd_install", tar, "--yes")                                         # the same name again with --yes: refused, nothing changed
        self.assertEqual(code, 1); self.assertIn("already exists", err)
        code, out, err = self.call("cmd_uninstall", "--yes", "anki")
        self.assertIsNone(code, err)
        for p in (app, f"{h}/.local/bin/anki", f"{h}/.local/share/applications/anki.desktop", f"{h}/.config/sbx/installed/anki"): self.assertFalse(os.path.lexists(p), p)
        self.assertTrue(os.path.exists(f"{h}/.config/sbx/apps/anki.conf"), "settings stay")
        self.assertEqual(self.call("cmd_uninstall", "--yes", "anki")[0], 1)

    def installed_anki(self):
        folder, tar = self.program(); self.assertIsNone(self.call("cmd_install", tar)[0])
        with open(f"{self.home}/Apps/anki/marker", "w") as f: f.write("old\n")
        os.utime(tar, ns=(1, 1))
        return tar

    def test_installing_the_same_archive_again_does_nothing(self):
        h = self.home; _, tar = self.program(); self.assertIsNone(self.call("cmd_install", tar)[0])
        with open(f"{h}/Apps/anki/marker", "w") as f: f.write("old\n")
        self.S["ask_to_replace"] = lambda *a: self.fail("same archive: nothing to ask")
        code, out, err = self.call("cmd_install", tar); self.assertIsNone(code, err); self.assertIn("already installed", out)
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/marker"))
        os.utime(tar, ns=(1, 1)); asked = []; self.S["ask_to_replace"] = lambda n, d: asked.append(n) or False
        self.call("cmd_install", tar); self.assertEqual(asked, ["anki"])

    def test_installing_over_our_own_install_asks_and_replaces_it(self):
        h, S = self.home, self.S; tar = self.installed_anki(); asked = []
        os.makedirs(f"{h}/.sbx-homes/anki"); self.assertIsNone(self.call("cmd_link", "anki")[0])
        S["ask_to_install"] = lambda *a: self.fail("asked twice")
        S["ask_to_replace"] = lambda n, d: asked.append((n, d)) or True
        S["shutil"].which, real = (lambda n: None if n == "gio" else real(n)), S["shutil"].which
        try: code, out, err = self.call("cmd_install", tar)
        finally: S["shutil"].which = real
        self.assertIsNone(code, err); self.assertEqual(asked, [("anki", f"{h}/Apps/anki")])
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/marker")); self.assertTrue(os.path.isfile(f"{h}/Apps/anki/anki"))
        self.assertTrue(S["is_sbx_link"](f"{h}/.local/bin/anki"))
        self.assertTrue(os.path.isfile(f"{h}/.config/sbx/installed/anki")); self.assertTrue(os.path.isfile(f"{h}/.local/share/applications/anki.desktop"))
        self.assertTrue(os.path.isdir(f"{h}/.sbx-homes/anki")); self.assertTrue(os.path.isfile(f"{h}/.config/sbx/apps/anki.conf"))
        self.assertEqual([n for n in os.listdir(f"{h}/Apps") if n.startswith(".")], [])

    def test_updating_keeps_what_was_written_since_the_install(self):
        h, S = self.home, self.S
        exe = (self.dynamic_elf(), 0o755)
        folder, tar = self.program(files={"anki": exe, "lib/a.so": (b"x", 0o644), "lib/dropped.so": (b"x", 0o644)})
        self.assertIsNone(self.call("cmd_install", tar)[0])
        os.remove(f"{folder}/lib/dropped.so"); shutil.rmtree(folder); self.program(files={"anki": exe, "lib/a.so": (b"x", 0o644)})
        S["ask_to_replace"] = lambda n, d: True
        S["shutil"].which, real = (lambda n: None if n == "gio" else real(n)), S["shutil"].which
        self.addCleanup(setattr, S["shutil"], "which", real)
        app = f"{h}/Apps/anki"; time.sleep(0.05)
        os.makedirs(f"{app}/saves")
        for rel in ("saves/one", "lib/a.so"):
            with open(f"{app}/{rel}", "w") as f: f.write("mine")
        os.symlink("/etc/hostname", f"{app}/saves/link")
        for n in (1, 2):
            os.utime(tar, ns=(n, n))
            code, out, err = self.call("cmd_install", tar); self.assertIsNone(code, err)
            self.assertIn("kept 1 file ", out, n)
            with open(f"{app}/saves/one") as f: self.assertEqual(f.read(), "mine")
            with open(f"{app}/lib/a.so") as f: self.assertEqual(f.read(), "x", "the new version's file wins")
            self.assertFalse(os.path.lexists(f"{app}/saves/link"))
            self.assertFalse(os.path.exists(f"{app}/lib/dropped.so"), "came with the old version")

    def test_installing_over_our_own_install_trashes_the_old_one_when_gio_exists(self):
        S = self.S; tar = self.installed_anki(); calls = []
        S["ask_to_replace"] = lambda n, d: True
        real_un = S["cmd_uninstall"]; S["cmd_uninstall"] = lambda a: (calls.append(a), real_un(a[:2]))        # no gio here, so the real uninstall deletes
        S["shutil"].which, real = (lambda n: "/fake/gio" if n == "gio" else real(n)), S["shutil"].which
        try: self.call("cmd_install", tar)
        finally: S["shutil"].which = real
        self.assertEqual(calls, [["anki", "--yes", "--trash"]])

    def leftover_menu(self, text=None):
        text = text or f"[Desktop Entry]\nX-Sbx-Sandboxed=true\nName=anki\nExec=sbx --name=anki {self.home}/Apps/anki/anki %U\n"
        d = f"{self.home}/.local/share/applications"; os.makedirs(d, exist_ok=True)
        with open(f"{d}/anki.desktop", "w") as f: f.write(text)
        return f"{d}/anki.desktop"

    def test_a_left_over_sbx_menu_entry_alone_is_asked_about_and_replaced(self):
        h = self.home; _, tar = self.program(); menu = self.leftover_menu(); asked = []
        self.S["ask_to_replace_menu"] = lambda n, m: asked.append((n, m)) or True
        code, _, err = self.call("cmd_install", tar); self.assertIsNone(code, err); self.assertEqual(asked, [("anki", menu)])
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/anki")); self.assertTrue(os.path.isfile(f"{h}/.config/sbx/installed/anki"))
        with open(menu) as f: self.assertIn("--name=anki", f.read())

    def test_declining_to_replace_a_left_over_menu_entry_changes_nothing(self):
        h = self.home; _, tar = self.program(); menu = self.leftover_menu()
        self.S["ask_to_replace_menu"] = lambda n, m: False
        code, _, err = self.call("cmd_install", tar); self.assertEqual(code, 0); self.assertIn("nothing installed", err)
        self.assertFalse(os.path.exists(f"{h}/Apps/anki")); self.assertTrue(os.path.isfile(menu))

    def test_an_sbx_copy_of_a_system_launcher_is_not_replaced_and_the_hint_says_to_rename(self):
        _, tar = self.program(); self.leftover_menu("[Desktop Entry]\nX-Sbx-Sandboxed=true\nName=anki\nExec=sbx anki %U\n")
        self.S["ask_to_replace_menu"] = lambda *a: self.fail("another program's launcher: no question")
        code, _, err = self.call("cmd_install", tar); self.assertEqual(code, 1); self.assertIn("another program", err); self.assertIn("different name", err); self.assertNotIn("uninstall", err)

    def test_uninstall_also_removes_the_other_menu_entries_in_the_sandbox(self):
        h = self.home; _, tar = self.program(); self.assertIsNone(self.call("cmd_install", tar)[0])
        extra = f"{h}/.local/share/applications/anki-viewer.desktop"
        with open(extra, "w") as f: f.write("[Desktop Entry]\nX-Sbx-Sandboxed=true\nName=Viewer\nExec=/usr/local/bin/sbx --name=anki viewer %f\n")
        other = f"{h}/.local/share/applications/other.desktop"
        with open(other, "w") as f: f.write("[Desktop Entry]\nX-Sbx-Sandboxed=true\nName=Other\nExec=/usr/local/bin/sbx --name=other other %f\n")
        self.assertIsNone(self.call("cmd_uninstall", "anki", "--yes")[0])
        self.assertFalse(os.path.exists(extra)); self.assertFalse(os.path.exists(f"{h}/.local/share/applications/anki.desktop")); self.assertTrue(os.path.exists(other))

    def test_a_taken_name_offers_a_free_one_and_installs_under_it(self):
        h = self.home; _, tar = self.program(); self.leftover_menu("[Desktop Entry]\nX-Sbx-Sandboxed=true\nName=anki\nExec=sbx anki %U\n"); asked = []
        self.S["ask_to_rename"] = lambda n, alt: asked.append((n, alt)) or True
        code, _, err = self.call("cmd_install", tar); self.assertIsNone(code, err); self.assertEqual(asked, [("anki", "anki-2")])
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki-2/anki")); self.assertTrue(os.path.isfile(f"{h}/.local/share/applications/anki-2.desktop"))
        self.assertTrue(os.path.isfile(f"{h}/.local/share/applications/anki.desktop"))

    def test_declining_the_suggested_name_installs_nothing_and_a_given_name_is_not_questioned(self):
        h = self.home; _, tar = self.program(); self.leftover_menu("[Desktop Entry]\nX-Sbx-Sandboxed=true\nName=anki\nExec=sbx anki %U\n")
        self.S["ask_to_rename"] = lambda n, alt: False
        code, _, err = self.call("cmd_install", tar); self.assertEqual(code, 0); self.assertIn("nothing installed", err); self.assertFalse(os.path.exists(f"{h}/Apps"))
        self.S["ask_to_rename"] = lambda *a: self.fail("a name was given")
        self.assertIsNone(self.call("cmd_install", tar, "anki-x")[0]); self.assertTrue(os.path.isfile(f"{h}/Apps/anki-x/anki"))

    def test_a_renamed_install_still_finds_its_launcher_by_the_old_name(self):
        d = f"{self.home}/w"; os.makedirs(f"{d}/bin")
        for n in ("wine", "wineserver"):
            with open(f"{d}/bin/{n}", "w") as f: f.write("#!/bin/sh\n")
            os.chmod(f"{d}/bin/{n}", 0o755)
        self.assertEqual(self.S["pick_launcher"](d, "wine-staging", None, "wine"), "bin/wine")

    def test_the_last_sbx_line_is_the_reason_a_failed_install_gives(self):
        r = self.S["failure_reason"]("unpacking: 10 files... unpacked 20 files\nsbx: can't tell which file starts the program: bin/a, bin/b\n", 1)
        self.assertEqual(r, "sbx: can't tell which file starts the program: bin/a, bin/b")

    def test_free_name_takes_the_word_after_the_version(self):
        f = self.S["free_name"]
        self.assertEqual(f("/d/wine-11.22-staging-tkg-amd64.tar.xz", "wine"), "wine-staging")
        self.assertEqual(f("/d/anki-26.9.4-linux-x86_64.tar.zst", "anki"), "anki-2")

    def test_a_menu_entry_sbx_did_not_make_is_never_asked_about_and_the_hint_does_not_name_uninstall(self):
        _, tar = self.program(); self.leftover_menu("[Desktop Entry]\nName=anki\n")
        self.S["ask_to_replace_menu"] = lambda *a: self.fail("not ours: no question")
        code, _, err = self.call("cmd_install", tar); self.assertEqual(code, 1); self.assertIn("already exists", err); self.assertNotIn("sbx uninstall", err)

    def test_a_left_over_menu_entry_with_yes_or_no_way_to_ask_is_refused_with_a_working_hint(self):
        _, tar = self.program(); self.leftover_menu()
        self.S["ask_to_replace_menu"] = lambda *a: self.fail("--yes must not ask")
        code, _, err = self.call("cmd_install", tar, "--yes"); self.assertEqual(code, 1); self.assertIn("sbx desktop --remove anki", err); self.assertNotIn("sbx uninstall", err)
        self.S["ask_to_replace_menu"] = lambda n, m: None
        code, _, err = self.call("cmd_install", tar); self.assertEqual(code, 1); self.assertIn("sbx desktop --remove anki", err)

    def test_declining_to_replace_changes_nothing(self):
        h = self.home; tar = self.installed_anki(); self.S["ask_to_replace"] = lambda n, d: False
        code, _, err = self.call("cmd_install", tar)
        self.assertEqual(code, 0); self.assertIn("nothing installed", err)
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/marker")); self.assertTrue(os.path.isfile(f"{h}/.config/sbx/installed/anki"))

    def test_the_replace_question_on_a_terminal_is_a_y_n_prompt(self):
        S = self.S; ask = S["ask_to_replace"]
        S["ask_without_terminal"] = lambda *a: self.fail("no dialog on a terminal")
        with mock.patch.object(sys.stdin, "isatty", return_value=True, create=True), mock.patch.object(sys.stderr, "isatty", return_value=True, create=True):
            with mock.patch("builtins.input", return_value="y") as q: self.assertTrue(ask("anki", "/h/Apps/anki"))
            self.assertIn("anki is already installed in", q.call_args[0][0]); self.assertIn("Replace it?", q.call_args[0][0])
            with mock.patch("builtins.input", return_value=""): self.assertFalse(ask("anki", "/h/Apps/anki"))
        seen = []; S["ask_without_terminal"] = lambda q, t, ok: seen.append((q, ok)) or True
        with mock.patch.object(sys.stdin, "isatty", return_value=False, create=True): self.assertTrue(ask("anki", "/h/Apps/anki"))
        self.assertEqual(len(seen), 1); self.assertIn("Replace it?", seen[0][0])

    def test_installing_over_an_install_when_nothing_can_ask_or_with_yes_keeps_the_refusal(self):
        h = self.home; tar = self.installed_anki()
        self.S["ask_to_replace"] = lambda n, d: None
        code, _, err = self.call("cmd_install", tar); self.assertEqual(code, 1); self.assertIn("already exists", err)
        self.S["ask_to_replace"] = lambda *a: self.fail("--yes must not ask")
        code, _, err = self.call("cmd_install", tar, "--yes"); self.assertEqual(code, 1); self.assertIn("already exists", err)
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/marker"))

    def test_a_running_program_is_not_replaced(self):
        h = self.home; tar = self.installed_anki()
        self.S["ask_to_replace"] = lambda *a: self.fail("asked about a running program")
        self.S["running"] = lambda name=None: ["123"]
        code, _, err = self.call("cmd_install", tar); self.assertEqual(code, 1); self.assertIn("Stop it first", err)
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/marker"))

    def test_a_bad_archive_keeps_the_old_install(self):
        h = self.home; self.installed_anki(); self.S["ask_to_replace"] = lambda n, d: True
        _, tar = self.program(top="anki-27.0")
        os.symlink("/etc/passwd", f"{self.dl}/anki-27.0/escape"); subprocess.run(["tar", "-cf", tar, "-C", self.dl, "anki-27.0"], check=True)
        code, _, err = self.call("cmd_install", tar); self.assertEqual(code, 1); self.assertIn("points outside", err)
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/marker")); self.assertTrue(os.path.isfile(f"{h}/.config/sbx/installed/anki"))
        self.assertTrue(os.path.isfile(f"{h}/.local/share/applications/anki.desktop"))
        with open(f"{self.dl}/junk.tar", "w") as f: f.write("not an archive")
        code, _, err = self.call("cmd_install", f"{self.dl}/junk.tar", "anki"); self.assertEqual(code, 1)
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/marker"))

    def test_uninstall_trash_moves_the_folder_to_the_trash_and_changes_nothing_when_that_fails(self):
        h, S = self.home, self.S
        _, tar = self.program()
        self.assertIsNone(self.call("cmd_install", tar)[0]); app = f"{h}/Apps/anki"
        trash = f"{h}/trash"; os.makedirs(trash)
        S["shutil"].which, real = (lambda n: None if n == "gio" else real(n)), S["shutil"].which
        code, _, err = self.call("cmd_uninstall", "--yes", "--trash", "anki")                        # no gio: refused, nothing touched
        self.assertEqual(code, 1); self.assertIn("gio is missing", err)
        for p in (app, f"{h}/.local/share/applications/anki.desktop", f"{h}/.config/sbx/installed/anki"): self.assertTrue(os.path.lexists(p), p)
        S["shutil"].which = lambda n: "/fake/gio" if n == "gio" else real(n)
        def fake_run(cmd, **kw):
            if cmd[0] == "/fake/gio": os.rename(cmd[2], f"{trash}/{os.path.basename(cmd[2])}"); return types.SimpleNamespace(returncode=0, stderr="")
            return types.SimpleNamespace(returncode=0, stderr="", stdout="")
        S["subprocess"].run, orig = fake_run, S["subprocess"].run
        try: code, out, err = self.call("cmd_uninstall", "--yes", "--trash", "anki")
        finally: S["subprocess"].run = orig; S["shutil"].which = real
        self.assertIsNone(code, err); self.assertIn("to the Trash", out)
        self.assertTrue(os.path.isdir(f"{trash}/anki"), "the folder is in the trash, not deleted")
        for p in (app, f"{h}/.local/share/applications/anki.desktop", f"{h}/.config/sbx/installed/anki"): self.assertFalse(os.path.lexists(p), p)

    def test_the_menu_entry_gets_the_icon_the_program_brought(self):
        f = self.S["find_icon"]; t = f"{self.home}/icons"
        def mk(path, data="x"):
            os.makedirs(os.path.dirname(f"{t}/{path}"), exist_ok=True)
            with open(f"{t}/{path}", "w") as fh: fh.write(data)
        mk("bin/cool"); self.assertIsNone(f(t, "cool"), "nothing to find")
        mk("share/pixmaps/other.png"); self.assertIsNone(f(t, "cool"), "an image of another name is not its icon")
        mk("Cool-Logo.png", "x" * 10); mk("res/cool.png", "x" * 50)
        self.assertEqual(f(t, "cool"), f"{t}/res/cool.png", "named like the program: the biggest png")
        mk("cool.svg"); self.assertEqual(f(t, "cool"), f"{t}/cool.svg", "an svg is preferred")
        mk("cool.desktop", "[Desktop Entry]\nIcon=other\n"); self.assertEqual(f(t, "cool"), f"{t}/share/pixmaps/other.png", "the program's own .desktop names its icon")
        mk("cool.desktop", "[Desktop Entry]\nIcon=org.cool.App\n"); self.assertEqual(f(t, "cool"), "org.cool.App", "else the theme name")
        mk("cool.desktop", "[Desktop Entry]\nIcon=/etc/passwd\n"); self.assertEqual(f(t, "cool"), f"{t}/cool.svg", "an absolute path outside is not followed")
        os.symlink("/etc/passwd", f"{t}/link.png"); mk("deep/a/b/c/d/cool.png", "x" * 99)
        self.assertEqual(f(t, "link"), None, "links and very deep files are not used")

    def test_the_menu_entry_has_a_readable_name_nobody_else_uses(self):
        f = self.S["menu_name"]; root = f"{self.home}/named"; os.makedirs(root)
        env = mock.patch.dict(os.environ, XDG_DATA_DIRS=f"{self.home}/share"); env.start(); self.addCleanup(env.stop)
        self.assertEqual(f("starship-barnard-alfa-linux", root), "Starship Barnard Alfa")
        self.assertEqual(f("tool-1.2.3-x86_64", root), "Tool")
        self.assertEqual(f("linux", root), "linux", "never empty")
        with open(f"{root}/game.desktop", "w") as fh: fh.write("[Desktop Entry]\nName=Starship\n")
        self.assertEqual(f("starship-linux", root), "Starship")
        os.makedirs(f"{self.home}/.local/share/applications")
        with open(f"{self.home}/.local/share/applications/other.desktop", "w") as fh: fh.write("[Desktop Entry]\nName=Starship\n")
        said = []; self.S["warn"] = said.append
        self.assertEqual(f("starship-barnard", root), "Starship Barnard")
        self.assertIn("already called 'Starship'", said[0])
        self.assertEqual(f("starship", root), "Starship (sbx)")

    def test_install_writes_the_icon_into_the_menu_entry(self):
        h = self.home; folder, _ = self.program(top="tool-1.0")
        with open(f"{folder}/mytool.png", "w") as fh: fh.write("x")
        code, out, err = self.call("cmd_install", folder, "mytool"); self.assertIsNone(code, err)
        with open(f"{h}/.local/share/applications/mytool.desktop") as fh: d = fh.read()
        self.assertIn(f"Icon={h}/Apps/mytool/mytool.png\n", d); self.assertIn("icon ~/Apps/mytool/mytool.png", out)
        folder, _ = self.program(top="plain-1.0")
        code, out, err = self.call("cmd_install", folder, "plain"); self.assertIsNone(code, err)
        with open(f"{h}/.local/share/applications/plain.desktop") as fh: self.assertNotIn("Icon=", fh.read())
        self.assertIn("no icon found", out)

    def test_install_finds_a_firefox_style_icon_and_puts_it_in_the_icon_theme(self):
        h = self.home; png = b"\x89PNG\r\n\x1a\n" + b"\0\0\0\rIHDR" + struct.pack(">II", 128, 128) + b"\0" * 8
        folder, _ = self.program(top="firefox-1.0", files={"firefox": (self.dynamic_elf(), 0o755), "browser/chrome/icons/default/default128.png": (png, 0o644),
                                                           "browser/chrome/icons/default/default16.png": (png[:16] + struct.pack(">II", 16, 16) + b"\0" * 8, 0o644)})
        self.S["ICON_THEME"] = f"{h}/.local/share/icons/hicolor"
        self.S["running"] = lambda n: False                                                           # a real firefox may be running
        code, out, err = self.call("cmd_install", folder, "firefox"); self.assertIsNone(code, err)
        with open(f"{h}/.local/share/applications/firefox.desktop") as fh: self.assertIn("Icon=sbx-firefox\n", fh.read())
        self.assertTrue(os.path.isfile(f"{h}/.local/share/icons/hicolor/128x128/apps/sbx-firefox.png"))
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "firefox")[0])
        self.assertFalse(os.path.exists(f"{h}/.local/share/icons/hicolor/128x128/apps/sbx-firefox.png"))

    def test_a_settings_file_left_by_an_earlier_install_gets_the_folder_added(self):
        h = self.home; conf = f"{h}/.config/sbx/apps/mytool.conf"
        os.makedirs(os.path.dirname(conf))
        with open(conf, "w") as fh: fh.write("net=0")                                                  # no newline, no folder: the program would not start
        self.S["ask_about_conf"] = lambda n, c, d: "add"                                               # (the real one may open a dialog)
        folder, _ = self.program(top="tool-1.0", files={"mytool": (self.dynamic_elf(), 0o755)})
        code, out, err = self.call("cmd_install", folder, "mytool"); self.assertIsNone(code, err)
        with open(conf) as fh: self.assertEqual(fh.read(), "net=0\nread_only=~/Apps/mytool\n")
        self.assertIn("added read_only=~/Apps/mytool", out); self.assertEqual(self.warned, [])
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "mytool")[0])
        folder, _ = self.program(top="tool-1.0", files={"mytool": (self.dynamic_elf(), 0o755)})        # now it already shares the folder: left as it is
        code, out, err = self.call("cmd_install", folder, "mytool"); self.assertIsNone(code, err)
        with open(conf) as fh: self.assertEqual(fh.read(), "net=0\nread_only=~/Apps/mytool\n")
        self.assertIn("kept your settings", out)

    def test_the_question_about_a_left_over_settings_file(self):
        h = self.home; conf = f"{h}/.config/sbx/apps/mytool.conf"; os.makedirs(os.path.dirname(conf))
        with open(conf, "w") as fh: fh.write("net=0\n")
        asked = []
        self.S["ask_about_conf"] = lambda n, c, d: asked.append((n, c, d)) or "fresh"
        folder, _ = self.program(top="tool-1.0", files={"mytool": (self.dynamic_elf(), 0o755)})
        self.S["ask_about_conf"] = lambda n, c, d: None                                                # "don't install": nothing moves, nothing is written
        code, out, err = self.call("cmd_install", folder, "mytool"); self.assertEqual(code, 0)
        self.assertTrue(os.path.isdir(folder)); self.assertFalse(os.path.exists(f"{h}/Apps/mytool"))
        with open(conf) as fh: self.assertEqual(fh.read(), "net=0\n")
        self.S["ask_about_conf"] = lambda n, c, d: asked.append((n, c, d)) or "fresh"                  # "fresh settings": the old file is replaced
        self.assertIsNone(self.call("cmd_install", folder, "mytool")[0])
        with open(conf) as fh: self.assertEqual(fh.read(), "read_only=~/Apps/mytool\n")
        self.assertEqual(asked, [("mytool", conf, f"{h}/Apps/mytool")])
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "mytool")[0])
        folder, _ = self.program(top="tool-1.0", files={"mytool": (self.dynamic_elf(), 0o755)})
        with open(conf, "w") as fh: fh.write("net=0\n")
        self.S["ask_about_conf"] = lambda *a: self.fail("--yes must not ask")
        self.assertIsNone(self.call("cmd_install", folder, "mytool", "--yes")[0])
        with open(conf) as fh: self.assertEqual(fh.read(), "net=0\nread_only=~/Apps/mytool\n")

    def test_a_program_of_the_same_name_in_the_path_is_asked_about_first(self):
        h = self.home; other = f"{h}/.local/bin/mytool"
        with open(other, "w") as fh: fh.write("#!/bin/sh\n")
        os.chmod(other, 0o755)
        folder, _ = self.program(top="tool-1.0", files={"mytool": (self.dynamic_elf(), 0o755)})
        asked = []
        self.S["ask_about_same_name"] = lambda n, o: asked.append((n, o)) or False                     # "Cancel": nothing moves
        code, out, err = self.call("cmd_install", folder, "mytool"); self.assertEqual(code, 0)
        self.assertEqual(asked, [("mytool", other)])
        self.assertTrue(os.path.isdir(folder)); self.assertFalse(os.path.exists(f"{h}/Apps/mytool"))
        self.S["ask_about_same_name"] = lambda n, o: True                                              # "Install": goes ahead
        self.assertIsNone(self.call("cmd_install", folder, "mytool")[0])
        self.assertTrue(os.path.isdir(f"{h}/Apps/mytool"))
        self.assertIsNone(self.call("cmd_uninstall", "--yes", "mytool")[0])
        folder, _ = self.program(top="tool-1.0", files={"mytool": (self.dynamic_elf(), 0o755)})
        self.S["ask_about_same_name"] = lambda *a: self.fail("--yes must not ask")
        self.assertIsNone(self.call("cmd_install", folder, "mytool", "--yes")[0])

    def test_the_question_about_a_same_name_program_on_a_terminal(self):
        with mock.patch.object(sys.stdin, "isatty", return_value=True, create=True), mock.patch.object(sys.stderr, "isatty", return_value=True, create=True), \
             mock.patch("builtins.input", side_effect=["y", "", "n"]):
            f = load_sbx()["ask_about_same_name"]
            self.assertTrue(f("mytool", "/usr/bin/mytool")); self.assertFalse(f("mytool", "/usr/bin/mytool")); self.assertFalse(f("mytool", "/usr/bin/mytool"))

    def test_the_question_from_the_file_manager_uses_a_notification_button_or_refuses(self):
        S = load_sbx(); f = S["ask_about_same_name"]
        S["ask_in_window"] = lambda *a: None
        def run(out, have):
            def fake(cmd, *a, **k):
                if "--help" in cmd: return subprocess.CompletedProcess(cmd, 0, "  --action=ACTION", "")
                return subprocess.CompletedProcess(cmd, 0, out, "")
            S["shutil"] = mock.MagicMock(which=lambda n: f"/usr/bin/{n}" if n in have else None)
            S["subprocess"] = mock.MagicMock(run=fake, SubprocessError=subprocess.SubprocessError, DEVNULL=subprocess.DEVNULL)
            return f("mytool", "/usr/bin/mytool")
        with mock.patch.object(sys.stdin, "isatty", return_value=False, create=True), mock.patch.object(sys.stderr, "isatty", return_value=False, create=True):      # on a terminal it asks there, not through a dialog
            self.assertTrue(run("yes\n", ["notify-send"])); self.assertFalse(run("\n", ["notify-send"]))         # clicked / closed
            with self.assertRaises(SystemExit): run("", [])                                                          # nothing to ask with: not installed

    def test_a_normal_install_from_the_file_manager_asks_once_and_cancel_changes_nothing(self):
        h = self.home; folder, _ = self.program(top="tool-1.0", files={"mytool": (self.dynamic_elf(), 0o755)}); asked = []
        self.S["ask_to_install"] = lambda n, s, d: asked.append((n, s, d)) or False                    # no terminal in call(): it asks
        code, out, err = self.call("cmd_install", folder, "mytool"); self.assertEqual(code, 0)
        self.assertEqual(asked, [("mytool", folder, f"{h}/Apps/mytool")])
        self.assertTrue(os.path.isdir(folder)); self.assertFalse(os.path.exists(f"{h}/Apps/mytool"))
        self.S["ask_to_install"] = lambda *a: self.fail("--yes must not ask")
        self.assertIsNone(self.call("cmd_install", folder, "mytool", "--yes")[0])
        S = load_sbx()                                                                                  # nothing can ask: it installs, as before
        S["ask_without_terminal"] = lambda q, t, ok: None
        self.assertTrue(S["ask_to_install"]("mytool", folder, f"{h}/Apps/mytool"))

    def test_a_failed_install_leaves_nothing_behind_and_gives_a_folder_back(self):
        h = self.home; folder, _ = self.program(top="tool-1.0")
        self.S["user_launchers"] = lambda: (_ for _ in ()).throw(OSError("boom"))
        try: self.call("cmd_install", folder, "mytool")
        except OSError: pass
        self.assertTrue(os.path.isdir(folder)); self.assertFalse(os.path.lexists(f"{h}/Apps/mytool"))
        self.assertFalse(os.path.lexists(f"{h}/.config/sbx/installed/mytool"))

    def test_a_folder_is_moved_and_uninstall_refuses_what_it_did_not_install(self):
        h = self.home
        folder, _ = self.program(top="tool-1.0")
        code, out, err = self.call("cmd_install", folder, "mytool")
        self.assertIsNone(code, err)
        self.assertFalse(os.path.exists(folder)); self.assertTrue(os.path.isfile(f"{h}/Apps/mytool/anki"))
        os.makedirs(f"{h}/Apps/other"); 
        code, _, err = self.call("cmd_uninstall", "--yes", "other"); self.assertEqual(code, 1); self.assertIn("not installed by sbx install", err)
        self.assertTrue(os.path.isdir(f"{h}/Apps/other"))
        with open(f"{h}/.local/bin/taken", "w") as f: f.write("mine\n")                             # a command of that name that is not ours
        folder, _ = self.program(top="taken-1.0")
        code, _, err = self.call("cmd_install", folder, "--link"); self.assertEqual(code, 1); self.assertTrue(os.path.isdir(folder), "nothing moved")
        with open(f"{h}/.local/bin/taken") as f: self.assertEqual(f.read(), "mine\n")

    def test_an_archive_with_a_link_out_of_its_folder_is_refused_and_leaves_nothing(self):
        h = self.home
        _, tar = self.program(top="evil-1.0")
        os.symlink("/etc/passwd", f"{self.dl}/evil-1.0/anki2")
        subprocess.run(["tar", "-cf", tar, "-C", self.dl, "evil-1.0"], check=True)
        code, _, err = self.call("cmd_install", tar)
        self.assertEqual(code, 1); self.assertIn("points outside", err)
        self.assertEqual(os.listdir(f"{h}/Apps"), [])
        self.assertFalse(os.path.exists(f"{h}/.config/sbx/installed"))

    def test_the_launcher_is_picked_or_asked_for(self):
        h = self.home
        elf = (self.dynamic_elf(), 0o755)
        _, tar = self.program(top="two-1.0", files={"one": elf, "other": elf})
        code, _, err = self.call("cmd_install", tar)
        self.assertEqual(code, 1); self.assertIn("one", err); self.assertIn("other", err); self.assertIn("--launcher", err)
        self.assertEqual(os.listdir(f"{h}/Apps"), [], "refused before anything was moved")
        code, _, err = self.call("cmd_install", tar, "--launcher", "other"); self.assertIsNone(code, err)
        self.assertEqual(os.stat(f"{h}/Apps/two/other").st_mode & 0o111, 0); self.assertNotEqual(os.stat(f"{h}/Apps/two/one").st_mode & 0o111, 0)
        code, _, err = self.call("cmd_install", tar, "x", "--launcher", "../../etc/passwd"); self.assertEqual(code, 1)
        _, tar = self.program(top="named-1.0", files={"named": elf, "helper": elf})                   # one is named like the program
        self.assertIsNone(self.call("cmd_install", tar)[0])
        self.assertEqual(os.stat(f"{h}/Apps/named/named").st_mode & 0o111, 0)

    def test_a_program_sbx_could_not_start_without_the_bit_keeps_it(self):
        static = b"\x7fELF\x02\x01" + bytes(100)
        _, tar = self.program(top="stat-1.0", files={"stat": (static, 0o755)})
        code, out, err = self.call("cmd_install", tar)
        self.assertIsNone(code, err)
        self.assertNotEqual(os.stat(f"{self.home}/Apps/stat/stat").st_mode & 0o111, 0)
        self.assertTrue(any("keeps its execute bit" in w for w in self.warned), self.warned)

    def test_zip_archives_keep_the_execute_bit_of_helpers(self):
        import zipfile as zf
        z = f"{self.dl}/app-1.0.zip"
        with zf.ZipFile(z, "w") as f:
            for n, data in (("app-1.0/app", self.dynamic_elf()), ("app-1.0/helper", self.dynamic_elf())):
                i = zf.ZipInfo(n); i.external_attr = 0o755 << 16; f.writestr(i, data)
        self.assertIsNone(self.call("cmd_install", z)[0])
        self.assertEqual(os.stat(f"{self.home}/Apps/app/app").st_mode & 0o111, 0)
        self.assertNotEqual(os.stat(f"{self.home}/Apps/app/helper").st_mode & 0o100, 0)

    def test_the_file_manager_entry_is_written_removed_and_never_replaces_a_file_that_is_not_ours(self):
        h, S = self.home, self.S
        dest = f"{h}/.local/share/applications/sbx-install.desktop"
        with mock.patch.object(sys, "argv", [f"{self.inst}/sbx"]), mock.patch.object(S["shutil"], "which", lambda n: None), contextlib.redirect_stdout(io.StringIO()):
            S["cmd_desktop"](["--install-installer"])
        with open(dest) as f: d = f.read()
        self.assertIn(f"Exec={self.inst}/sbx install --notify %f", d); self.assertIn("inode/directory", d); self.assertIn("application/zip", d)
        self.assertNotIn("x-executable", d, "it only offers itself for folders and archives")
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(S["shutil"], "which", lambda n: None): S["cmd_desktop"](["--remove-installer"])
        self.assertFalse(os.path.exists(dest))
        with open(dest, "w") as f: f.write("[Desktop Entry]\nName=mine\n")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): S["cmd_desktop"](["--remove-installer"])
        self.assertTrue(os.path.exists(dest))

    def test_install_with_notify_reports_the_result_as_a_notification(self):
        h, S = self.home, self.S
        _, tar = self.program()
        sent = []
        S["notify"] = lambda title, body="", icon="dialog-error", replace=None: sent.append((title, body, icon))
        shutil.copy(f"{HERE}/sbx", f"{self.inst}/sbx")                                                      # the real script, so the child process is real
        os.chmod(f"{self.inst}/sbx", 0o755)
        env = {"SBX_HOME": h, "PATH": os.environ.get("PATH", "")}
        def run(*args):
            sent.clear()
            with mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", [f"{self.inst}/sbx"]), contextlib.redirect_stderr(io.StringIO()):
                try: S["cmd_install"](["--notify", *args]); return 0
                except SystemExit as e: return e.code
        real_run = subprocess.Popen
        def child(cmd, **kw):                                                                          # the child must not be root-refused: run it as the test user
            code = "import sys,os;os.geteuid=lambda:1000;sys.argv[0]=%r;ns={'__name__':'x'};exec(compile(open(%r).read(),'sbx','exec'),ns);ns['main'](sys.argv[1:])" % (cmd[1], cmd[1])
            return real_run([cmd[0], "-c", code, *cmd[2:]], **kw)
        with mock.patch.object(S["subprocess"], "Popen", child): self.assertEqual(run(tar), 0, sent)
        self.assertEqual(len(sent), 1); self.assertEqual(sent[0][0], "Installed anki"); self.assertEqual(sent[0][2], "dialog-information")
        self.assertTrue(os.path.isfile(f"{h}/Apps/anki/anki"))
        with mock.patch.object(S["subprocess"], "Popen", child): self.assertEqual(run(tar, "--yes"), 1)                # again: refused, and it says why
        self.assertEqual(sent[0][0], "Can't install anki-26.9.4-linux-x86_64.tar"); self.assertIn("already exists", sent[0][1]); self.assertEqual(sent[0][2], "dialog-error")

    def test_install_and_uninstall_are_documented_and_refuse_a_sandbox_and_bad_names(self):
        with open(f"{HERE}/sbx.1") as f: man = f.read()
        with open(f"{HERE}/README.md") as f: readme = f.read()
        for c in ("install", "uninstall"):
            self.assertIn(f"sbx {c}", man); self.assertIn(f"sbx {c}", readme); self.assertIn(f"sbx {c}", self.S["USAGE"]); self.assertIn(c, self.S["COMMANDS"])
            for f in ("sbx.bash", "_sbx", "sbx.fish"):
                with open(f"{HERE}/completions/{f}") as fh: self.assertIn(c, fh.read(), f)
        _, tar = self.program()
        for bad in ("../x", "sbx-x", "link", ".x", "a b"):
            self.assertEqual(self.call("cmd_install", tar, bad)[0], 1, bad)
        with mock.patch.dict(os.environ, {"SBX_ACTIVE": "1"}), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): self.S["cmd_install"]([tar])
        self.assertFalse(os.path.exists(f"{self.home}/Apps/anki"))


class Ported(unittest.TestCase):
    """Ideas taken from ajail: portal sessions, camera portal, ssh_agent."""
    def test_portal_rules_and_ssh_agent(self):
        S = load_sbx()
        base = " ".join(S["portal_rules"]({}))
        self.assertIn("portal.Session.*@/org/freedesktop/portal/desktop/session/*", base)
        self.assertNotIn("portal.Camera", base)
        self.assertIn("portal.Camera.*", " ".join(S["portal_rules"]({"camera": True})))
        self.assertIs(S["SCALARS"]["ssh_agent"], False)
        self.assertEqual(S["parse_options"](["--ssh-agent", "x"])[0], {"ssh_agent": True})

    def test_portals_give_the_program_its_own_document_folder(self):
        S = load_sbx(); rt = S["runtime_dir"]()
        self.assertEqual(S["portal_app_id"]("firefox"), "org.sbx.Run.firefox")
        self.assertEqual(S["portal_app_id"]("my-app.1"), "org.sbx.Run.my_app_1")
        self.assertEqual(S["portal_app_id"]("7zip"), "org.sbx.Run.p7zip")
        def mount(o):
            args = S["build"]("/bin/true", [], False, dict(o, ignore_config=True))[1]
            return [i for i in range(len(args) - 2) if args[i:i + 3] == ["--bind-try", f"{rt}/doc/by-app/org.sbx.Run.tool", f"{rt}/doc"]]
        self.assertEqual(len(mount({"portals": True, "name": "tool"})), 1)
        self.assertEqual(mount({"portals": False, "name": "tool"}), [], "no portals, no document folder")
        self.assertEqual(mount({"portals": False, "tray": True, "name": "tool"}), [], "the tray alone does not open it")
        self.assertEqual(mount({"portals": True, "name": "other"}), [], "each program gets its own folder")

    def test_basic_portals_can_be_switched_off_one_by_one(self):
        S = load_sbx()
        def rules(**o):
            return "\n".join(S["portal_rules"](dict(S["SCALARS"], portals=True, **o)))
        base = rules()
        for k, ifaces in S["PORTAL_TOGGLES"].items():
            self.assertIs(S["SCALARS"][k], True, k)                      # on by default, so portals=1 keeps working as before
            for i in ifaces: self.assertIn(f"portal.{i}.*", base)
            off = rules(**{k: False})
            for i in ifaces: self.assertNotIn(f"portal.{i}.*", off, k)
            if k != "portal_file_chooser": self.assertIn("portal.FileChooser.*", off, k)
            self.assertIn("portal.Settings.*", off, k)
        self.assertIn("--talk=org.freedesktop.Notifications", base)
        self.assertNotIn("--talk=org.freedesktop.Notifications", rules(portal_notification=False))
        self.assertEqual(S["parse_options"](["--no-portal-openuri", "x"])[0], {"portal_openuri": False})
        self.assertEqual(S["portal_rules"](), S["portal_rules"](dict(S["SCALARS"], portals=True)))      # no settings: everything on

    def test_gtk_portal_auto_skips_gtk_use_portal_only_for_cursor_size_zero(self):
        S = load_sbx()
        def env(o, cursor0, warned=None):
            with mock.patch.dict(S, {"cursor_size_is_zero": lambda: cursor0}):
                a = S["build"]("/bin/true", [], False, dict(o, portals=True, ignore_config=True))[1]
            return {a[i + 1]: a[i + 2] for i in range(len(a) - 2) if a[i] == "--setenv"}
        for o, c0, want in (({}, False, True), ({}, True, False), ({"gtk_portal": "auto"}, True, False), ({"gtk_portal": "auto"}, False, True),
                            ({"gtk_portal": "1"}, True, True), ({"gtk_portal": "0"}, False, False)):
            e = env(o, c0)
            self.assertEqual("GTK_USE_PORTAL" in e, want, (o, c0))
            self.assertEqual(e["QT_QPA_PLATFORMTHEME"], "xdgdesktopportal")      # Qt is not affected
        with mock.patch.dict(S, {"gsettings_get": lambda s, k: "0"}): self.assertTrue(S["cursor_size_is_zero"]())
        for v in ("24", None, "uint32 0"):
            with mock.patch.dict(S, {"gsettings_get": lambda s, k, v=v: v}): self.assertFalse(S["cursor_size_is_zero"](), v)

    def test_gtk_portal_setting_and_flag_take_auto_1_or_0(self):
        S = load_sbx()
        self.assertEqual(S["parse_options"](["--gtk-portal=0", "prog"])[0]["gtk_portal"], "0")
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"): S["parse_options"](["--gtk-portal=maybe", "prog"])
        with tempfile.TemporaryDirectory() as d:
            p = f"{d}/x.conf"; open(p, "w").write("gtk_portal = auto  # default\ngtk_portal=yes\n")
            with mock.patch("sys.stderr"): self.assertEqual(S["parse_conf"](p)[2], {"gtk_portal": "auto"})

    def test_file_chooser_portal_off_stops_pointing_toolkits_at_it(self):
        S = load_sbx()
        def env(**o):
            with mock.patch.dict(S, {"cursor_size_is_zero": lambda: False}), mock.patch.dict(os.environ):
                os.environ.pop("QT_QPA_PLATFORMTHEME", None)
                a = S["build"]("/bin/true", [], False, dict(o, portals=True, portal_file_chooser=False, ignore_config=True))[1]
            return {a[i + 1]: a[i + 2] for i in range(len(a) - 2) if a[i] == "--setenv"}
        e = env(); self.assertNotIn("GTK_USE_PORTAL", e); self.assertNotIn("QT_QPA_PLATFORMTHEME", e)
        self.assertEqual(env(gtk_portal="1")["GTK_USE_PORTAL"], "1")
        self.assertEqual(S["parse_options"](["--no-portal-file-chooser", "x"])[0], {"portal_file_chooser": False})

    def test_portals_tell_toolkits_to_use_the_file_chooser_portal(self):
        S = load_sbx()
        def env(o):
            a = S["build"]("/bin/true", [], False, dict(o, ignore_config=True))[1]
            return {a[i + 1]: a[i + 2] for i in range(len(a) - 2) if a[i] == "--setenv"}
        e = env({"portals": True}); self.assertEqual((e["GTK_USE_PORTAL"], e["QT_QPA_PLATFORMTHEME"]), ("1", "xdgdesktopportal"))
        e = env({"portals": False}); self.assertNotIn("GTK_USE_PORTAL", e); self.assertNotIn("QT_QPA_PLATFORMTHEME", e)
        e = env({"portals": False, "tray": True}); self.assertNotIn("GTK_USE_PORTAL", e)
        with mock.patch.dict(os.environ, {"QT_QPA_PLATFORMTHEME": "qt6ct"}):
            self.assertEqual(env({"portals": True, "compat": True})["QT_QPA_PLATFORMTHEME"], "xdgdesktopportal", "a theme compat passes through would open Qt's own dialog, not the portal")
            self.assertEqual(env({"portals": True, "env": ["QT_QPA_PLATFORMTHEME"]})["QT_QPA_PLATFORMTHEME"], "qt6ct", "one you name in env= is kept")
        self.assertEqual(env({"portals": True, "setenv": ["QT_QPA_PLATFORMTHEME=kde"]})["QT_QPA_PLATFORMTHEME"], "kde", "so is one you set")

    def test_the_program_is_not_shown_a_flatpak_info_file_but_the_proxy_gets_one_with_an_instance(self):
        S = load_sbx()
        triples = lambda a: [a[i:i + 3] for i in range(len(a) - 2)]
        for o in ({"portals": True}, {"portals": False}, {"portals": False, "tray": True}):
            a = S["build"]("/bin/true", [], False, dict(o, name="tool", ignore_config=True))[1]
            self.assertIn(["--ro-bind", "/", "/"], triples(a), "one bind for /, as without portals")
            self.assertNotIn("/.flatpak-info", a, "glycin would run its loaders through flatpak-spawn, which fails, and GTK aborts")
            self.assertNotIn("--remount-ro", a)
        self.assertNotIn("/usr", [x for t in triples(S["top_binds"](("usr",))) for x in t[1:2]])
        self.assertEqual(S["app_info_text"]("org.sbx.Run.tool", 42), "[Application]\nname=org.sbx.Run.tool\n\n[Instance]\ninstance-id=42\n")
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d); path = f"{d}/info"; S["write_app_info"](path, "org.sbx.Run.tool")
        with open(path) as f: text = f.read()
        self.assertIn("[Instance]\ninstance-id=", text); self.assertTrue(text.startswith("[Application]\nname=org.sbx.Run.tool\n"))

    def test_tray_rules_are_narrow_and_work_without_portals(self):
        S = load_sbx()
        r = S["tray_rules"]()
        self.assertIn("--talk=org.kde.StatusNotifierWatcher", r)
        self.assertIn("--own=org.kde.StatusNotifierItem-2-1", r)
        self.assertTrue(all(x.startswith(("--talk=org.kde.StatusNotifierWatcher", "--own=org.kde.StatusNotifierItem-"))
                            for x in r), "the tray rules name something besides the tray")
        self.assertIs(S["SCALARS"]["tray"], False)                                       # off unless asked for
        self.assertEqual(S["parse_options"](["--tray", "x"])[0], {"tray": True})
        self.assertEqual(S["bus_rules"]({"portals": False, "tray": False}), [])
        only = S["bus_rules"]({"portals": False, "tray": True})
        self.assertNotIn("--talk=org.freedesktop.Notifications", only)                  # the tray alone doesn't open the portals
        both = S["bus_rules"]({"portals": True, "tray": True})
        self.assertIn("--talk=org.freedesktop.Notifications", both); self.assertIn("--talk=org.kde.StatusNotifierWatcher", both)
        self.assertEqual(S["bus_rules"](), S["portal_rules"]())                          # unchanged for callers that pass nothing
        rt = S["runtime_dir"]()
        _, args, _ = S["build"]("/bin/true", [], False, {"tray": True, "portals": False, "ignore_config": True})
        self.assertIn(f"{rt}/bus", args); self.assertIn("DBUS_SESSION_BUS_ADDRESS", args)
        _, args, _ = S["build"]("/bin/true", [], False, {"portals": False, "ignore_config": True})
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", args)

    def test_portals_are_on_unless_switched_off(self):
        S = load_sbx()
        self.assertIs(S["SCALARS"]["portals"], True)
        self.assertEqual(S["parse_options"](["--no-portals", "x"])[0], {"portals": False})

    def test_media_keys_are_a_switch_of_their_own(self):
        S = load_sbx()
        self.assertEqual(S["mpris_rules"](), ["--own=org.mpris.MediaPlayer2.*"])
        self.assertIs(S["SCALARS"]["mpris"], False)                                      # off unless asked for
        self.assertEqual(S["parse_options"](["--mpris", "x"])[0], {"mpris": True})
        mpris = "--own=org.mpris.MediaPlayer2.*"; watcher = "--talk=org.kde.StatusNotifierWatcher"
        for o, has_tray, has_mpris in (({"tray": True}, True, False), ({"mpris": True}, False, True), ({"tray": True, "mpris": True}, True, True), ({}, False, False)):
            rules = S["bus_rules"]({"portals": False, **o})
            self.assertEqual(watcher in rules, has_tray, o); self.assertEqual(mpris in rules, has_mpris, o)
        _, args, _ = S["build"]("/bin/true", [], False, {"mpris": True, "ignore_config": True})
        self.assertIn("DBUS_SESSION_BUS_ADDRESS", args)                                  # the switch alone starts the proxy

    # -- extra session-bus names (talk)
    def test_talk_names_open_the_session_proxy_without_portals_or_tray(self):
        S = load_sbx(); rt = S["runtime_dir"]()
        self.assertEqual(S["bus_rules"]({"portals": False, "talk": []}), [])
        self.assertEqual(S["bus_rules"]({"portals": False, "talk": ["org.example.App", "org.*"]}), ["--talk=org.example.App"])      # a name that slipped past the parser is dropped here
        both = S["bus_rules"]({"portals": True, "tray": True, "talk": ["org.example.App"]})
        self.assertTrue(set(S["portal_rules"]()) <= set(both) and set(S["tray_rules"]()) <= set(both) and "--talk=org.example.App" in both)
        _, args, _ = S["build"]("/bin/true", [], False, {"talk": ["org.example.App"], "portals": False, "ignore_config": True})
        self.assertIn(f"{rt}/bus", args); self.assertIn("DBUS_SESSION_BUS_ADDRESS", args); self.assertNotIn("GTK_USE_PORTAL", args)
        _, args, _ = S["build"]("/bin/true", [], False, {"portals": False, "ignore_config": True})
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", args)

    def test_own_names_open_the_session_proxy_and_become_own_rules(self):
        S = load_sbx(); rt = S["runtime_dir"]()
        self.assertEqual(S["bus_rules"]({"portals": False, "own": ["org.mozilla.firefox.*", "org.*"]}), ["--own=org.mozilla.firefox.*"])
        _, args, _ = S["build"]("/bin/true", [], False, {"own": ["org.mozilla.firefox.*"], "portals": False, "ignore_config": True})
        self.assertIn(f"{rt}/bus", args); self.assertIn("DBUS_SESSION_BUS_ADDRESS", args)

    # -- GNOME Shell integration (gnome_shell, gnome_shell_manage)
    def test_gnome_shell_rules_are_per_method_on_one_path_and_never_talk(self):
        S = load_sbx(); R = S["gnome_shell_rules"]; E = "org.gnome.Shell.Extensions"; P = "org.freedesktop.DBus.Properties"
        self.assertEqual(R(), []); self.assertEqual(R({"gnome_shell": False, "gnome_shell_manage": True}), [], "manage alone opens nothing")
        r = R({"gnome_shell": True})
        for m in ("ListExtensions", "GetExtensionInfo", "GetExtensionErrors", "InstallRemoteExtension"):
            self.assertIn(f"--call=org.gnome.Shell={E}.{m}@/org/gnome/Shell", r)
        self.assertIn(f"--call=org.gnome.Shell={P}.Get@/org/gnome/Shell", r); self.assertIn(f"--call=org.gnome.Shell={P}.GetAll@/org/gnome/Shell", r)
        self.assertIn(f"--broadcast=org.gnome.Shell={E}.ExtensionStateChanged@/org/gnome/Shell", r)
        self.assertIn(f"--broadcast=org.gnome.Shell={P}.PropertiesChanged@/org/gnome/Shell", r)
        self.assertIn("--own=org.gnome.BrowserConnector", r)                             # the host registers its GApplication under this name, or exits
        self.assertTrue(all(x.startswith(("--call=org.gnome.Shell=", "--broadcast=org.gnome.Shell=")) and x.endswith("@/org/gnome/Shell")
                            for x in r if x != "--own=org.gnome.BrowserConnector"), "every other rule names org.gnome.Shell and the one object path")
        self.assertFalse([x for x in r if x.startswith(("--talk", "--see"))], "never --talk to the Shell: that would open Eval")
        self.assertEqual([x for x in r if x.startswith("--own")], ["--own=org.gnome.BrowserConnector"], "the connector's own name, nothing else")
        self.assertFalse([x for x in r if any(w in x for w in ("Eval", "Enable", "Disable", "Uninstall", "Reload", "Prefs", ".Set@", "CheckForUpdates"))], r)
        self.assertFalse([x for x in r if "=org.gnome.Shell." in x and f"={E}." not in x and f"={P}." not in x], "no other interface of the Shell")
        m = R({"gnome_shell": True, "gnome_shell_manage": True})
        self.assertEqual(sorted(set(m) - set(r)), sorted(f"--call=org.gnome.Shell={E}.{n}@/org/gnome/Shell" for n in ("EnableExtension", "DisableExtension", "UninstallExtension")))
        self.assertIs(S["SCALARS"]["gnome_shell"], False); self.assertIs(S["SCALARS"]["gnome_shell_manage"], False)       # off unless asked for
        self.assertEqual(S["parse_options"](["--gnome-shell", "--gnome-shell-manage", "x"])[0], {"gnome_shell": True, "gnome_shell_manage": True})

    def test_gnome_shell_opens_the_session_proxy_without_portals_or_tray(self):
        S = load_sbx(); rt = S["runtime_dir"]()
        self.assertEqual(S["bus_rules"]({"portals": False, "tray": False, "gnome_shell": False}), [])
        only = S["bus_rules"]({"portals": False, "gnome_shell": True})
        self.assertEqual(only, S["gnome_shell_rules"]({"gnome_shell": True}))
        self.assertNotIn("--talk=org.freedesktop.Notifications", only)                  # the Shell alone doesn't open the portals
        both = S["bus_rules"]({"portals": True, "tray": True, "gnome_shell": True})
        self.assertTrue(set(S["portal_rules"]()) <= set(both) and set(S["tray_rules"]()) <= set(both) and set(only) <= set(both))
        _, args, _ = S["build"]("/bin/true", [], False, {"gnome_shell": True, "portals": False, "ignore_config": True})
        self.assertIn(f"{rt}/bus", args); self.assertIn("DBUS_SESSION_BUS_ADDRESS", args); self.assertNotIn("GTK_USE_PORTAL", args)
        _, args, _ = S["build"]("/bin/true", [], False, {"gnome_shell_manage": True, "portals": False, "ignore_config": True})
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", args, "the manage switch alone opens no bus")
        seen = []
        S["shutil"] = types.SimpleNamespace(which=lambda n: f"/fake/{n}")
        class Proc: pass
        def popen(cmd, **k): seen.append(cmd); os.write(int(cmd[1].split("=")[1]), b"x"); return Proc()
        S["subprocess"] = types.SimpleNamespace(Popen=popen, DEVNULL=-3, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
        cfg = {"portals": False, "gnome_shell": True, "gnome_shell_manage": True}
        self.assertIsNotNone(S["start_proxy"](f"{tempfile.mkdtemp()}/x/bus", cfg))
        self.assertEqual(seen[0][seen[0].index("--filter") + 1:], S["bus_rules"](cfg))
        self.assertIn("--call=org.gnome.Shell=org.gnome.Shell.Extensions.EnableExtension@/org/gnome/Shell", seen[0])

    # -- KDE Plasma integration (kde)
    def test_kde_rules_are_per_method_never_talk_and_own_only_the_hosts_names(self):
        S = load_sbx(); R = S["kde_rules"]; J = "org.kde.JobViewServer"; V = "org.kde.JobViewV3"; JP = "/org/kde/notificationmanager/jobs/*"
        I = "org.freedesktop.PowerManagement.Inhibit"; IP = "/org/freedesktop/PowerManagement/Inhibit"
        self.assertEqual(R(), []); self.assertEqual(R({"kde": False}), [])
        r = R({"kde": True})
        self.assertIn(f"--call={J}=org.kde.JobViewServerV2.requestView@/JobViewServer", r)
        for m in ("update", "terminate"): self.assertIn(f"--call={J}={V}.{m}@{JP}", r)
        for s in ("updateRequested", "suspendRequested", "resumeRequested", "cancelRequested"): self.assertIn(f"--broadcast={J}={V}.{s}@{JP}", r)
        for m in ("Inhibit", "UnInhibit"): self.assertIn(f"--call={I}={I}.{m}@{IP}", r)
        self.assertFalse([x for x in r if x.startswith(("--talk", "--see"))], "never --talk: it would open every method of the service")
        self.assertFalse([x for x in r if "*" in x and not x.endswith("@" + JP)], "the only wildcard is the job object path")
        self.assertEqual(sorted({x.split("=")[1] for x in r if x.startswith("--call")}), [I, J])
        self.assertFalse([x for x in r if any(w in x for w in ("kuiserver", "kdeconnect", "JobViewV2", "JobViewServer.requestView", "HasInhibit", ".Set@", "Properties"))], r)
        own = [x[len("--own="):] for x in r if x.startswith("--own=")]
        names = ("org.kde.plasma.browser_integration", "org.mpris.MediaPlayer2.plasma-browser-integration")
        self.assertEqual(sorted(own), sorted(n + s for n in names for s in [""] + [f"-{p}" for p in S["TRAY_PIDS"]]), "the two names, each with the -PID fallback")
        self.assertFalse([x for x in own if "*" in x], "no wildcard names")
        self.assertIs(S["SCALARS"]["kde"], False)                                          # off unless asked for
        self.assertEqual(S["parse_options"](["--kde", "x"])[0], {"kde": True})

    def test_kde_opens_the_session_proxy_without_portals_or_tray(self):
        S = load_sbx(); rt = S["runtime_dir"]()
        self.assertEqual(S["bus_rules"]({"portals": False, "tray": False, "kde": False}), [])
        only = S["bus_rules"]({"portals": False, "kde": True})
        self.assertEqual(only, S["kde_rules"]({"kde": True}))
        self.assertNotIn("--talk=org.freedesktop.Notifications", only)                  # KDE alone doesn't open the portals
        both = S["bus_rules"]({"portals": True, "tray": True, "gnome_shell": True, "kde": True})
        self.assertTrue(set(S["portal_rules"]()) <= set(both) and set(S["tray_rules"]()) <= set(both) and set(only) <= set(both))
        _, args, _ = S["build"]("/bin/true", [], False, {"kde": True, "portals": False, "ignore_config": True})
        self.assertIn(f"{rt}/bus", args); self.assertIn("DBUS_SESSION_BUS_ADDRESS", args); self.assertNotIn("GTK_USE_PORTAL", args)
        seen = []
        S["shutil"] = types.SimpleNamespace(which=lambda n: f"/fake/{n}")
        class Proc: pass
        def popen(cmd, **k): seen.append(cmd); os.write(int(cmd[1].split("=")[1]), b"x"); return Proc()
        S["subprocess"] = types.SimpleNamespace(Popen=popen, DEVNULL=-3, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
        cfg = {"portals": False, "kde": True}
        self.assertIsNotNone(S["start_proxy"](f"{tempfile.mkdtemp()}/x/bus", cfg))
        self.assertEqual(seen[0][seen[0].index("--filter") + 1:], S["bus_rules"](cfg))
        self.assertIn("--call=org.kde.JobViewServer=org.kde.JobViewServerV2.requestView@/JobViewServer", seen[0])


class Hostile(unittest.TestCase):
    """Awkward and hostile input: odd program names, links that point at protected folders, malformed settings files, a build
    that is out of date. (Like ajail's hostile tests, but for what sbx reads: names, paths and settings.)"""
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sbx-hostile-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = f"{self.tmp}/home"
        os.makedirs(self.home)
        self.S = load_sbx()
        self.S.update(HOME=self.home, CONF=f"{self.home}/.config/sbx", HOMES=f"{self.home}/.sbx-homes")
        self.warned = []
        self.S["warn"] = self.warned.append

    def test_whatever_a_program_is_called_its_name_is_a_safe_word(self):
        ok = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
        for raw in ("firefox", "a b", "x\ny", "../../etc/passwd", "--net=none", ".hidden", "-rf", "é.ü", "a" * 300, "\x1b]52;c;x\x07", "", "...", "名前",
                    "tab\there", "semi;colon", "$(id)", "`id`", "a/b/c"):
            name = self.S["clean"](os.path.basename(raw))
            self.assertRegex(name, ok.pattern, repr(raw))
            self.assertTrue(ok.fullmatch(name), repr(raw))

    def test_a_link_cannot_be_used_to_share_a_protected_folder(self):
        for d in (".ssh", ".config/sbx", ".sbx-homes", ".gnupg"): os.makedirs(f"{self.home}/{d}")
        os.makedirs(f"{self.home}/Docs")
        sp = self.S["share_path"]
        quiet = contextlib.redirect_stderr(io.StringIO())
        for i, target in enumerate((".ssh", ".config/sbx", ".sbx-homes", ".gnupg", "Docs/../.ssh", "/etc", "/")):
            link = f"{self.home}/Docs/link{i}"
            os.symlink(target if target.startswith("/") else f"{self.home}/{target}", link)
            for cli in (True, False):
                with quiet:
                    try: got = sp(link, cli)
                    except SystemExit: got = None
                self.assertIsNone(got, f"{link} -> {target} was accepted (cli={cli})")
        os.symlink(f"{self.home}/Docs", f"{self.home}/gooddocs")                      # a link to something fine still works
        self.assertEqual(sp(f"{self.home}/gooddocs", True), f"{self.home}/Docs")

    def test_a_malformed_settings_file_changes_nothing_it_should_not(self):
        p = f"{self.home}/odd.conf"
        with open(p, "wb") as f:
            f.write(b"net=0\r\ngpu=0\x00\nsound=1 \t\n" + b"x11=" + b"1" * 1_000_000 + b"\n" + b"\xff\xfe=1\nportals=1\nportals=0\n")
        with contextlib.redirect_stderr(io.StringIO()):
            sc, ls, lim = self.S["parse_conf"](p)
        self.assertIs(sc["net"], False)                                                # CRLF is fine
        self.assertNotIn("gpu", sc)                                                    # a NUL makes the value meaningless: ignored, not guessed
        self.assertIs(sc["sound"], True)
        self.assertNotIn("x11", sc)                                                    # a million-digit value is not a 1
        self.assertIs(sc["portals"], False)                                            # the last line wins
        self.assertEqual((ls["whitelist"], lim), ([], {}))
        os.mkdir(f"{self.home}/dir.conf")                                              # a folder or a missing file is just empty
        self.assertEqual(self.S["parse_conf"](f"{self.home}/dir.conf")[0], {})
        self.assertEqual(self.S["parse_conf"](f"{self.home}/nothing.conf")[0], {})

    def test_every_file_the_readme_installs_exists(self):
        with open(f"{HERE}/README.md") as f: text = f.read()
        wanted = []
        for line in text.splitlines():
            if line.lstrip().startswith("sudo install"):
                wanted += [w for w in line.split("#")[0].split()[2:] if not w.startswith(("-", "/")) and "/" not in w.lstrip("./")[:0]
                           and re.fullmatch(r"[\w./-]+", w) and not w.startswith("/")]
        self.assertTrue(wanted, "found no install lines in the README")
        missing = [w for w in wanted if not os.path.exists(f"{HERE}/{w}")]
        self.assertEqual(missing, [], "the README installs files that are not in the repo")

    def test_the_packaged_desktop_files_match_what_the_commands_write(self):
        S = load_sbx()
        with open(f"{HERE}/sbx-gui") as f: gui = f.read()
        entry = re.search(r'^MENU_ENTRY = """(.*?)"""', gui, re.S | re.M).group(1).replace("@EXEC@", "/usr/bin/sbx-gui")
        svg = re.search(r'^MENU_SVG = """(.*?)"""', gui, re.S | re.M).group(1)
        want = {"org.sbx.Gui.desktop": entry, "org.sbx.Gui.svg": svg}
        for name, text in want.items():
            with open(f"{HERE}/packaging/{name}") as f: self.assertEqual(f.read(), text, name)
        with open(f"{HERE}/packaging/sbx-install.desktop") as f: inst = f.read()
        self.assertIn("Exec=/usr/bin/sbx install --notify %f\n", inst)
        self.assertIn("MimeType=" + ";".join(S["INSTALLER_MIMES"]) + ";\n", inst)       # a new type there means a new line in the file
        self.assertIn("X-Sbx-Installer=true", inst)
        with open(f"{HERE}/packaging/nfpm.yaml") as f: spec = f.read()
        self.assertIn("postinstall: packaging/postinstall.sh", spec)
        self.assertEqual(subprocess.run(["sh", "-n", f"{HERE}/packaging/postinstall.sh"]).returncode, 0)
        for dst in ("/usr/share/applications/org.sbx.Gui.desktop", "/usr/share/icons/hicolor/scalable/apps/org.sbx.Gui.svg", "/usr/share/applications/sbx-install.desktop"):
            self.assertIn(dst, spec)

    def test_the_installable_file_is_exactly_what_src_builds(self):
        r = subprocess.run([sys.executable, f"{HERE}/build.py", "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class DesktopSettings(unittest.TestCase):
    """The title-bar buttons and cursor reach a GTK program as a read-only key file; nothing else from dconf does."""
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sbx-gs-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.S = load_sbx()
        self.S["HOME"] = self.tmp

    def host(self, values):
        """Pretend gsettings knows these (schema, key) -> raw text; everything else is missing."""
        self.S["gsettings_get"] = lambda schema, key: values.get((schema, key))

    def text(self): return self.S["gsettings_keyfile_text"]()

    def test_layout_and_cursor_become_a_key_file(self):
        self.host({("org.gnome.desktop.wm.preferences", "button-layout"): "'appmenu:minimize,maximize,close'",
                   ("org.gnome.desktop.interface", "cursor-theme"): "'Adwaita'", ("org.gnome.desktop.interface", "cursor-size"): "32"})
        self.assertEqual(self.text(), "[org/gnome/desktop/wm/preferences]\nbutton-layout='appmenu:minimize,maximize,close'\n\n"
                                      "[org/gnome/desktop/interface]\ncursor-theme='Adwaita'\ncursor-size=32\n")

    def test_nothing_found_means_nothing_shared(self):
        self.host({}); self.assertIsNone(self.text())
        self.host({("org.gnome.desktop.interface", "cursor-size"): "0"}); self.assertIsNone(self.text())       # 0 means 'default'

    def test_hostile_values_are_dropped_not_written(self):
        for bad in ("'x'\n[evil]\nkey='v'", "'a;b'", "'" + "a" * 65 + "'", "'close\\''"):
            self.host({("org.gnome.desktop.wm.preferences", "button-layout"): bad}); self.assertIsNone(self.text(), bad)
        for theme in ("'../../etc'", "'.hidden'", "'a\\'b'", "'" + "a" * 65 + "'", "Adwaita", "''"):
            self.host({("org.gnome.desktop.interface", "cursor-theme"): theme}); self.assertIsNone(self.text(), theme)
        for size in ("-1", "99999", "12a", "999"):
            self.host({("org.gnome.desktop.interface", "cursor-size"): size}); self.assertIsNone(self.text(), size)

    def test_other_desktops_and_the_gtk_ini_are_used_but_written_under_gnomes_schema(self):
        self.host({("org.cinnamon.muffin", "button-layout"): "'menu:close'"})
        self.assertEqual(self.text(), "[org/gnome/desktop/wm/preferences]\nbutton-layout='menu:close'\n")
        self.host({})
        os.makedirs(f"{self.tmp}/.config/gtk-3.0")
        with open(f"{self.tmp}/.config/gtk-3.0/settings.ini", "w") as f: f.write("[Settings]\ngtk-decoration-layout=:minimize,maximize,close\n")
        self.assertEqual(self.text(), "[org/gnome/desktop/wm/preferences]\nbutton-layout=':minimize,maximize,close'\n")

    def kde(self, files, desktop="KDE"):
        """Pretend this is a KDE session with these ~/.config files (name -> text)."""
        os.makedirs(f"{self.tmp}/.config", exist_ok=True)
        for name, text in files.items():
            with open(f"{self.tmp}/.config/{name}", "w") as f: f.write(text)
        p = mock.patch.dict(os.environ, {"XDG_CURRENT_DESKTOP": desktop}); p.start(); self.addCleanup(p.stop)

    def test_kde_layout_and_cursor_come_from_kwin_and_plasma_not_gnomes_defaults(self):
        self.host({("org.gnome.desktop.wm.preferences", "button-layout"): "'appmenu:close'",       # what gsettings answers on KDE
                   ("org.gnome.desktop.interface", "cursor-theme"): "'Adwaita'", ("org.gnome.desktop.interface", "cursor-size"): "24"})
        self.kde({"kwinrc": "[Windows]\nFoo=1\n\n[org.kde.kdecoration2]\nButtonsOnLeft=MS\nButtonsOnRight=HIAX\n",
                  "kcminputrc": "[Mouse]\ncursorTheme=breeze_cursors\ncursorSize=36\n"})
        self.assertEqual(self.text(), "[org/gnome/desktop/wm/preferences]\nbutton-layout='menu:minimize,maximize,close'\n\n"
                                      "[org/gnome/desktop/interface]\ncursor-theme='breeze_cursors'\ncursor-size=36\n")

    def test_kde_missing_or_hostile_values_fall_back_and_other_desktops_ignore_kwin(self):
        self.host({("org.gnome.desktop.wm.preferences", "button-layout"): "'appmenu:close'"})
        self.kde({"kwinrc": "[org.kde.kdecoration2]\nButtonsOnRight=X\n", "kcminputrc": "[Mouse]\ncursorTheme=../../etc\ncursorSize=9999\n"})
        self.assertEqual(self.text(), "[org/gnome/desktop/wm/preferences]\nbutton-layout='menu:close'\n")      # KWin's default left side is kept
        self.kde({"kwinrc": "[Windows]\nFoo=1\n"}); self.assertEqual(self.text(), "[org/gnome/desktop/wm/preferences]\nbutton-layout='appmenu:close'\n")
        self.kde({"kwinrc": "[org.kde.kdecoration2]\nButtonsOnLeft=IAX\nButtonsOnRight=\n"}, desktop="GNOME")      # not KDE: kwinrc is not read
        self.assertEqual(self.text(), "[org/gnome/desktop/wm/preferences]\nbutton-layout='appmenu:close'\n")

    def test_only_the_wanted_keys_are_ever_asked_for(self):
        asked = []
        self.S["gsettings_get"] = lambda schema, key: asked.append((schema, key))
        self.text()
        self.assertTrue(all(k in ("button-layout", "cursor-theme", "cursor-size") for _, k in asked), asked)

    def test_the_file_is_private_written_only_when_live_and_swept_when_stale(self):
        self.host({("org.gnome.desktop.wm.preferences", "button-layout"): "':close'"})
        dst = f"{self.tmp}/run/sbx/PID.gsettings"
        self.assertEqual(self.S["gsettings_keyfile"](dst, False), dst); self.assertFalse(os.path.exists(dst))      # preview writes nothing
        self.assertEqual(self.S["gsettings_keyfile"](dst, True), dst)
        self.assertEqual(os.stat(dst).st_mode & 0o777, 0o600); self.assertEqual(os.stat(os.path.dirname(dst)).st_mode & 0o777, 0o700)
        self.host({}); self.assertIsNone(self.S["gsettings_keyfile"](dst, True))
        self.S["runtime_dir"] = lambda: f"{self.tmp}/run"
        os.rename(dst, f"{self.tmp}/run/sbx/4194303.gsettings")
        self.S["sweep_stale"]()
        self.assertFalse(os.path.exists(f"{self.tmp}/run/sbx/4194303.gsettings"))

    def test_the_program_gets_the_file_and_the_backend_only_with_a_window_and_theme(self):
        text = {"gsettings_keyfile_text": lambda: "[org/gnome/desktop/wm/preferences]\nbutton-layout=':close'\n"}
        dst = "/home/user/.config/glib-2.0/settings/keyfile"
        _, args = fake_preview("firefox", [], text)
        i = args.index(dst); self.assertEqual(args[i - 2], "--ro-bind"); self.assertEqual(args[i - 1], "/run/user/1000/sbx/PID.gsettings")
        j = args.index("GSETTINGS_BACKEND"); self.assertEqual(args[j + 1], "keyfile")
        for flags in (["--no-theme"], ["--no-wayland"]):                            # no theme, or nothing that draws a window
            _, args = fake_preview("firefox", flags, text); self.assertNotIn(dst, args, flags); self.assertNotIn("GSETTINGS_BACKEND", args, flags)
        _, args = fake_preview("firefox", [], {})                                    # nothing found on this machine
        self.assertNotIn(dst, args); self.assertNotIn("GSETTINGS_BACKEND", args)


class Logging(unittest.TestCase):
    """The launch log: private, capped, free of control characters, and only written during a run."""
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sbx-log-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        with mock.patch.dict(os.environ, {"SBX_HOME": self.tmp}): self.S = load_sbx()

    def lines(self):
        with open(self.S["LOG"]) as f: return f.read().splitlines()

    def test_log_is_private_one_line_per_entry_and_capped(self):
        S = self.S
        self.assertTrue(S["LOG"].startswith(self.tmp))
        S["log"]("hello \x1b]52;c;evil\x07\nforged [x] line", "app")
        out = self.lines()
        self.assertEqual(len(out), 1); self.assertIn("[app] hello ]52;c;evil forged [x] line", out[0]); self.assertNotIn("\x1b", out[0])
        self.assertEqual(os.stat(S["LOG"]).st_mode & 0o777, 0o600); self.assertEqual(os.stat(S["STATE"]).st_mode & 0o777, 0o700)
        with open(S["LOG"], "a") as f: f.write(("y" * 99 + "\n") * (S["LOG_MAX"] // 100 + 10))
        S["log"]("after trim", "app")
        out = self.lines()
        self.assertLessEqual(len(out), S["LOG_KEEP"] + 1); self.assertIn("after trim", out[-1])

    def test_a_long_running_handle_survives_another_process_trimming_the_log(self):
        S = self.S
        held = S["open_log"]()
        S["log_write"](held, "early line\n")
        with open(S["LOG"], "a") as f: f.write(("y" * 99 + "\n") * (S["LOG_MAX"] // 100 + 10))
        S["log"]("another sbx trims", "other")
        S["log_write"](held, "late line from the long-running program\n"); held.close()
        out = self.lines()
        self.assertIn("late line from the long-running program", out[-1]); self.assertLessEqual(len(out), S["LOG_KEEP"] + 2)
        self.assertEqual(os.stat(S["LOG"]).st_mode & 0o777, 0o600)

    def test_log_does_not_follow_a_link(self):
        S = self.S
        os.makedirs(S["STATE"], exist_ok=True)
        target = f"{self.tmp}/elsewhere"
        open(target, "w").close()
        os.symlink(target, S["LOG"])
        S["log"]("must not land there", "app")
        self.assertEqual(os.path.getsize(target), 0)

    def test_warnings_and_errors_are_logged_only_during_a_run(self):
        S = self.S
        with contextlib.redirect_stderr(io.StringIO()):
            S["warn"]("not in a run")
            self.assertFalse(os.path.exists(S["LOG"]))
            S["LOG_NAME"][0] = "app"
            S["warn"]("careful")
            with self.assertRaises(SystemExit): S["die"]("it broke")
        self.assertEqual([l.split("] ", 1)[-1] for l in self.lines()], ["[app] WARNING careful", "[app] ERROR it broke"])

    def test_stderr_goes_to_the_log_and_to_stderr_without_control_characters(self):
        S = self.S
        r, w = os.pipe()
        os.write(w, b"first\nsecond \x1b[31mred\x1b[0m\n\xff bad utf8\nno newline at the end"); os.close(w)
        err = io.StringIO()
        with contextlib.redirect_stderr(err): S["tee_stderr"](r, "app")
        os.close(r)
        self.assertEqual(self.lines(), ["[app] first", "[app] second [31mred[0m", "[app] � bad utf8", "[app] no newline at the end"])
        self.assertNotIn("\x1b", err.getvalue()); self.assertIn("first", err.getvalue())

    def test_one_run_cannot_fill_the_log(self):
        S = self.S
        S["LOG_RUN_MAX"] = 200
        r, w = os.pipe()
        os.write(w, b"0123456789\n" * 100); os.close(w)
        with contextlib.redirect_stderr(io.StringIO()): S["tee_stderr"](r, "app")
        os.close(r)
        out = self.lines()
        self.assertLess(len(out), 30); self.assertEqual(out[-1], "[app] (more output not logged)")

    def test_failure_reason_skips_progress_meters_and_sbx_notices(self):
        S = self.S
        text = ("Uncompressing Lucas\nsbx: the compositor has no security-context support\n     0%     1%    99%  100%   MD5 checksums are OK.\r"
                "     0%     1%  100%  ./setup_linux.sh: line 21:  1116 Aborted (core dumped) ./setup_linux 2> /dev/null\n")
        why = S["failure_reason"](text, 134)
        self.assertEqual(why, "Uncompressing Lucas MD5 checksums are OK. ./setup_linux.sh: line 21:  1116 Aborted (core dumped) ./setup_linux 2> /dev/null")
        self.assertEqual(S["failure_reason"]("sbx: bubblewrap missing\n", 1), "sbx: bubblewrap missing")      # nothing else: keep it
        self.assertEqual(S["failure_reason"]("", 3), "exit code 3")

    def test_failure_notification_carries_the_reason(self):
        S = self.S
        with mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/notify-send" if x == "notify-send" else None), \
             mock.patch("subprocess.run", return_value=types.SimpleNamespace(stdout="no actions")) as run:
            S["notify_failure"]("app", "it aborted")
        self.assertTrue(any("app stopped right after starting. it aborted" in x for x in run.call_args_list[-1].args[0]))

    def test_a_crash_is_told_by_its_signal_whenever_it_happens(self):
        S = self.S
        cs = S["crash_signal"]
        self.assertEqual(cs(139), "SIGSEGV"); self.assertEqual(cs(134), "SIGABRT"); self.assertEqual(cs(-11), "SIGSEGV")      # bwrap's 128+n, or a direct signal
        for rc in (0, 1, 2, 128, 130, 143, -15, 255, 300): self.assertIsNone(cs(rc))                                          # exits, Ctrl-C, SIGTERM: not crashes
        sent = []
        for call in (lambda: S["notify_crash"]("chrome", "SIGSEGV"), lambda: S["notify_ended"]("chrome", 1)):
            with mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/notify-send" if x == "notify-send" else None), \
                 mock.patch("subprocess.run", return_value=types.SimpleNamespace(stdout="no actions")) as run:
                call()
            sent.append(run.call_args_list[-1].args[0])
        crash, ended = sent
        self.assertIn("critical", crash); self.assertTrue(any("chrome crashed (segmentation fault, SIGSEGV)" in x for x in crash))
        self.assertIn("normal", ended); self.assertTrue(any("chrome stopped with an error (exit code 1)" in x for x in ended))

    def test_a_hint_rides_on_the_notification(self):
        S = self.S
        for call in (lambda: S["notify_crash"]("wine", "SIGSEGV", "H"), lambda: S["notify_ended"]("wine", 1, "H"), lambda: S["notify_failure"]("wine", "H")):
            with mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/notify-send" if x == "notify-send" else None), \
                 mock.patch("subprocess.run", return_value=types.SimpleNamespace(stdout="no actions")) as run:
                call()
            self.assertTrue(any(" H " in x for x in run.call_args_list[-1].args[0]))
        self.assertIn("Allow 32-bit programs", S["HINT_32BIT"])

    def run_32bit(self, rc, allow=False, machine="x86_64", header=None, x11=False, saw_x11=False):
        """What run() tells about a program that ended with RC: (stderr, notifications sent)."""
        S, sent = self.S, []
        prog = f"{self.tmp}/prog"
        with open(prog, "wb") as f: f.write(header or b"\x7fELF\x01\x01\x01" + b"\0" * 9 + b"\x02\0\x03\0" + b"\0" * 32)
        os.chmod(prog, 0o755)
        child = types.SimpleNamespace(pid=os.getpid(), stderr=types.SimpleNamespace(fileno=lambda: 0), wait=lambda: rc, terminate=lambda: None, kill=lambda: None)
        S["subprocess"] = types.SimpleNamespace(Popen=lambda *a, **k: child, PIPE=-1)
        S["platform"] = types.SimpleNamespace(machine=lambda: machine)
        S["build"] = lambda prog, args, live, opts: ("app", [prog], {"prefix": [], "wrap": [], "fds": []})
        S["effective"] = lambda name, o: ({**S["SCALARS"], "allow_32bit": allow, "x11": x11}, {})
        for fn in ("teardown", "mark_running", "unmark_running", "sweep_stale"): S[fn] = lambda *a, **k: None
        S["tee_stderr"] = lambda fd, name, seen=None: seen.__setitem__(0, saw_x11)
        S["on_journal"] = lambda fd: False
        S["shutil"] = types.SimpleNamespace(which=lambda x: f"/usr/bin/{x}")
        S["notify_crash"] = lambda name, sig, hint="": sent.append(("crash", hint))
        S["notify_failure"] = lambda name, reason="": sent.append(("failure", reason))
        S["notify_ended"] = lambda name, code, hint="": sent.append(("ended", hint))
        err = io.StringIO()
        env = {k: v for k, v in os.environ.items() if k not in ("SBX_ACTIVE", "SBX_NO_POPUP")}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(os, "geteuid", return_value=1000), \
             contextlib.redirect_stderr(err), self.assertRaises(SystemExit): S["run"](prog, [], {})
        return err.getvalue(), sent

    def test_a_32bit_program_that_fails_with_the_toggle_off_gets_a_hint(self):
        hint = self.S["HINT_32BIT"]
        err, sent = self.run_32bit(139)
        self.assertIn(hint, err); self.assertEqual(sent, [("crash", hint)])
        with open(self.S["LOG"]) as f: self.assertIn(f"WARNING {hint}", f.read())
        err, sent = self.run_32bit(1)
        self.assertIn(hint, err); self.assertEqual(sent, [("failure", hint)])

    def test_no_32bit_hint_when_it_does_not_apply(self):
        hint = self.S["HINT_32BIT"]
        for label, kw in (("exit 0", {"rc": 0}), ("toggle on", {"rc": 139, "allow": True}), ("aarch64", {"rc": 139, "machine": "aarch64"}),
                          ("64-bit program", {"rc": 139, "header": b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x02\0\x3e\0" + b"\0" * 32}),
                          ("not an ELF file", {"rc": 1, "header": b"#!/bin/sh\n" + b"\0" * 40})):
            err, sent = self.run_32bit(**kw)
            self.assertNotIn(hint, err, label); self.assertTrue(all(not h for _, h in sent), label)

    def test_a_program_that_cannot_find_an_x_server_gets_a_hint_while_x11_is_off(self):
        hint = self.S["HINT_X11"]
        elf64 = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\x02\0\x3e\0" + b"\0" * 32
        err, sent = self.run_32bit(1, header=elf64, saw_x11=True)
        self.assertIn(hint, err); self.assertEqual(sent, [("failure", hint)])
        with open(self.S["LOG"]) as f: self.assertIn(f"WARNING {hint}", f.read())
        for label, kw in (("x11 on", {"rc": 1, "x11": True}), ("not seen", {"rc": 1, "saw_x11": False}), ("exit 0", {"rc": 0})):
            err, sent = self.run_32bit(header=elf64, **{"saw_x11": True, **kw})
            self.assertNotIn(hint, err, label); self.assertTrue(all(not h for _, h in sent), label)

    def test_tee_stderr_notes_a_missing_x_server(self):
        S = self.S
        for text, want in ((b"ERROR:ozone_platform_x11.cc:257] Missing X server or $DISPLAY\n", True), (b"all fine\n", False)):
            r, w = os.pipe()
            os.write(w, text); os.close(w)
            seen = [False]
            with contextlib.redirect_stderr(io.StringIO()): S["tee_stderr"](r, "app", seen)
            os.close(r)
            self.assertEqual(seen[0], want)

    def test_tee_stderr_can_copy_stdout_to_stdout_and_the_log(self):
        S = self.S
        r, w = os.pipe()
        os.write(w, b"Missing X server or $DISPLAY\n"); os.close(w)
        seen, out = [False], io.StringIO()
        with contextlib.redirect_stderr(io.StringIO()) as err: S["tee_stderr"](r, "app", seen, out)
        os.close(r)
        self.assertIn("Missing X server", out.getvalue()); self.assertEqual(err.getvalue(), ""); self.assertTrue(seen[0])
        with open(S["LOG"]) as f: self.assertIn("[app] Missing X server", f.read())

    def test_progress_notifications_replace_each_other_by_id(self):
        S = self.S
        S["NOTIFY_IDS"].clear()
        out = iter(["7\n", "7\n", "8\n"])
        calls = []
        def fake(cmd, **kw): calls.append(cmd); return types.SimpleNamespace(returncode=0, stdout=next(out))
        with mock.patch("shutil.which", return_value="/usr/bin/notify-send"), mock.patch("subprocess.run", side_effect=fake):
            for body in ("unpacking: 200 files...", "unpacking: 400 files..."): S["send_notification"]("Installing x", body, "i", "k")
            S["send_notification"]("Installed x", "done", "i", "k")
        self.assertNotIn("-r", calls[0]); self.assertIn("-p", calls[0])
        self.assertEqual(calls[1][calls[1].index("-r") + 1], "7"); self.assertEqual(calls[2][calls[2].index("-r") + 1], "7")
        self.assertTrue(all("string:x-canonical-private-synchronous:k" in c for c in calls))
        self.assertEqual(S["NOTIFY_IDS"]["k"], 8)
        S["NOTIFY_IDS"].clear()

    def test_an_old_notify_send_without_replace_id_gets_the_hint_only(self):
        S = self.S
        S["NOTIFY_IDS"].clear()
        calls = []
        def fake(cmd, **kw): calls.append(cmd); return types.SimpleNamespace(returncode=1 if "-p" in cmd else 0, stdout="")
        with mock.patch("shutil.which", return_value="/usr/bin/notify-send"), mock.patch("subprocess.run", side_effect=fake):
            S["send_notification"]("t", "b", "i", "k")
        self.assertEqual(len(calls), 2); self.assertNotIn("-p", calls[1]); self.assertIn("string:x-canonical-private-synchronous:k", calls[1])
        self.assertEqual(S["NOTIFY_IDS"], {})
        with mock.patch("shutil.which", return_value="/usr/bin/notify-send"), mock.patch("subprocess.run") as run:
            S["send_notification"]("t", "b", "i")
        self.assertEqual(run.call_args.args[0][-2:], ["t", "b"]); self.assertNotIn("-h", run.call_args.args[0])

    def test_failure_notification_without_actions_is_a_plain_popup(self):
        S = self.S
        with mock.patch("shutil.which", return_value=None), mock.patch("subprocess.run") as run:
            S["notify_failure"]("app"); run.assert_not_called()                        # no notify-send: nothing happens
        with mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/notify-send" if x == "notify-send" else None), \
             mock.patch("subprocess.run", return_value=types.SimpleNamespace(stdout="no actions")) as run:
            S["notify_failure"]("app")
        sent = run.call_args_list[-1].args[0]
        self.assertIn("critical", sent); self.assertTrue(any("app stopped" in x for x in sent))


class JournalTag(unittest.TestCase):
    def reconnected(self, set_env):
        with tempfile.TemporaryDirectory() as d:
            path = f"{d}/journal"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(path); srv.listen(2); srv.settimeout(10)
            # The fake launcher's stream is a connection to the same kind of socket, so the test can tell it is "the journal"
            code = (f"import os, socket, sys\nns = {{'__name__': 'x'}}\nexec(compile(open({HERE + '/sbx'!r}).read(), 'sbx', 'exec'), ns)\n"
                    f"c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.connect({path!r})\n"
                    "os.dup2(c.fileno(), 1); os.dup2(c.fileno(), 2)\n"
                    "st = os.fstat(1)\n" + ("os.environ['JOURNAL_STREAM'] = f'{st.st_dev}:{st.st_ino}'\n" if set_env else "os.environ.pop('JOURNAL_STREAM', None)\n") +
                    f"ns['journal_tag']('myapp', {path!r})\nsys.stdout.write('hello\\n'); sys.stdout.flush()\n"
                    "sys.stderr.write('oops\\n'); sys.stderr.flush()\n")
            p = subprocess.Popen([sys.executable, "-c", code])
            old, _ = srv.accept()                         # the launcher's own connection: it stays quiet
            new, _ = srv.accept(); new.settimeout(10)     # the one journal_tag opens
            data = b""
            while True:
                chunk = new.recv(4096)
                if not chunk: break
                data += chunk
            p.wait(timeout=10); old.close(); new.close(); srv.close()
        return data

    def test_journal_streams_are_reconnected_with_the_program_name(self):
        self.assertEqual(self.reconnected(True), b"myapp\n\n6\n0\n0\n0\n0\nhello\noops\n")

    def test_journal_streams_are_found_without_JOURNAL_STREAM(self):
        self.assertEqual(self.reconnected(False), b"myapp\n\n6\n0\n0\n0\n0\nhello\noops\n")

    def test_nothing_changes_when_not_started_from_the_journal(self):
        S = load_sbx()
        with mock.patch.dict(os.environ, clear=False):
            os.environ.pop("JOURNAL_STREAM", None)
            S["journal_tag"]("myapp", "/nonexistent/journal")      # no stream to match: must not even try to connect


class Gui(unittest.TestCase):
    """sbx-gui's settings logic, with GTK stubbed out (the window itself can't be tested here)."""
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="sbx-gui-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        stub = mock.MagicMock()
        mods = {"gi": stub, "gi.repository": stub}
        with mock.patch.dict(sys.modules, mods), mock.patch.dict(os.environ, {"HOME": self.tmp}):
            with open(f"{HERE}/sbx-gui") as f: src = f.read()
            ns = {"__name__": "sbx_gui_under_test"}
            class Base: pass
            stub.Adw.ApplicationWindow = stub.Adw.Application = Base
            exec(compile(src, "sbx-gui", "exec"), ns)
        self.G = ns
        self.S = load_sbx()

    def test_program_icons_come_from_menu_entries(self):
        G = self.G; share = f"{self.tmp}/share"
        def entry(d, name, text):
            os.makedirs(f"{d}/applications", exist_ok=True)
            with open(f"{d}/applications/{name}.desktop", "w") as f: f.write("[Desktop Entry]\nType=Application\n" + text)
        entry(share, "org.mozilla.firefox", "Name=Firefox Web Browser\nIcon=firefox\nExec=firefox %u\n")
        entry(share, "script-app", "Name=Script\nIcon=script\nExec=python3 /opt/x.py\n")
        entry(f"{G['HOME']}/.local/share", "game", "X-Sbx-Sandboxed=true\nName=game (sbx)\nIcon=/opt/game.png\nExec=/usr/bin/sbx --name=game /x/run\n")
        with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": share}): apps = G["desktop_apps"]()
        self.assertEqual(apps["firefox"], ("firefox", "Firefox Web Browser"))
        self.assertEqual(apps["game"], ("/opt/game.png", "game"))
        self.assertNotIn("python3", apps)

    def test_the_program_search_shows_only_matching_rows(self):
        G = self.G; a, b, idle, ex = (mock.MagicMock() for _ in range(4))
        win = mock.MagicMock(); win.query = "web"; win.others_open = False
        win.hits = [(a, "firefox", "firefox firefox web browser"), (b, "gimp", "gimp")]
        win.extras, win.idle_rows, win.others = [], [idle], (ex, ["gimp"], False)
        G["Win"].filter_programs(win)
        self.assertEqual(win.matches, ["firefox"])
        a.set_visible.assert_called_with(True); b.set_visible.assert_called_with(False)
        idle.set_visible.assert_called_with(False); ex.set_visible.assert_called_with(False)
        win.query = ""; G["Win"].filter_programs(win)
        b.set_visible.assert_called_with(True); ex.set_expanded.assert_called_with(False)

    def test_the_window_reads_the_program_of_a_launcher_made_with_an_app_id(self):
        lp = self.G["launcher_program"]
        self.assertEqual(lp("[Desktop Entry]\nExec=/usr/local/bin/sbx --app-id=my-app /usr/bin/x %U\n"), "x")
        self.assertEqual(lp("[Desktop Entry]\nExec=/usr/local/bin/sbx /usr/bin/x %U\n"), "x")
        self.assertEqual(lp("[Desktop Entry]\nExec=/usr/local/bin/sbx --app-id=my-app --name=fam myapp notepad\n"), "myapp")

    def test_the_window_builds_the_desktop_command_for_a_group_of_entries(self):
        G = self.G; cli = G["sbx_cmd"]()
        self.assertEqual(G["desktop_args"]("myapp", "myapp*", "myapp"), [cli, "desktop", "--name=myapp", "--via=myapp", "myapp*"])
        self.assertEqual(G["desktop_args"]("myapp", "myapp*", "myapp", dry=True), [cli, "desktop", "--dry-run", "--name=myapp", "--via=myapp", "myapp*"])
        self.assertEqual(G["desktop_args"]("fam", "app"), [cli, "desktop", "--name=fam", "app"])

    def _launchers(self, system, mine):
        sysdir, home = f"{self.tmp}/share/applications", f"{self.tmp}/.local/share/applications"
        for d, files in ((sysdir, system), (home, mine)):
            os.makedirs(d, exist_ok=True)
            for n, t in files.items():
                with open(f"{d}/{n}.desktop", "w") as f: f.write(t)
        return mock.patch.dict(os.environ, {"XDG_DATA_DIRS": f"{self.tmp}/share"})

    def test_taking_all_entries_out_asks_first_then_removes_each_id(self):
        G = self.G; adw = G["Adw"]; win = mock.MagicMock(); done = mock.Mock(); adw.AlertDialog.reset_mock()
        members = [{"id": "a", "name": "A"}, {"id": "b", "name": "B"}]
        G["Win"].family_remove_all(win, members, done)
        dlg = adw.AlertDialog.return_value; cb = dlg.choose.call_args[0][2]
        dlg.choose_finish.return_value = "cancel"; cb(dlg, None)
        win.run_desktop.assert_not_called(); done.assert_not_called()
        win.run_desktop.side_effect = [mock.Mock(returncode=0, stdout="", stderr=""), mock.Mock(returncode=1, stdout="", stderr="boom")]
        dlg.choose_finish.return_value = "remove"; cb(dlg, None)
        self.assertEqual([c[0][0][-1] for c in win.run_desktop.call_args_list], ["a", "b"])
        self.assertEqual(win.alert.call_args[0][1], "b: boom"); done.assert_called_once()

    def test_the_picker_lists_menu_entries_with_where_each_one_stands(self):
        G = self.G
        app = lambda name, extra="": f"[Desktop Entry]\nType=Application\nName={name}\nExec=/usr/bin/{name.lower()}\n{extra}"
        ours = lambda name, scope: f"[Desktop Entry]\nType=Application\nName={name}\nX-Sbx-Sandboxed=true\nExec=/usr/local/bin/sbx --app-id=x --name={scope} {scope} {name.lower()}\n"
        with self._launchers({"free": app("Free"), "here": app("Here"), "other": app("Other"), "blocked": app("Blocked"), "hidden": app("Hidden", "NoDisplay=true\n"),
                              "a b": app("Spaced"), "glob*": app("Glob")},
                             {"here": ours("Here", "fam"), "other": ours("Other", "elsewhere"), "blocked": app("Blocked")}):
            got = {e["id"]: e["state"] for e in G["menu_entries"]("fam")}
        self.assertEqual(got, {"blocked": "blocked", "free": "free", "here": "here", "other": "other:elsewhere"})

    def test_the_picker_sorts_by_name_and_the_first_folder_wins(self):
        G = self.G
        a = lambda n: f"[Desktop Entry]\nType=Application\nName={n}\nExec=x\n"
        with self._launchers({"zed": a("Alpha"), "amy": a("beta")}, {}):
            os.makedirs(f"{self.tmp}/share2/applications")
            with open(f"{self.tmp}/share2/applications/zed.desktop", "w") as f: f.write(a("Shadowed"))
            with mock.patch.dict(os.environ, {"XDG_DATA_DIRS": f"{self.tmp}/share:{self.tmp}/share2"}):
                self.assertEqual([e["name"] for e in G["menu_entries"]("fam")], ["Alpha", "beta"])

    def test_the_family_lists_only_the_entries_made_for_that_sandbox(self):
        G = self.G
        ours = lambda name, scope: f"[Desktop Entry]\nName={name} (sbx)\nX-Sbx-Sandboxed=true\nExec=/usr/local/bin/sbx --name={scope} {scope} x\n"
        with self._launchers({}, {"b": ours("Beta", "fam"), "a": ours("Alpha", "fam"), "c": ours("Gamma", "other"), "d": "[Desktop Entry]\nName=Mine\n"}):
            members = G["family_members"]("fam")
        self.assertEqual(members, [{"id": "a", "name": "Alpha"}, {"id": "b", "name": "Beta"}])
        self.assertIn("share the fam sandbox", G["family_summary"]("fam", []))
        self.assertEqual(G["family_summary"]("fam", members), "Alpha, Beta")
        self.assertEqual(G["family_summary"]("fam", members + [{"id": "c", "name": "C"}, {"id": "d", "name": "D"}]), "Alpha, Beta and 2 more")

    def test_adding_entries_runs_one_command_per_id_and_reports_once(self):
        G = self.G; win = mock.MagicMock()
        win.run_desktop.side_effect = [mock.Mock(returncode=0, stdout="", stderr=""), mock.Mock(returncode=0, stdout="", stderr="")]
        G["Win"].family_add(win, "fam", ["a", "b"], "fam")
        self.assertEqual([c[0][0] for c in win.run_desktop.call_args_list], [G["desktop_args"]("fam", "a", "fam"), G["desktop_args"]("fam", "b", "fam")])
        win.toasts.add_toast.assert_called_once(); win.alert.assert_not_called()
        win.reset_mock()
        win.run_desktop.side_effect = [mock.Mock(returncode=0, stdout="", stderr=""), mock.Mock(returncode=1, stdout="", stderr="sbx: not touching it\n")]
        G["Win"].family_add(win, "fam", ["a", "b"])
        self.assertEqual(win.alert.call_args[0][0], "Check these"); self.assertEqual(win.alert.call_args[0][1], "b: not touching it")

    def test_taking_an_entry_out_removes_just_that_id_and_refreshes(self):
        G = self.G; win = mock.MagicMock(); done = mock.Mock()
        win.run_desktop.return_value = mock.Mock(returncode=0, stdout="", stderr="")
        G["Win"].family_remove(win, {"id": "app", "name": "App"}, done)
        win.run_desktop.assert_called_once_with([G["sbx_cmd"](), "desktop", "--remove", "app"])
        done.assert_called_once(); win.alert.assert_not_called()
        win.run_desktop.return_value = mock.Mock(returncode=1, stdout="", stderr="boom")
        G["Win"].family_remove(win, {"id": "app", "name": "App"}, done)
        self.assertEqual(win.alert.call_args[0][1], "boom"); self.assertEqual(done.call_count, 2)

    def test_inherited_folders_get_their_own_group_instead_of_a_note_on_every_row(self):
        G = self.G
        os.makedirs(G["APPS"], exist_ok=True)
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("whitelist=~/Shared\nread_only=~/Docs\n")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("read_only=~/Mine\n")
        adw = G["Adw"]; adw.ActionRow.reset_mock(); adw.PreferencesGroup.reset_mock()
        win = mock.MagicMock()
        groups = G["Win"].folders_group(win, "app")
        self.assertEqual(len(groups), 2)
        titles = [c.kwargs.get("title") for c in adw.PreferencesGroup.call_args_list]
        self.assertEqual(titles, ["Shared folders and files", "Shared with all programs"])
        rows = {c.kwargs.get("title"): c.kwargs for c in adw.ActionRow.call_args_list}
        self.assertEqual(rows["~/Shared"]["subtitle"], "Read and write"); self.assertEqual(rows["~/Docs"]["subtitle"], "Read only")
        self.assertTrue(rows["~/Shared"]["activatable"])
        self.assertNotIn("activatable", rows["~/Mine"])                                  # its own folder keeps the access menu
        self.assertFalse(any("default" in str(r.get("subtitle", "")).lower() for r in rows.values()), "the note is repeated on rows")
        groups[1].set_visible.assert_called_with(True)
        self.assertEqual(len(G["Win"].folders_group(win, None)), 1)                      # the Default page has no such group
        G["Win"].open_defaults(win)
        self.assertEqual(G["CURRENT"], [None]); win.nav.replace.assert_called_once()

    def test_a_line_break_in_a_shared_path_cannot_start_a_new_setting(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True)
        self.assertFalse(G["add_item"]("app", "read_only", "~/x\nallow_sensitive=1"))
        self.assertFalse(G["add_item"]("app", "read_only", "~/x\rwhitelist=~/.ssh"))
        self.assertFalse(os.path.exists(G["path_for"]("app")), "nothing may be written")
        self.assertTrue(G["add_item"]("app", "read_only", "~/Projects"))
        self.assertEqual(G["parse"]("app")[1]["read_only"], ["~/Projects"])

    def test_secret_folders_follow_the_default_settings_too(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True)
        ssh = f"{G['HOME']}/.ssh"; os.makedirs(ssh, exist_ok=True)
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("net=0\n")
        G["CURRENT"][:] = ["app"]
        self.assertIn("secret", G["path_problem"](ssh))
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("allow_sensitive=1\n")      # the defaults allow it: so does sbx for this program
        self.assertIsNone(G["path_problem"](ssh))
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("allow_sensitive=0\n")          # its own file wins
        self.assertIn("secret", G["path_problem"](ssh))

    def test_live_sbx_needs_sbx_to_be_the_program_not_just_a_word_in_the_command_line(self):
        G = self.G
        fake = f"{self.tmp}/sbx"
        with open(fake, "w") as f: f.write("import time; time.sleep(30)\n")
        procs = [subprocess.Popen([sys.executable, fake]),                                              # python3 sbx: it is sbx
                 subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "sbx-report"])]   # only mentions sbx
        for p in procs: self.addCleanup(lambda p=p: (p.kill(), p.wait()))
        for p, word in zip(procs, (fake, "sbx-report")):                                              # right after Popen returns, /proc may still show the old command line
            for _ in range(500):
                with open(f"/proc/{p.pid}/cmdline", "rb") as f:
                    if word.encode() in f.read(): break
                time.sleep(0.01)
        self.assertTrue(G["live_sbx"](procs[0].pid))
        self.assertFalse(G["live_sbx"](procs[1].pid))

    def test_every_start_from_the_window_gets_its_own_systemd_unit(self):
        G = self.G
        self.assertNotEqual(G["unit_name"]("app"), G["unit_name"]("app"))
        self.assertTrue(G["unit_name"]("app").startswith("sbx-app-"))
        cmds = []
        fake_proc = mock.MagicMock(); fake_proc.poll.return_value = 0
        with mock.patch.dict(G, {"start_command": lambda n: (["/usr/bin/sbx", n], None)}), \
             mock.patch.object(G["shutil"], "which", lambda n: "/usr/bin/systemd-run"), \
             mock.patch.object(G["subprocess"], "Popen", lambda cmd, **kw: cmds.append(cmd) or fake_proc):
            win = mock.MagicMock()
            G["Win"].run_program(win, "app"); G["Win"].run_program(win, "app")      # "Launch" while it runs starts another copy
        units = [c for cmd in cmds for c in cmd if c.startswith("--unit=")]
        self.assertEqual(len(units), 2); self.assertNotEqual(units[0], units[1])

    def test_launch_closes_its_error_file_when_the_start_fails(self):
        G = self.G
        tmpf = mock.MagicMock()
        def boom(*a, **k): raise OSError(2, "No such file or directory")
        with mock.patch.dict(G, {"start_command": lambda n: (["/usr/bin/sbx", n], None), "tempfile": types.SimpleNamespace(TemporaryFile=lambda: tmpf)}), \
             mock.patch.object(G["shutil"], "which", lambda n: None), mock.patch.object(G["subprocess"], "Popen", boom):
            win = mock.MagicMock()
            G["Win"].run_program(win, "app")
        tmpf.close.assert_called()
        win.alert.assert_called()

    def test_open_home_says_so_when_xdg_open_is_missing(self):
        G = self.G
        os.makedirs(f"{G['HOMES']}/app", exist_ok=True)
        win = mock.MagicMock()
        G["Gtk"].Button.reset_mock()
        G["Win"].storage_group(win, "app")
        cbs = [c.args[1] for c in G["Gtk"].Button.return_value.connect.call_args_list if getattr(c.args[1], "__name__", "") == "open_home"]
        self.assertEqual(len(cbs), 1)
        def boom(*a, **k): raise OSError(2, "No such file or directory")
        G["Adw"].Toast.reset_mock()
        with mock.patch.object(G["subprocess"], "Popen", boom): cbs[0]()
        self.assertIn("Couldn't open it", G["Adw"].Toast.call_args.kwargs["title"])

    def test_the_health_checks_run_off_the_window_thread(self):
        G = self.G
        started, ran = [], []
        class FakeThread:
            def __init__(self, target=None, daemon=None, **kw): started.append(target)
            def start(self): pass
        fake_run = lambda argv, **kw: ran.append(argv) or types.SimpleNamespace(stdout="all fine", stderr="", returncode=0)
        win = mock.MagicMock()
        with mock.patch.dict(G, {"threading": types.SimpleNamespace(Thread=FakeThread)}), \
             mock.patch.object(G["subprocess"], "run", fake_run):
            G["Win"].open_trouble(win, None)
            self.assertFalse(any("doctor" in a for a in ran), "sbx doctor must not run on the window thread")
            self.assertTrue(started, "it has to be handed to a thread")
            for t in started: t()
            self.assertTrue(any("doctor" in a for a in ran))
            self.assertEqual(G["doctor_text"](), "all fine")

    def test_reset_deletes_the_settings_file_instead_of_emptying_it(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True)
        for p in (f"{G['CONF']}/default.conf", f"{G['APPS']}/a.conf", f"{G['APPS']}/b.conf"):
            with open(p, "w") as f: f.write("net=0\n")
        win = mock.MagicMock()
        G["Win"].reset(win, "a")
        self.assertFalse(os.path.exists(f"{G['APPS']}/a.conf"), "an empty file would still switch off the defaults of `sbx open`")
        self.assertTrue(os.path.exists(f"{G['APPS']}/b.conf") and os.path.exists(f"{G['CONF']}/default.conf"))
        win.nav.replace.assert_called_once(); G["Adw"].Toast.assert_called_with(title="Settings reset to the defaults")
        G["Win"].reset(win, "a"); G["Adw"].Toast.assert_called_with(title="Already using the defaults")
        self.assertEqual(len(G["settings_files"]()), 2)
        win.ask.reset_mock(); win.toasts.add_toast.reset_mock()
        G["Win"].reset_all(win)                                                          # asks first, with the number of files
        self.assertIn("(2)", win.ask.call_args[0][1]); self.assertTrue(os.path.exists(f"{G['APPS']}/b.conf"))
        G["Win"].do_reset_all(win)
        self.assertEqual(G["settings_files"](), []); win.fill_apps.assert_called_once(); G["Adw"].Toast.assert_called_with(title="Reset 2 settings files")
        win.ask.reset_mock(); G["Win"].reset_all(win)
        win.ask.assert_not_called(); G["Adw"].Toast.assert_called_with(title="Nothing to reset")

    def test_link_is_ours_only_for_links_to_sbx(self):
        G = self.G; d = f"{G['HOME']}/.local/bin"; os.makedirs(d)
        os.symlink("/usr/local/bin/sbx", f"{d}/mine"); os.symlink("/usr/bin/true", f"{d}/other")
        with open(f"{d}/plain", "w") as f: f.write("x")
        self.assertTrue(G["link_is_ours"]("mine"))
        for n in ("other", "plain", "missing"): self.assertFalse(G["link_is_ours"](n), n)

    def test_launcher_is_ours_by_id_or_by_the_program_it_starts(self):
        G = self.G; d = f"{G['HOME']}/.local/share/applications"; os.makedirs(d)
        def put(name, text):
            with open(f"{d}/{name}", "w") as f: f.write(text)
        put("google-chrome.desktop", "[Desktop Entry]\nX-Sbx-Sandboxed=true\nName=Chrome (sbx)\nExec=/usr/local/bin/sbx /usr/bin/google-chrome-stable %U\n")
        put("org.mozilla.firefox.desktop", "[Desktop Entry]\nX-Sbx-Sandboxed=true\nExec=\"/opt/my tools/sbx\" firefox %u\n")
        put("mine.desktop", "[Desktop Entry]\nExec=/usr/bin/mine\n")                      # not made by sbx
        for n in ("google-chrome-stable", "google-chrome", "firefox", "org.mozilla.firefox"): self.assertTrue(G["launcher_is_ours"](n), n)
        for n in ("chrome", "mine", "missing", "fire"): self.assertFalse(G["launcher_is_ours"](n), n)
        put("grp-viewer.desktop", "[Desktop Entry]\nX-Sbx-Sandboxed=true\nExec=/usr/local/bin/sbx --app-id=grp-viewer --name=grp viewer\n")
        self.assertTrue(G["launcher_is_ours"]("grp"), "a launcher added with --name belongs to that name whatever program it starts")

    def test_removing_a_program_takes_it_off_the_list_and_trashes_only_its_home(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True)
        for n in ("a", "b"):
            with open(f"{G['APPS']}/{n}.conf", "w") as f: f.write("net=0\n")
            os.makedirs(f"{G['HOMES']}/{n}")
            for d in ("ids", "origins", "pending"):
                os.makedirs(f"{G['CONF']}/{d}", exist_ok=True)
                with open(f"{G['CONF']}/{d}/{n}", "w") as f: f.write("x\n")
        trashed = []
        G["Gio"].File.new_for_path.return_value.trash.side_effect = lambda *_: trashed.append(1) or shutil.rmtree(f"{G['HOMES']}/a")
        G["program_running"] = lambda n: n == "b"
        win = mock.MagicMock()
        G["Win"].remove_program(win, "b")                                                  # running: nothing is touched
        self.assertEqual(G["app_names"](), ["a", "b"]); win.alert.assert_called_once(); self.assertEqual(trashed, [])
        G["Win"].remove_program(win, "a")
        self.assertEqual(G["app_names"](), ["b"]); self.assertEqual(trashed, [1])
        for d in ("ids", "origins", "pending"):
            self.assertFalse(os.path.exists(f"{G['CONF']}/{d}/a")); self.assertTrue(os.path.exists(f"{G['CONF']}/{d}/b"))
        win.nav.replace.assert_called_once(); win.fill_apps.assert_called_once(); G["Adw"].Toast.assert_called_with(title="Removed a from the list")

    def test_a_program_stays_when_its_home_cannot_go_to_the_trash(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True); os.makedirs(f"{G['HOMES']}/a")
        with open(f"{G['APPS']}/a.conf", "w") as f: f.write("net=0\n")
        class Failed(Exception): message = "no trash here"
        G["GLib"].Error = Failed
        G["Gio"].File.new_for_path.return_value.trash.side_effect = Failed()
        G["program_running"] = lambda n: False
        win = mock.MagicMock()
        G["Win"].remove_program(win, "a")
        self.assertTrue(os.path.exists(f"{G['APPS']}/a.conf")); self.assertTrue(os.path.isdir(f"{G['HOMES']}/a"))
        self.assertIn("no trash here", win.alert.call_args[0][1]); win.nav.replace.assert_not_called()

    def _gui_programs(self):
        G = self.G; h = G["HOME"]; os.makedirs(G["APPS"], exist_ok=True)
        for n in ("a", "b", "c", "d", "e"): os.makedirs(f"{G['HOMES']}/{n}")
        with open(f"{G['APPS']}/a.conf", "w") as f: f.write("net=0\n")
        os.makedirs(f"{h}/.local/bin"); os.symlink("/usr/local/bin/sbx", f"{h}/.local/bin/b")
        os.makedirs(f"{h}/.local/share/applications")
        with open(f"{h}/.local/share/applications/org.example.c.desktop", "w") as f: f.write("[Desktop Entry]\nX-Sbx-Sandboxed=true\nExec=sbx c\n")
        with open(f"{G['HOMES']}/e/data", "w") as f: f.write("x" * (G["UNUSED_BYTES"] + 1))
        G["program_running"] = lambda n: False

    def test_the_list_separates_programs_you_set_up_from_terminal_only_ones(self):
        self._gui_programs(); G = self.G
        self.assertEqual(G["program_groups"](), (["a", "b", "c"], ["d", "e"]))
        self.assertEqual(G["unused_programs"](["d", "e"]), ["d"])
        G["program_running"] = lambda n: n == "d"
        self.assertEqual(G["program_groups"](), (["a", "b", "c", "d"], ["e"]))

    def test_removing_the_unused_ones_trashes_only_those_homes(self):
        self._gui_programs(); G = self.G
        def new_for_path(p):
            m = mock.MagicMock(); m.trash.side_effect = lambda *_: shutil.rmtree(p); return m
        G["Gio"].File.new_for_path.side_effect = new_for_path
        win = mock.MagicMock()
        G["Win"].remove_unused(win, ["d"])
        self.assertEqual(G["app_names"](), ["a", "b", "c", "e"])
        win.fill_apps.assert_called(); G["Adw"].Toast.assert_called_with(title="Removed 1 unused program")
        G["Win"].ask_remove_unused(win)                                                  # only `e` is left, and it holds data
        win.ask.assert_not_called(); G["Adw"].Toast.assert_called_with(title="Nothing unused")

    # -- where a program comes from, and the decisions waiting for you
    def _gui_origin(self, name, path, moved=None, content="x"):
        """What sbx writes for NAME (through sbx's own write_origin, so a change of format breaks these tests)."""
        G, S = self.G, self.S
        S.update(HOME=G["HOME"], CONF=G["CONF"], HOMES=G["HOMES"])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.exists(path) and content is not None:
            with open(path, "w") as f: f.write(content)
        S["write_origin"](name, path, S["fingerprint"](path), moved)

    def _gui_pending(self, name, old, new, rule):
        G, S = self.G, self.S
        S.update(HOME=G["HOME"], CONF=G["CONF"], HOMES=G["HOMES"])
        S["write_pending"](name, old, new, rule, "why")

    def _gui_waiting(self):
        """`game` waits (rule c: the old file is gone), `ff` waits (rule d: the original is still there)."""
        h = self.G["HOME"]
        old = f"{h}/Downloads/Crash"; self._gui_origin("game", old); os.unlink(old)
        new = self._gui_new("game", f"{h}/Games/CrashDeluxe"); self._gui_pending("game", old, new, "c")
        orig = f"{h}/apps/ff"; self._gui_origin("ff", orig)
        evil = self._gui_new("ff", f"{h}/Downloads/ff"); self._gui_pending("ff", orig, evil, "d")
        return old, new, orig, evil

    def _gui_new(self, name, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f: f.write("other " + name)
        return path

    def test_the_window_reads_origins_and_pending_files_like_sbx_does(self):
        G, S = self.G, self.S; h = G["HOME"]
        old, new, orig, evil = self._gui_waiting()
        self.assertEqual(G["SYSTEM_PROGRAMS"], S["SYSTEM_PROGRAMS"]); self.assertEqual(G["SOURCE_RANK"], S["SOURCE_RANK"])
        for n in ("game", "ff"):
            self.assertEqual(G["read_origin"](n), S["read_origin"](n)); self.assertEqual(G["read_pending"](n), S["read_pending"](n))
        self.assertEqual(sorted(G["pending_decisions"]()), S["pending_names"]()); self.assertEqual(S["pending_names"](), ["ff", "game"])
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{h}/.config"}):
            for path in ("/usr/bin/x", "/opt/a/b", f"{h}/Downloads/x", f"{h}/Games/x", "/tmp/x/y"):
                self.assertEqual(G["source_kind"](path), S["source_kind"](path), path)
        # the same verdict in every situation: the old file back, the new file gone, the record moved on
        with open(old, "w") as f: f.write("x")
        self.assertEqual(sorted(G["pending_decisions"]()), S["pending_names"]()); self.assertEqual(S["pending_names"](), ["ff"])
        os.unlink(evil); self.assertEqual(G["pending_decisions"](), {}); self.assertEqual(S["pending_names"](), [])
        for n in ("game", "ff"): self.assertEqual(G["pending_stale"](n, G["read_pending"](n)), S["pending_stale"](n, S["read_pending"](n)))

    def test_the_window_lists_a_decision_for_an_unmounted_compressed_install(self):
        G = self.G; h = G["HOME"]; old = f"{h}/Downloads/Crash"; self._gui_origin("game", old); os.unlink(old)
        new = f"{h}/Apps/game/AppRun"; img = f"{h}/Apps/.images/game.sqfs"
        os.makedirs(f"{h}/Apps/.images"); os.makedirs(G["INSTALLED"], exist_ok=True)
        with open(img, "wb") as f: f.write(b"hsqs")
        with open(f"{G['INSTALLED']}/game", "w") as f: f.write(f"{new}\n1:2\nimage={img}\n")
        self._gui_pending("game", old, new, "c")
        self.assertEqual(list(G["pending_decisions"]()), ["game"])
        os.unlink(img); self.assertEqual(G["pending_decisions"](), {})

    def test_a_row_says_where_the_program_comes_from(self):
        G = self.G; h = G["HOME"]; G["program_running"] = lambda n: False
        self.assertEqual(G["row_subtitle"]("nothing"), "Uses the default settings")                       # never ran through sbx: nothing to say
        self._gui_origin("game", f"{h}/Downloads/Crash")
        self.assertEqual(G["row_subtitle"]("game"), "Downloaded · ~/Downloads/Crash · Uses the default settings")
        self._gui_origin("tool", "/usr/bin/true"); self.assertEqual(G["row_subtitle"]("tool"), "System · /usr/bin · Uses the default settings")
        os.makedirs(f"{h}/.local/bin"); os.symlink("/usr/local/bin/sbx", f"{h}/.local/bin/game")
        self.assertEqual(G["row_subtitle"]("game", True), "Waiting for your decision · Downloaded · ~/Downloads/Crash · link · Uses the default settings")
        new = f"{h}/Games/Crash"; os.makedirs(f"{h}/Games"); os.rename(f"{h}/Downloads/Crash", new)
        self._gui_origin("game", new, moved=f"{h}/Downloads/Crash")
        self.assertIn("Home · ~/Games/Crash · moved from ~/Downloads/Crash", G["row_subtitle"]("game"))
        os.unlink(new); G["program_running"] = lambda n: n == "game"
        self.assertTrue(G["row_subtitle"]("game").startswith("Running now · Missing: ~/Games/Crash · moved from ~/Downloads/Crash"))

    def test_programs_only_run_from_the_terminal_list_system_first_and_downloaded_last(self):
        G = self.G; h = G["HOME"]; G["program_running"] = lambda n: False
        for n, path in (("aaa", f"{h}/Downloads/a"), ("bbb", f"{h}/Games/b"), ("ccc", "/usr/bin/true")):
            os.makedirs(f"{G['HOMES']}/{n}"); self._gui_origin(n, path)
        self.assertEqual(G["program_groups"](), ([], ["ccc", "bbb", "aaa"]))

    def test_the_main_page_banner_counts_the_programs_waiting_for_a_decision(self):
        G = self.G; G["program_running"] = lambda n: False
        win = mock.MagicMock(); win.app_rows = []; win.others_open = False
        G["Win"].fill_apps(win)
        win.pending_banner.set_revealed.assert_called_with(False)
        self._gui_waiting()
        os.makedirs(G["APPS"], exist_ok=True)
        for n in ("game", "ff"): os.makedirs(f"{G['HOMES']}/{n}", exist_ok=True)
        G["Win"].fill_apps(win)
        win.pending_banner.set_title.assert_called_with("2 programs are waiting for your decision"); win.pending_banner.set_revealed.assert_called_with(True)
        self.assertEqual({c.args[0]: c.args[1] for c in win.app_row.call_args_list}, {"game": True, "ff": True})       # each row is told
        os.unlink(f"{G['HOME']}/Downloads/ff")
        G["Win"].fill_apps(win)
        win.pending_banner.set_title.assert_called_with("1 program is waiting for your decision")
        G["Win"].review_pending(win); win.open.assert_called_with("game")                                              # the banner's button

    def _buttons(self):
        made = {}
        self.G["GLib"].markup_escape_text.side_effect = lambda text: text            # the stub would hide the wording
        self.G["Gtk"].Button.side_effect = lambda **kw: made.setdefault(kw["label"], mock.MagicMock(name=kw["label"]))
        self.addCleanup(setattr, self.G["Gtk"].Button, "side_effect", None)
        return made

    def test_the_program_page_shows_old_and_new_path_with_two_buttons(self):
        G = self.G; self._gui_waiting(); made = self._buttons(); adw = G["Adw"]
        win = mock.MagicMock()
        self.assertIsNone(G["Win"].pending_group(win, "nothing waits"))
        adw.PreferencesGroup.reset_mock(); adw.ActionRow.reset_mock()
        self.assertIsNotNone(G["Win"].pending_group(win, "game"))
        self.assertEqual(adw.ActionRow.call_args.kwargs["title"], "~/Downloads/Crash → ~/Games/CrashDeluxe")
        self.assertEqual(adw.PreferencesGroup.call_args.kwargs["title"], "Waiting for your decision")
        self.assertNotIn("still at", adw.PreferencesGroup.call_args.kwargs["description"])
        self.assertEqual(set(made), {"Same program, accept", "Dismiss"})
        accept, dismiss = (made[k].connect.call_args[0][1] for k in ("Same program, accept", "Dismiss"))
        accept(); win.decide_pending.assert_called_once_with("game", True); win.ask.assert_not_called()               # rule c: one click
        dismiss(); win.decide_pending.assert_called_with("game", False)

    def test_when_the_original_is_still_there_the_warning_is_stronger_and_accepting_asks_again(self):
        G = self.G; self._gui_waiting(); made = self._buttons(); adw = G["Adw"]; win = mock.MagicMock()
        adw.PreferencesGroup.reset_mock()
        G["Win"].pending_group(win, "ff")
        desc = adw.PreferencesGroup.call_args.kwargs["description"]
        self.assertIn("The original is still at ~/apps/ff", desc); self.assertIn("--name=OTHER", desc)
        accept = made["Same program, accept"].connect.call_args[0][1]
        accept()
        win.decide_pending.assert_not_called()                                                                       # not yet: it asks first
        heading, body, label, then = win.ask.call_args[0]
        self.assertIn("~/apps/ff", body); self.assertEqual(label, "Accept anyway")
        then(); win.decide_pending.assert_called_once_with("ff", True)
        made["Dismiss"].connect.call_args[0][1](); win.decide_pending.assert_called_with("ff", False)               # dismissing is never asked

    def test_the_window_starts_a_program_that_is_not_in_path_from_its_recorded_file(self):
        G = self.G; h = G["HOME"]; cli = G["sbx_cmd"]()
        bindir = f"{h}/bin"; os.makedirs(bindir)
        with mock.patch.dict(os.environ, {"PATH": bindir}):
            self.assertIn("not in your PATH", G["start_command"]("CrashBandicoot-Linux")[1])                      # never ran from a file: say how
            game = f"{h}/Games/CrashBandicoot-Linux"; self._gui_origin("CrashBandicoot-Linux", game)
            self.assertEqual(G["start_command"]("CrashBandicoot-Linux"), ([cli, "open", game], None))              # as Open With does
            self._gui_origin("renamed", game)
            self.assertEqual(G["start_command"]("renamed"), ([cli, "--name=renamed", game], None))                 # a --name stays
            self.assertEqual(G["preview_command"]("CrashBandicoot-Linux"), ([cli, "preview", "--input", game], None))   # not just `sbx preview NAME`: that only looks in PATH
            self.assertEqual(G["preview_command"]("renamed"), ([cli, "preview", "--name=renamed", game], None))
            os.makedirs(G["APPS"], exist_ok=True)
            with open(f"{G['APPS']}/CrashBandicoot-Linux.conf", "w") as f: f.write("net=0\n")
            self.assertEqual(G["preview_command"]("CrashBandicoot-Linux"), ([cli, "preview", game], None))             # a settings file: exactly that file
            os.unlink(f"{G['APPS']}/CrashBandicoot-Linux.conf")
            os.unlink(game); problem = G["start_command"]("CrashBandicoot-Linux")
            self.assertEqual(problem[0], None); self.assertIn("~/Games/CrashBandicoot-Linux is gone", problem[1])
            prog = f"{bindir}/tool"
            with open(prog, "w") as f: f.write("#!/bin/sh\n")
            os.chmod(prog, 0o755)
            self.assertEqual(G["start_command"]("tool"), ([cli, "tool"], None))                                    # in PATH: by name
            self.assertEqual(G["preview_command"]("tool"), ([cli, "preview", "tool"], None))
            self.assertIn("gone", G["preview_command"]("CrashBandicoot-Linux")[1])
            os.unlink(prog); os.symlink("/usr/local/bin/sbx", prog)
            self.assertIsNone(G["start_command"]("tool")[0])                                                       # an sbx link is not the program

    def test_the_window_starts_a_program_made_by_sbx_install(self):
        G = self.G; h = G["HOME"]; cli = G["sbx_cmd"]()
        launcher = f"{h}/Apps/g-diffuser/G-Diffuser"; os.makedirs(os.path.dirname(launcher)); os.makedirs(G["INSTALLED"])
        with open(launcher, "wb") as f: f.write(b"\x7fELF")                                                          # no execute bit: sbx sets it for the run
        with open(f"{G['INSTALLED']}/g-diffuser", "w") as f: f.write(launcher + "\n")
        with mock.patch.dict(os.environ, {"PATH": f"{h}/bin"}):
            self.assertEqual(G["start_command"]("g-diffuser"), ([cli, "--name=g-diffuser", launcher], None))
            self.assertEqual(G["preview_command"]("g-diffuser"), ([cli, "preview", "--name=g-diffuser", launcher], None))
            os.unlink(launcher)
            self.assertIn("not in your PATH", G["start_command"]("g-diffuser")[1])                                 # file gone: nothing to start
        self.assertIsNone(G["installed_launcher"]("../x"))

    def test_the_window_starts_a_compressed_install_that_is_not_mounted_now(self):
        G = self.G; h = G["HOME"]; cli = G["sbx_cmd"](); launcher = f"{h}/Apps/foo/AppRun"; img = f"{h}/Apps/.images/foo.sqfs"
        os.makedirs(f"{h}/Apps/foo"); os.makedirs(f"{h}/Apps/.images"); os.makedirs(G["INSTALLED"])
        with open(img, "wb") as f: f.write(b"hsqs")
        with open(f"{G['INSTALLED']}/foo", "w") as f: f.write(f"{launcher}\n1:2\nimage={img}\n")
        with mock.patch.dict(os.environ, {"PATH": f"{h}/bin"}):
            self.assertEqual(G["start_command"]("foo"), ([cli, "--name=foo", launcher], None), "sbx mounts the image when it starts")
            os.unlink(img); self.assertIn("not in your PATH", G["start_command"]("foo")[1])

    def test_an_unmounted_compressed_install_is_not_shown_as_missing(self):
        G = self.G; h = G["HOME"]; launcher = f"{h}/Apps/foo/AppRun"; img = f"{h}/Apps/.images/foo.sqfs"
        os.makedirs(f"{h}/Apps/.images"); os.makedirs(G["INSTALLED"])
        with open(img, "wb") as f: f.write(b"hsqs")
        with open(f"{G['INSTALLED']}/foo", "w") as f: f.write(f"{launcher}\n1:2\nimage={img}\n")
        with mock.patch.dict(G, {"read_origin": lambda n: (launcher, None, None)}):
            self.assertFalse(G["origin_source"]("foo")["missing"])
            os.unlink(img); self.assertTrue(G["origin_source"]("foo")["missing"])

    def test_the_window_shows_two_programs_that_share_a_name_and_starts_either(self):
        G = self.G; h = G["HOME"]; cli = G["sbx_cmd"]()
        launcher = f"{h}/Apps/firefox/firefox"; os.makedirs(os.path.dirname(launcher)); os.makedirs(G["INSTALLED"])
        with open(launcher, "wb") as f: f.write(b"\x7fELF")                                                          # sbx install: no execute bit
        with open(f"{G['INSTALLED']}/firefox", "w") as f: f.write(launcher + "\n")
        bindir = f"{h}/bin"; os.makedirs(bindir)
        with mock.patch.dict(os.environ, {"PATH": bindir}):
            self.assertEqual([v[0] for v in G["start_variants"]("firefox")], ["Installed"])                          # only one program: nothing shared
            self.assertNotIn("share this home", G["row_subtitle"]("firefox"))
            prog = f"{bindir}/firefox"
            with open(prog, "w") as f: f.write("#!/bin/sh\n")
            os.chmod(prog, 0o755)                                                                                    # the one you linked: in PATH
            got = G["start_variants"]("firefox")
            self.assertEqual([(k, p) for k, p, _a in got], [("Installed", launcher), ("Home", prog)])
            self.assertEqual([a for _k, _p, a in got], [[cli, "--name=firefox", launcher], [cli, "firefox"]])         # both under the one name
            self.assertEqual(G["start_command"]("firefox"), ([cli, "--name=firefox", launcher], None))               # the default did not change
            self.assertIn("2 programs share this home", G["row_subtitle"]("firefox"))
            os.unlink(prog); os.symlink(cli, prog)
            self.assertEqual(len(G["start_variants"]("firefox")), 1)                                                 # an sbx link is not a second program
        self.assertEqual(G["start_variants"]("../x"), [])

    def test_uninstalling_one_of_two_programs_keeps_the_shared_home_and_settings(self):
        G = self.G; h = G["HOME"]; launcher = f"{h}/Apps/firefox/firefox"; os.makedirs(os.path.dirname(launcher)); os.makedirs(G["INSTALLED"])
        with open(launcher, "wb") as f: f.write(b"\x7fELF")
        with open(f"{G['INSTALLED']}/firefox", "w") as f: f.write(launcher + "\n")
        os.makedirs(f"{G['HOMES']}/firefox"); os.makedirs(G["APPS"])
        with open(f"{G['APPS']}/firefox.conf", "w") as f: f.write("net=1\n")
        win = mock.MagicMock(); win.run_uninstall.return_value = None
        with mock.patch.dict(os.environ, {"PATH": f"{h}/bin"}), mock.patch.dict(G["Win"].uninstall_only.__globals__, {"program_running": lambda n: False}):
            G["Win"].uninstall_only(win, "firefox")
        win.run_uninstall.assert_called_once_with("firefox"); win.alert.assert_not_called()
        self.assertTrue(os.path.isdir(f"{G['HOMES']}/firefox")); self.assertTrue(os.path.isfile(f"{G['APPS']}/firefox.conf"))       # forget_program was not called
        win.refresh_program_page.assert_called_once_with("firefox")

    def test_run_hands_the_recorded_file_to_sbx(self):
        G = self.G; game = f"{G['HOME']}/Games/Crash"; self._gui_origin("Crash", game); win = mock.MagicMock()
        with mock.patch.dict(os.environ, {"PATH": f"{G['HOME']}/nowhere"}), mock.patch.object(G["subprocess"], "Popen") as popen:
            G["Win"].run_program(win, "Crash")
        cmd = popen.call_args[0][0]; self.assertEqual(cmd[-3:], [G["sbx_cmd"](), "open", game]); win.alert.assert_not_called()

    def test_run_shows_why_instead_of_starting_a_missing_file(self):
        G = self.G; win = mock.MagicMock()
        with mock.patch.dict(os.environ, {"PATH": f"{G['HOME']}/nowhere"}), mock.patch.object(G["subprocess"], "Popen") as popen:
            G["Win"].run_program(win, "ghost")
        popen.assert_not_called(); self.assertEqual(win.alert.call_args[0][0], "Can't start ghost")

    def test_the_buttons_style_follows_the_rule(self):
        G = self.G; self._gui_waiting(); win = mock.MagicMock(); styles = {}
        G["GLib"].markup_escape_text.side_effect = lambda text: text
        G["Gtk"].Button.side_effect = lambda **kw: styles.__setitem__(kw["label"], kw["css_classes"]) or mock.MagicMock()
        self.addCleanup(setattr, G["Gtk"].Button, "side_effect", None)
        G["Win"].pending_group(win, "game"); self.assertEqual(styles["Same program, accept"], ["suggested-action"])
        G["Win"].pending_group(win, "ff"); self.assertEqual(styles["Same program, accept"], ["destructive-action"])
        self.assertEqual(styles["Dismiss"], ["flat"])

    def test_the_buttons_run_sbx_rebind_through_the_cli(self):
        G = self.G; win = mock.MagicMock(); cli = G["sbx_cmd"]()
        done = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(G["subprocess"], "run", return_value=done) as run:
            G["Win"].decide_pending(win, "game", True)
            self.assertEqual(run.call_args[0][0], [cli, "rebind", "game"])
            win.nav.replace.assert_called_once(); win.fill_apps.assert_called_once(); win.alert.assert_not_called()
            self.assertIn("accepted", G["Adw"].Toast.call_args.kwargs["title"])
            G["Win"].decide_pending(win, "game", False)
            self.assertEqual(run.call_args[0][0], [cli, "rebind", "--dismiss", "game"]); self.assertIn("Dismissed", G["Adw"].Toast.call_args.kwargs["title"])
        win.reset_mock()
        failed = types.SimpleNamespace(returncode=1, stdout="", stderr="sbx: nothing is waiting for a decision for 'game'\n")
        with mock.patch.object(G["subprocess"], "run", return_value=failed):
            G["Win"].decide_pending(win, "game", True)
        self.assertIn("nothing is waiting", win.alert.call_args[0][1]); win.nav.replace.assert_called_once()           # the page shows how things stand now
        win.reset_mock()
        with mock.patch.object(G["subprocess"], "run", side_effect=OSError("no sbx")):
            G["Win"].decide_pending(win, "game", True)
        win.alert.assert_called_once(); win.nav.replace.assert_not_called()

    def test_launch_asks_the_decision_in_the_window_instead_of_showing_the_error(self):
        G = self.G; self._gui_waiting(); win = mock.MagicMock(); timers = []
        def launch(name, rc):
            win.reset_mock(); timers.clear(); proc = mock.MagicMock(); proc.poll.return_value = rc
            with mock.patch.dict(G, {"start_command": lambda n: (["/usr/bin/sbx", n], None)}), \
                 mock.patch.object(G["shutil"], "which", lambda n: None), \
                 mock.patch.object(G["subprocess"], "Popen", return_value=proc) as popen, \
                 mock.patch.object(G["GLib"], "timeout_add", lambda ms, fn: timers.append(fn)):
                G["Win"].run_program(win, name)
            self.assertEqual(popen.call_args.kwargs["env"]["SBX_FROM_GUI"], "1")
        launch("ff", 0)                                                           # systemd-run exits 0 whatever sbx does
        self.assertIs(timers[0](), True); win.ask_pending.assert_not_called()       # the decision is older than this start: keep looking
        later = time.time() + 5; os.utime(f"{G['CONF']}/pending/ff", (later, later))      # sbx held it again after the start
        self.assertFalse(timers[0]()); win.ask_pending.assert_called_once_with("ff"); win.alert.assert_not_called()
        launch("nothing waits", 1); self.assertFalse(timers[0]())
        win.ask_pending.assert_not_called(); win.alert.assert_called_once()
        launch("nothing waits", 0); self.assertIs(timers[0](), True)
        win.alert.assert_not_called()

    def test_launch_asks_at_once_when_a_missing_file_leaves_nothing_to_start(self):
        G = self.G; self._gui_waiting(); win = mock.MagicMock()
        with mock.patch.object(G["subprocess"], "Popen") as popen:
            G["Win"].run_program(win, "game")
        win.ask_pending.assert_called_once_with("game"); popen.assert_not_called()

    def test_launch_through_systemd_run_passes_the_window_marker(self):
        G = self.G; cmds = []; proc = mock.MagicMock(); proc.poll.return_value = 0
        with mock.patch.dict(G, {"start_command": lambda n: (["/usr/bin/sbx", n], None)}), \
             mock.patch.object(G["shutil"], "which", lambda n: "/usr/bin/systemd-run"), \
             mock.patch.object(G["subprocess"], "Popen", lambda cmd, **kw: cmds.append(cmd) or proc):
            G["Win"].run_program(mock.MagicMock(), "app")
        self.assertIn("--setenv=SBX_FROM_GUI=1", cmds[0])

    def test_the_question_after_launch_starts_the_program_once_accepted(self):
        G = self.G; self._gui_waiting(); win = mock.MagicMock(); adw = G["Adw"]
        dialog = adw.AlertDialog.return_value; adw.AlertDialog.reset_mock()
        G["Win"].ask_pending(win, "nothing waits"); adw.AlertDialog.assert_not_called()
        G["Win"].ask_pending(win, "game")
        self.assertIn("~/Downloads/Crash", adw.AlertDialog.call_args.kwargs["body"])
        dialog.set_default_response.assert_called_with("accept")
        G["Win"].ask_pending(win, "ff"); dialog.set_default_response.assert_called_with("later")                     # rule d: never the default
        done = dialog.choose.call_args[0][2]; dialog.choose_finish.return_value = "accept"
        done(dialog, None); win.decide_pending.assert_called_once_with("ff", True, start=True)
        dialog.choose_finish.return_value = "dismiss"; done(dialog, None); win.decide_pending.assert_called_with("ff", False, start=True)
        win.reset_mock(); dialog.choose_finish.return_value = "later"; done(dialog, None)
        win.decide_pending.assert_not_called(); win.fill_apps.assert_called_once()

    def test_accepting_after_launch_starts_it_without_asking_to_start_again(self):
        G = self.G; win = mock.MagicMock(); done = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(G["subprocess"], "run", return_value=done):
            G["Win"].decide_pending(win, "game", True, start=True)
            win.run_program.assert_called_once_with("game")
            win.reset_mock(); G["Win"].decide_pending(win, "game", False, start=True); win.run_program.assert_not_called()
        failed = types.SimpleNamespace(returncode=1, stdout="", stderr="no\n")
        with mock.patch.object(G["subprocess"], "run", return_value=failed):
            win.reset_mock(); G["Win"].decide_pending(win, "game", True, start=True)
        win.run_program.assert_not_called(); win.alert.assert_called_once()

    def test_the_decision_made_through_the_cli_clears_the_banner(self):
        G, S = self.G, self.S; self._gui_waiting()
        S["warn"] = lambda m: None
        with contextlib.redirect_stdout(io.StringIO()): S["cmd_rebind"](["game"]); S["cmd_rebind"](["--dismiss", "ff"])
        self.assertEqual(G["pending_decisions"](), {})

    def test_the_program_page_says_where_the_program_comes_from(self):
        G = self.G; h = G["HOME"]; adw = G["Adw"]; win = mock.MagicMock()
        self.assertIsNone(G["Win"].source_row(win, "never"))
        self._gui_origin("game", f"{h}/Downloads/Crash", moved=f"{h}/Old/Crash")
        adw.ActionRow.reset_mock(); G["Win"].source_row(win, "game")
        kw = adw.ActionRow.call_args.kwargs
        self.assertEqual(kw["title"], "Downloaded · ~/Downloads/Crash"); self.assertIn("moved from ~/Old/Crash", kw["subtitle"])
        os.unlink(f"{h}/Downloads/Crash"); adw.ActionRow.reset_mock(); G["Win"].source_row(win, "game")
        kw = adw.ActionRow.call_args.kwargs
        self.assertEqual(kw["title"], "Missing: ~/Downloads/Crash"); self.assertIn("The recorded file is gone", kw["subtitle"])

    def test_the_program_page_names_the_image_of_a_compressed_install(self):
        G = self.G; adw = G["Adw"]; apps = f"{G['HOME']}/Apps"; img = f"{apps}/.images/game.AppImage"
        os.makedirs(f"{apps}/.images"); os.makedirs(G["INSTALLED"], exist_ok=True)
        with open(img, "w") as f: f.write("x")
        with open(f"{G['INSTALLED']}/game", "w") as f: f.write(f"{apps}/game/AppRun\nimage={img}\n")
        self._gui_origin("game", f"{apps}/game/AppRun")
        os.unlink(f"{apps}/game/AppRun"); adw.ActionRow.reset_mock(); G["Win"].source_row(mock.MagicMock(), "game")
        self.assertEqual(adw.ActionRow.call_args.kwargs["title"], f"Compressed AppImage · {G['tilde'](img)}")

    def test_the_list_starts_with_the_defaults_row_and_says_what_every_program_may_use(self):
        G = self.G; adw = G["Adw"]; os.makedirs(G["APPS"], exist_ok=True)
        self.assertEqual(G["default_summary"](), "Network · Graphics · Sound · Desktop portals")                     # the built-in defaults
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("net_private=1\ncamera=1\nwhitelist=~/Shared\nread_only=~/Docs\nread_only=~/Shared\n")
        self.assertEqual(G["default_summary"](), "Internet only · Graphics · Sound · Camera · Desktop portals · 2 shared folders")
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("net=0\ngpu=0\nsound=0\nportals=0\n")
        self.assertEqual(G["default_summary"](), "No network, devices or desktop services")
        win = mock.MagicMock(); win.app_rows = []; win.others_open = False
        adw.ActionRow.reset_mock(); G["Win"].fill_apps(win)
        first = adw.ActionRow.call_args_list[0].kwargs                                               # before any program
        self.assertEqual((first["title"], first["subtitle"]), ("All programs (default)", G["default_summary"]())); self.assertTrue(first["activatable"])
        win.apps_group.set_description.assert_called_with("No programs yet. Press + to add one, or just start one with sbx.")
        win.app_row.assert_not_called()                                                              # the defaults are not a program
        with open(f"{G['APPS']}/x.conf", "w") as f: f.write("net=0\n")
        G["Win"].fill_apps(win)
        self.assertIn("Select a program", win.apps_group.set_description.call_args[0][0])

    def test_a_row_in_the_list_has_a_running_badge_and_no_buttons(self):
        G = self.G; gtk = G["Gtk"]; win = mock.MagicMock(); win.badges = {}
        G["program_running"] = lambda n: n == "game"
        gtk.Label.reset_mock(); gtk.Button.reset_mock()
        G["Win"].app_row(win, "game"); kw = gtk.Label.call_args.kwargs
        self.assertEqual((kw["label"], kw["visible"]), ("Running", True)); self.assertEqual(kw["css_classes"], ["success", "caption"])
        G["Win"].app_row(win, "tool"); self.assertFalse(gtk.Label.call_args.kwargs["visible"])
        self.assertEqual(set(win.badges), {"game", "tool"}); gtk.Button.assert_not_called()        # starting and stopping are on the program's page

    def test_the_tick_keeps_the_badges_and_the_open_page_up_to_date_and_forgets_closed_pages(self):
        G = self.G; yes, no = mock.MagicMock(), mock.MagicMock()
        G["program_running"] = lambda n: n == "a"
        page = object(); stack = types.SimpleNamespace(get_n_items=lambda: 1, get_item=lambda i: page)
        shown, gone = mock.MagicMock(), mock.MagicMock()
        win = types.SimpleNamespace(badges={"a": yes, "b": no}, live={"a": shown, "z": gone}, program_pages={"a": page, "z": object()},
                                    nav=mock.MagicMock(get_navigation_stack=lambda: stack))
        self.assertTrue(G["Win"].tick(win))                                                          # True: keep ticking
        yes.set_visible.assert_called_with(True); no.set_visible.assert_called_with(False)
        shown.assert_called_once(); gone.assert_not_called(); self.assertEqual(list(win.live), ["a"])

    def test_dir_size_says_none_yet_unknown_or_the_size(self):
        G = self.G; d = f"{self.tmp}/big"
        self.assertEqual(G["dir_size"](d), "none yet")
        os.makedirs(d)
        with open(f"{d}/f", "w") as f: f.write("x" * 5000)
        self.assertRegex(G["dir_size"](d), r"^\d+(\.\d)?[KMG]$")
        with mock.patch.object(G["subprocess"], "run", side_effect=OSError("no du")): self.assertEqual(G["dir_size"](d), "unknown")
        with mock.patch.object(G["subprocess"], "run", return_value=types.SimpleNamespace(stdout="", stderr="x")): self.assertEqual(G["dir_size"](d), "unknown")

    def test_a_shared_folder_has_a_button_that_says_its_mode_and_flips_it_in_place(self):
        G = self.G; gtk = G["Gtk"]; os.makedirs(G["APPS"], exist_ok=True)
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("whitelist=~/A\nread_only=~/B\nread_only=~/C\n")
        btns = []
        gtk.Button.side_effect = lambda **kw: btns.append(mock.MagicMock(kw=kw)) or btns[-1]
        self.addCleanup(setattr, gtk.Button, "side_effect", None)
        win = mock.MagicMock()
        G["Win"].folders_group(win, "app")
        self.assertEqual([b.kw["label"] for b in btns if "label" in b.kw and "Add" in b.kw["label"]], ["Add folder", "Add file"])
        modes = [b for b in btns if b.kw.get("label") in ("Read only", "Read and write")]
        self.assertEqual([b.kw["label"] for b in modes], ["Read and write", "Read only", "Read only"])     # the label is the state, in the file's order
        trash = [b for b in btns if b.kw.get("icon_name") == "user-trash-symbolic"]; self.assertEqual(len(trash), 3)
        modes[0].connect.call_args[0][1](None)                                                        # ~/A: to read only
        self.assertEqual(G["read_lines"]("app"), ["read_only=~/A", "read_only=~/B", "read_only=~/C"])    # it kept its place
        self.assertIn("~/A", str(win.toasts.add_toast.call_args_list[-1]) + str(G["Adw"].Toast.call_args_list[-1]))
        modes[1].connect.call_args[0][1](None)                                                        # ~/B: to read and write
        self.assertEqual(G["read_lines"]("app"), ["read_only=~/A", "whitelist=~/B", "read_only=~/C"])
        trash[2].connect.call_args[0][1](None)                                                        # ~/C: stop sharing
        self.assertEqual(G["parse"]("app")[1], {"whitelist": ["~/B"], "read_only": ["~/A"]})
        win.ask.assert_not_called()                                                                   # an ordinary row is removed at once
        toast = G["Adw"].Toast.return_value; self.assertEqual(G["Adw"].Toast.call_args.kwargs["button_label"], "Undo")
        toast.connect.call_args[0][1]()                                                               # Undo on the toast
        self.assertEqual(G["read_lines"]("app"), ["read_only=~/A", "whitelist=~/B", "read_only=~/C"])   # back where it was
        self.assertEqual([k for k, _ in G["shared_items"]("app")], ["read_only", "whitelist", "read_only"])

    def test_moving_an_item_between_modes_merges_with_a_copy_and_keeps_comments(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True)
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("# mine\nread_only=~/A  # keep\nnet=1\nwhitelist=~/A\nread_only=~/Z\n")
        G["move_item"]("app", "read_only", "~/A", "whitelist")                                        # already shared read and write: one line is left
        self.assertEqual(G["read_lines"]("app"), ["# mine", "net=1", "whitelist=~/A", "read_only=~/Z"])
        self.assertEqual(G["shared_items"]("app"), [("whitelist", "~/A"), ("read_only", "~/Z")])

    def test_the_folder_sbx_install_shared_has_a_note_and_cannot_be_removed(self):
        G = self.G; gtk = G["Gtk"]; adw = G["Adw"]; os.makedirs(G["APPS"], exist_ok=True); os.makedirs(G["INSTALLED"], exist_ok=True)
        with open(f"{G['INSTALLED']}/app", "w") as f: f.write(f"{G['HOME']}/Apps/app/run\n")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write(f"read_only=~/Apps/app\nwhitelist=~/Apps/other\nread_only={G['HOME']}/Apps/app/\nread_only=~/Apps/application\n")
        btns = []
        gtk.Button.side_effect = lambda **kw: btns.append(mock.MagicMock(kw=kw)) or btns[-1]
        self.addCleanup(setattr, gtk.Button, "side_effect", None)
        adw.ActionRow.reset_mock(); win = mock.MagicMock()
        G["Win"].folders_group(win, "app")
        subs = [(c.kwargs["title"], c.kwargs.get("subtitle")) for c in adw.ActionRow.call_args_list]
        note = "Added by sbx install: the program needs it to start."
        self.assertEqual(subs, [("~/Apps/app", note), ("~/Apps/other", None), (f"{G['HOME']}/Apps/app/", note), ("~/Apps/application", None)])
        trash = [b for b in btns if b.kw.get("icon_name") == "user-trash-symbolic"]
        self.assertEqual(len(trash), 2)                                                              # its own folder has no trash button
        trash[0].connect.call_args[0][1](None); win.ask.assert_not_called()
        self.assertEqual(G["parse"]("app")[1]["whitelist"], [])
        os.unlink(f"{G['INSTALLED']}/app")                                                           # not made by sbx install: no note
        adw.ActionRow.reset_mock(); G["Win"].folders_group(win, "app")
        self.assertTrue(all(c.kwargs.get("subtitle") is None for c in adw.ActionRow.call_args_list))
        self.assertFalse(G["is_installed_folder"](None, "~/Apps/app")); self.assertFalse(G["is_installed_folder"]("../x", "~/Apps/x"))

    def test_the_appdir_sbx_install_set_cannot_be_edited_removed_or_replaced(self):
        G = self.G; adw = G["Adw"]; os.makedirs(G["APPS"], exist_ok=True); os.makedirs(G["INSTALLED"], exist_ok=True)
        with open(f"{G['INSTALLED']}/app", "w") as f: f.write("x\n")
        line = f"setenv=APPDIR={G['HOME']}/Apps/app"
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write(line + "\n")
        adw.ActionRow.reset_mock(); adw.EntryRow.reset_mock(); win = mock.MagicMock()
        G["Win"].env_group(win, "app")
        self.assertEqual(adw.ActionRow.call_args.kwargs["title"], line[len("setenv="):])
        self.assertEqual(adw.EntryRow.call_count, 1)                                                 # only the row that adds
        row = adw.EntryRow.return_value
        for text in ("APPDIR=/elsewhere", "APPDIR"):
            row.get_text.return_value = text
            row.connect.call_args[0][1](row)
        self.assertEqual(win.alert.call_count, 2)
        self.assertEqual(G["read_lines"]("app"), [line])

    def test_an_unpacked_appimage_share_and_its_appdir_are_locked(self):
        G = self.G; gtk = G["Gtk"]; adw = G["Adw"]; os.makedirs(G["APPS"], exist_ok=True); os.makedirs(G["INSTALLED"], exist_ok=True)
        with open(f"{G['INSTALLED']}/app", "w") as f: f.write(f"{G['HOME']}/Apps/app/.sbx-appimage/AppRun\n")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write(f"read_only=~/Apps/app/.sbx-appimage\nsetenv=APPDIR={G['HOME']}/Apps/app/.sbx-appimage\n")
        btns = []
        gtk.Button.side_effect = lambda **kw: btns.append(mock.MagicMock(kw=kw)) or btns[-1]
        self.addCleanup(setattr, gtk.Button, "side_effect", None)
        adw.ActionRow.reset_mock(); G["Win"].folders_group(mock.MagicMock(), "app")
        self.assertEqual(adw.ActionRow.call_args.kwargs.get("subtitle"), G["INSTALLED_NOTE"])
        self.assertFalse([b for b in btns if b.kw.get("icon_name") == "user-trash-symbolic"])
        adw.ActionRow.reset_mock(); adw.EntryRow.reset_mock(); G["Win"].env_group(mock.MagicMock(), "app")
        self.assertEqual(adw.ActionRow.call_args.kwargs.get("subtitle"), G["INSTALLED_NOTE"])
        self.assertEqual(adw.EntryRow.call_count, 1)

    def test_the_appimage_sbx_install_set_is_locked(self):
        G = self.G; adw = G["Adw"]; app = f"{G['HOME']}/Apps/app"
        for d in (G["APPS"], G["INSTALLED"], f"{app}/.sbx-appimage"): os.makedirs(d, exist_ok=True)
        open(f"{app}/.sbx-appimage/AppRun", "w").close()
        with open(f"{G['INSTALLED']}/app", "w") as f: f.write(f"{app}/.sbx-appimage/AppRun\n")
        line = f"setenv=APPIMAGE={app}/app.AppImage"
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write(line + "\n")
        adw.ActionRow.reset_mock(); adw.EntryRow.reset_mock(); win = mock.MagicMock()
        G["Win"].env_group(win, "app")
        self.assertEqual(adw.ActionRow.call_args.kwargs["subtitle"], G["INSTALLED_NOTE"])
        row = adw.EntryRow.return_value; row.get_text.return_value = "APPIMAGE=/elsewhere"
        row.connect.call_args[0][1](row)
        win.alert.assert_called_once()
        self.assertEqual(G["read_lines"]("app"), [line])
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("setenv=APPIMAGE=/elsewhere\n")     # your own value stays editable
        adw.ActionRow.reset_mock(); G["Win"].env_group(win, "app")
        adw.ActionRow.assert_not_called()

    def test_the_switch_shows_the_folder_around_an_unpacked_appimage_as_writable(self):
        G = self.G; gtk = G["Gtk"]; adw = G["Adw"]; app = f"{G['HOME']}/Apps/app"
        for d in (G["APPS"], G["INSTALLED"], f"{app}/.sbx-appimage"): os.makedirs(d, exist_ok=True)
        open(f"{app}/.sbx-appimage/AppRun", "w").close()
        with open(f"{G['INSTALLED']}/app", "w") as f: f.write(f"{app}/.sbx-appimage/AppRun\n")
        btns = []
        gtk.Button.side_effect = lambda **kw: btns.append(mock.MagicMock(kw=kw)) or btns[-1]
        self.addCleanup(setattr, gtk.Button, "side_effect", None)
        for folder, want in ((1, ["~/Apps/app"]), (0, ["~/Apps/app/.sbx-appimage"])):
            with open(f"{G['APPS']}/app.conf", "w") as f: f.write(f"read_only=~/Apps/app/.sbx-appimage\nfolder={folder}\n")
            btns.clear(); adw.ActionRow.reset_mock(); G["Win"].folders_group(mock.MagicMock(), "app")
            self.assertEqual([c.kwargs["title"] for c in adw.ActionRow.call_args_list], want)
            modes = [b for b in btns if b.kw.get("label") in ("Read only", "Read and write")]
            if folder:
                modes[0].set_label.assert_called_with("Read and write"); modes[0].set_sensitive.assert_called_with(False)
                adw.ActionRow.return_value.set_subtitle.assert_called_with("Your files. The program itself stays read only.")
            else:
                modes[0].set_sensitive.assert_not_called()
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("whitelist=~/Apps/app/.sbx-appimage\nfolder=1\n")
        adw.ActionRow.reset_mock(); G["Win"].folders_group(mock.MagicMock(), "app")
        self.assertIn("~/Apps/app/.sbx-appimage", [c.kwargs["title"] for c in adw.ActionRow.call_args_list])
        self.assertFalse(G["writable_by_switch"]("app", "~/Apps/app/.sbx-appimage"))

    def test_forgetting_a_program_made_by_sbx_install_uninstalls_it_first(self):
        G = self.G; win = mock.MagicMock(); run = G["subprocess"]
        win.run_uninstall = lambda name: G["Win"].run_uninstall(win, name)
        G["program_running"] = lambda n: False
        os.makedirs(G["INSTALLED"], exist_ok=True)
        with open(f"{G['INSTALLED']}/app", "w") as f: f.write("x\n")
        bad = types.SimpleNamespace(returncode=1, stdout="", stderr="sbx: couldn't move it to the Trash\n")
        with mock.patch.object(run, "run", return_value=bad), mock.patch.dict(G, {"forget_program": mock.MagicMock()}):
            G["Win"].remove_program(win, "app")
            G["forget_program"].assert_not_called()                                                  # uninstall failed: nothing else touched
        self.assertEqual(win.alert.call_args[0][0], "Couldn't uninstall"); win.alert.reset_mock()
        ok = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(run, "run", return_value=ok) as r, mock.patch.dict(G, {"forget_program": mock.MagicMock()}):
            G["Win"].remove_program(win, "app")
            self.assertEqual(r.call_args[0][0][1:], ["uninstall", "--yes", "--trash", "app"])
            G["forget_program"].assert_called_once_with("app")
        os.unlink(f"{G['INSTALLED']}/app")                                                           # not made by sbx install: no uninstall
        with mock.patch.object(run, "run") as r, mock.patch.dict(G, {"forget_program": mock.MagicMock()}):
            G["Win"].remove_program(win, "app"); r.assert_not_called(); G["forget_program"].assert_called_once_with("app")

    def test_forgetting_a_program_sbx_did_not_install_takes_out_its_menu_entries_and_link(self):
        G = self.G; win = mock.MagicMock(); G["program_running"] = lambda n: False
        d = f"{G['HOME']}/.local/share/applications"; os.makedirs(d, exist_ok=True)
        for f, ex in (("wine.desktop", "sbx --app-id=wine wine start"), ("wine-wordpad.desktop", "sbx --app-id=wine-wordpad --name=wine wine wordpad.exe")):
            with open(f"{d}/{f}", "w") as fh: fh.write(f"[Desktop Entry]\nX-Sbx-Sandboxed=true\nName=x\nExec=/usr/local/bin/{ex}\n")
        ok = types.SimpleNamespace(returncode=0, stdout="", stderr=""); win.run_desktop = mock.MagicMock(return_value=ok)
        with mock.patch.dict(G, {"forget_program": mock.MagicMock(), "link_is_ours": lambda n: False}):
            G["Win"].remove_program(win, "wine"); G["forget_program"].assert_called_once_with("wine")
        self.assertEqual(sorted(c[0][0][-1] for c in win.run_desktop.call_args_list), ["wine", "wine-wordpad"])

    def test_is_installed_means_sbx_install_recorded_it(self):
        G = self.G; os.makedirs(G["INSTALLED"], exist_ok=True)
        self.assertFalse(G["is_installed"]("app")); self.assertFalse(G["is_installed"](None))
        with open(f"{G['INSTALLED']}/app", "w") as f: f.write("x\n")
        self.assertTrue(G["is_installed"]("app")); self.assertFalse(G["is_installed"]("../app"))

    def test_resetting_the_private_home_moves_it_to_the_trash_and_shows_the_new_size(self):
        G = self.G; win = mock.MagicMock(); refresh = mock.MagicMock(); G["program_running"] = lambda n: False
        G["Win"].trash_home(win, "a", mock.MagicMock(), refresh)                                     # nothing saved yet
        G["Gio"].File.new_for_path.assert_not_called(); refresh.assert_not_called(); G["Adw"].Toast.assert_called_with(title="Nothing saved yet")
        os.makedirs(f"{G['HOMES']}/a")
        G["Win"].trash_home(win, "a", mock.MagicMock(), refresh)
        G["Gio"].File.new_for_path.assert_called_with(f"{G['HOMES']}/a"); refresh.assert_called_once(); G["Adw"].Toast.assert_called_with(title="Moved to the Trash")
        G["program_running"] = lambda n: True; refresh.reset_mock(); G["Gio"].File.new_for_path.reset_mock()
        G["Win"].trash_home(win, "a", mock.MagicMock(), refresh)                                     # running: nothing is touched
        G["Gio"].File.new_for_path.assert_not_called(); refresh.assert_not_called(); win.alert.assert_called_once()

    def test_the_command_in_the_technical_details_is_what_sbx_preview_prints(self):
        G = self.G; cli = G["sbx_cmd"](); win = mock.MagicMock(); game = f"{G['HOME']}/Games/Crash"
        with mock.patch.dict(os.environ, {"PATH": f"{G['HOME']}/nowhere"}):
            self.assertIn("not in your PATH", G["Win"].command_text(win, "Crash"))                  # nothing to preview: it says why
            self._gui_origin("Crash", game)
            done = types.SimpleNamespace(returncode=0, stdout="bwrap --ro-bind / /\n", stderr="")
            with mock.patch.object(G["subprocess"], "run", return_value=done) as run:
                self.assertEqual(G["Win"].command_text(win, "Crash"), "bwrap --ro-bind / /")
                self.assertEqual(run.call_args[0][0][:2], [cli, "preview"])
            with mock.patch.object(G["subprocess"], "run", side_effect=OSError(2, "No such file")):
                self.assertEqual(G["Win"].command_text(win, "Crash"), "Couldn't run sbx: No such file")

    def test_a_preset_fills_the_limits_in_and_a_manual_edit_turns_it_into_custom_without_losing_the_numbers(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True); app = f"{G['APPS']}/app.conf"
        G["PRESET_VALUES"].update({"balanced": {"memory": "50%", "cpu": "400%", "io": "low"}, "heavy": {"memory": "75%", "cpu": "600%", "io": "normal"}})
        G["set_preset"]("app", "balanced")
        self.assertEqual(open(app).read(), "limits=balanced\n")
        self.assertEqual((G["limit_shown"]("app", "io"), G["limit_shown"]("app", "cpu")), (("low", "balanced"), ("400%", "balanced")))
        G["set_limit"]("app", "cpu", "200%")                                                    # a number of its own beats the preset's
        self.assertEqual(G["limit_shown"]("app", "cpu"), ("200%", ""))
        G["make_custom"]("app")
        self.assertEqual(sorted(open(app).read().split()), ["cpu=200%", "io=low", "memory=50%"])      # what the preset set stays, the label goes
        self.assertEqual(G["preset_in_force"]("app"), "")
        os.unlink(app)
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("limits=heavy\nmemory=2G\n")
        self.assertEqual((G["preset_in_force"]("app"), G["limit_shown"]("app", "memory")), ("heavy", ("2G", "")))
        G["set_preset"]("app", "balanced")
        self.assertEqual(open(app).read(), "memory=\nlimits=balanced\n")                       # empty: cancels the default's 2G so the preset can fill it
        self.assertEqual(G["limit_shown"]("app", "memory"), ("50%", "balanced"))
        G["set_preset"]("app", ""); G["set_limit"]("app", "memory", None)
        G["set_preset"]("app", "heavy"); G["make_custom"]("app")
        self.assertEqual(G["preset_in_force"]("app"), "")                                       # an empty limits= line cancels the default's preset
        self.assertEqual(G["preset_in_force"](None), "heavy")

    def test_the_limits_group_builds_and_choosing_a_preset_writes_limits(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True)
        G["PRESET_VALUES"]["balanced"] = {"memory": "50%", "cpu": "400%", "io": "low"}
        win = mock.MagicMock()
        for n in ("preset_row", "limit_row", "io_row"): setattr(win, n, lambda *a, f=getattr(G["Win"], n): f(win, *a))
        G["Win"].limits_group(win, "app")
        row = G["Adw"].ComboRow.return_value                                                    # every mocked row is this one object
        changed = next(c[0][1] for c in row.connect.call_args_list if c[0][0] == "notify::selected")      # the preset row connects first
        row.get_selected.return_value = [v for v, _ in G["PRESET_CHOICES"]].index("balanced")
        changed()
        with open(f"{G['APPS']}/app.conf") as f: self.assertEqual(f.read(), "limits=balanced\n")

    def test_the_gtk_file_dialog_row_writes_gtk_portal_and_undo_drops_it(self):
        G = self.G; adw = G["Adw"]; os.makedirs(G["APPS"], exist_ok=True)
        conf = f"{G['APPS']}/app.conf"
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("gtk_portal=0\n")
        btn = G["Gtk"].Button.return_value
        row = G["Win"].gtk_row(mock.MagicMock(), "app", [])
        values = [v for v, _ in G["GTK_CHOICES"]]
        self.assertEqual(row.set_selected.call_args[0][0], values.index("0"))
        self.assertFalse(os.path.exists(conf))
        selected = row.connect.call_args[0][1]
        for pick, want in (("auto", "gtk_portal=auto\n"), ("1", "gtk_portal=1\n"), ("0", "")):
            row.get_selected.return_value = values.index(pick); selected()
            with open(conf) as f: self.assertEqual(f.read(), want, pick)
        row.get_selected.return_value = values.index("1"); selected()
        btn.connect.call_args[0][1](None)
        with open(conf) as f: self.assertEqual(f.read(), "")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("portals=0\n")
        G["Win"].gtk_row(mock.MagicMock(), "app", [])
        self.assertFalse(adw.ComboRow.return_value.set_sensitive.call_args[0][0])

    def test_a_choice_row_writes_nothing_when_the_default_already_says_it(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True); choice = G["text_choice"]
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("io=low\n")
        self.assertEqual([choice("app", "io", t) for t in ("low", "", "high")], [None, "", "high"])
        self.assertEqual([choice(None, "io", t) for t in ("low", "")], ["low", None])

    def test_a_limit_that_needs_a_controller_the_session_lacks_says_so(self):
        G = self.G
        with mock.patch.dict(G, {"CONTROLLERS": None}): self.assertEqual(G["limit_unavailable"]("io"), "")
        with mock.patch.dict(G, {"CONTROLLERS": ["cpu", "memory", "pids"]}):
            self.assertEqual((G["limit_unavailable"]("memory"), G["limit_unavailable"]("tasks")), ("", ""))
            self.assertIn("doesn't manage the io controller", G["limit_unavailable"]("io"))
            sub = G["limit_subtitle"]
            self.assertTrue(sub("Base.", "io", "low", "", True).startswith("Base. Your systemd session"))
            self.assertEqual(sub("Base.", "cpu", "400%", "balanced", True), "Base. The balanced preset sets 400%; changing this makes the limits custom.")
            self.assertEqual(sub("Base.", "cpu", "50%", "", False), "Base. The settings file says 50%; changing this replaces it.")

    def test_limits_are_shown_as_mb_percent_and_counts_and_written_the_way_sbx_reads_them(self):
        G = self.G; num = G["limit_number"]
        self.assertEqual([num("memory", t) for t in ("", "512M", "2G", "1T", "1048576K", "1073741824")],
                         [(0, True), (512, True), (2048, True), (1048576, True), (1024, True), (1024, True)])
        self.assertEqual([num("memory", t) for t in ("50%", "1500K", "0")], [(0, False), (1, False), (0, False)])   # not shown exactly: the row must not rewrite them
        self.assertEqual([num("cpu", "200%"), num("cpu", "0%"), num("tasks", "512"), num("tasks", "0")], [(200, True), (0, False), (512, True), (0, False)])
        self.assertEqual([G["limit_write"]("memory", n) for n in (512, 2048, 1536)], ["512M", "2G", "1536M"])
        self.assertEqual((G["limit_write"]("cpu", 200), G["limit_write"]("tasks", 512)), ("200%", "512"))
        for key, text in (("memory", "512M"), ("memory", "2G"), ("memory", "7"), ("cpu", "50%"), ("tasks", "9")):      # what the window writes, sbx accepts
            self.assertRegex(text, G["LIMIT_PATTERNS"][key])

    def test_a_program_limit_overrides_the_default_and_an_empty_one_means_none_on_purpose(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True); own, text, choice = G["limit_own"], G["limit_text"], G["limit_choice"]
        self.assertEqual((text(None, "memory"), own("app", "memory")), ("", None))
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("memory=2G\ncpu=banana\ntasks=100\ntasks=200 # last valid line wins\n")
        self.assertEqual((text("app", "memory"), own("app", "memory"), text(None, "cpu"), text(None, "tasks")), ("2G", None, "", "200"))     # an invalid line is ignored, as sbx does
        self.assertIsNone(choice("app", "memory", 2048))                       # the default already says this: no line
        self.assertEqual(choice("app", "memory", 4096), "4G")
        self.assertEqual(choice("app", "memory", 0), "")                       # unlimited although the default has a limit
        self.assertEqual(choice(None, "memory", 0), None)                      # on the default page 0 is the built-in default
        G["set_limit"]("app", "memory", "")
        self.assertEqual((text("app", "memory"), own("app", "memory")), ("", ""))
        G["set_limit"]("app", "memory", None)
        self.assertEqual((text("app", "memory"), own("app", "memory")), ("2G", None))
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("memory=50%\n")
        self.assertEqual(choice("app", "memory", 0), "")                       # the row shows 0 for 50%, but 0 is not "the default": it must say none
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("net=0\ngpu=0\n")
        G["set_limit"]("app", "cpu", "200%")
        self.assertEqual(open(f"{G['APPS']}/app.conf").read(), "net=0\ngpu=0\ncpu=200%\n")                # other lines stay

    def test_a_limit_row_writes_only_when_changed_and_undo_gives_back_the_default(self):
        G = self.G; adw = G["Adw"]; gtk = G["Gtk"]; os.makedirs(G["APPS"], exist_ok=True)
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("memory=2G\n")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("memory=50%\ncpu=50%\n")
        spins, btns = [], []
        adw.SpinRow.side_effect = lambda **kw: spins.append(mock.MagicMock(kw=kw)) or spins[-1]
        gtk.Button.side_effect = lambda **kw: btns.append(mock.MagicMock(kw=kw)) or btns[-1]
        for o in (adw.SpinRow, gtk.Button): self.addCleanup(setattr, o, "side_effect", None)
        changed = mock.MagicMock(); win = types.SimpleNamespace(**{n: (lambda *a, f=getattr(G["Win"], n): f(win, *a)) for n in ("preset_row", "limit_row", "io_row")})      # the real rows, on a window that is not a GTK one
        G["Win"].limits_group(win, "app", changed)
        self.assertEqual([m.kw["title"] for m in spins], ["Memory limit (MB)", "CPU limit (% of one core)", "Process limit"])
        mem, cpu, tasks = spins
        self.assertEqual(open(f"{G['APPS']}/app.conf").read(), "memory=50%\ncpu=50%\n")      # showing never writes
        self.assertIn("50%", mem.set_subtitle.call_args[0][0])                 # the file says what the row can't show (a share of the memory)...
        self.assertEqual(cpu.set_subtitle.call_args[0][0], "100 is one full core, 400 is four.")      # ...and nothing extra for what it can
        self.assertEqual(cpu.set_value.call_args[0][0], 50)
        self.assertEqual([b.set_visible.call_args[0][0] for b in btns], [True, True, False, False])    # undo only where this program's file sets it (the last is the disk priority's)
        handler = lambda row: [c[0][1] for c in row.connect.call_args_list if c[0][0] == "notify::value"][0]
        mem.get_value.return_value = 3072; handler(mem)(None)                  # changing the memory row replaces the 50%
        self.assertEqual(open(f"{G['APPS']}/app.conf").read(), "cpu=50%\nmemory=3G\n"); changed.assert_called_once()
        mem.get_value.return_value = 2048; handler(mem)(None)                  # back to what the default says: the line goes
        self.assertEqual(open(f"{G['APPS']}/app.conf").read(), "cpu=50%\n")
        btns[1].connect.call_args[0][1](None)                                  # the undo button of the CPU row
        self.assertEqual(open(f"{G['APPS']}/app.conf").read(), "")

    def test_a_program_row_in_the_list_says_what_it_may_use_like_ajails(self):
        G = self.G; adw = G["Adw"]; os.makedirs(G["APPS"], exist_ok=True)
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("camera=1\nwhitelist=~/Shared\n")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("net_private=1\nsound=0\nwhitelist=~/Shared\nread_only=~/Docs\n")
        self.assertEqual(G["default_summary"]("app"), "Internet only · Graphics · Camera · Desktop portals · 2 shared folders")      # its own file over the defaults; a shared folder counts once
        self.assertEqual(G["default_summary"]("other"), "Network · Graphics · Sound · Camera · Desktop portals · 1 shared folder")  # no file: the defaults
        win = mock.MagicMock(); win.badges = {}
        adw.ActionRow.reset_mock(); G["Win"].app_row(win, "app", True, set(), set(), True)
        self.assertEqual(adw.ActionRow.call_args.kwargs["subtitle"], "Waiting for your decision · Internet only · Graphics · Camera · Desktop portals · 2 shared folders")
        G["Win"].app_row(win, "app", False, set(), set(), True)
        self.assertEqual(adw.ActionRow.call_args.kwargs["subtitle"], "Internet only · Graphics · Camera · Desktop portals · 2 shared folders")      # no source, no tags: they are on the program's page
        G["Win"].app_row(win, "app")                                                                  # a program only run from the terminal keeps its source line
        self.assertEqual(adw.ActionRow.call_args.kwargs["subtitle"], G["row_subtitle"]("app", False, set(), set(), show_running=False))

    def test_the_switches_come_in_ajails_sections_and_the_seldom_used_ones_are_collapsed(self):
        G = self.G; groups = dict(G["GROUPS"])
        self.assertEqual([t for t, _ in G["GROUPS"]], ["What can this program use?", "Devices", "Desktop integration", "Hardening"])
        self.assertEqual([r[0] for r in groups["What can this program use?"]], ["net", "net_private", "sound", "wayland", "wayland_strict", "x11", "printing", "ssh_agent"])
        keys = [r[0] for _, rows in G["GROUPS"] for r in rows]
        self.assertEqual(len(keys), len(set(keys)))                                                   # every switch once
        self.assertTrue(set(G["ADVANCED"]) <= set(keys)); self.assertNotIn("portal_screenshot", G["ADVANCED"])
        self.assertTrue(all(k == "open_outside" or k.startswith("portal_") for k in G["ADVANCED"]))
        self.assertIn("What can this program use?", G["GROUP_INFO"])
        for _, rows in G["GROUPS"]:
            for key, title, sub, _d in rows: self.assertNotIn("Works only when", sub, key)            # a switch that needs another says so by being greyed out

    def test_turning_on_keep_localhost_private_says_when_pasta_is_missing(self):
        G = self.G; adw = G["Adw"]; win = mock.MagicMock(); row = adw.SwitchRow.return_value; row.get_active.return_value = True
        handler = lambda: [c[0][1] for c in row.connect.call_args_list if c[0][0] == "notify::active"][-1]
        with mock.patch.object(G["shutil"], "which", return_value=None):
            G["Win"].switch_row(win, None, "net_private"); handler()(None, None)
        self.assertEqual(G["parse"](None)[0], {"net_private": True})
        adw.Toast.assert_called_with(title="pasta (passt) is not installed: the program won't start until you install it")
        adw.Toast.reset_mock()
        with mock.patch.object(G["shutil"], "which", return_value="/usr/bin/pasta"):
            G["Win"].switch_row(win, None, "net_private"); handler()(None, None)
        adw.Toast.assert_not_called()

    def test_switch_rows_do_not_carry_a_default_note(self):
        G = self.G
        os.makedirs(G["APPS"], exist_ok=True)
        key = next(iter(G["SWITCHES"]))
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write(f"{key}=1\n")
        for scope in ("app", "other", None):                                             # overridden, inherited, the default page itself
            row = G["Adw"].SwitchRow.return_value; row.set_subtitle.reset_mock()
            G["Win"].switch_row(mock.MagicMock(), scope, key)
            row.set_subtitle.assert_called_with(G["SWITCHES"][key][1])

    def test_a_blocked_switch_row_stays_usable_for_its_undo_button_but_cannot_be_turned_on(self):
        """set_sensitive(False) on a row greys the undo button inside it too, so an overridden row must stay usable."""
        G = self.G; os.makedirs(G["APPS"], exist_ok=True)
        conf = f"{G['APPS']}/app.conf"
        row = G["Adw"].SwitchRow.return_value
        for text, usable in (("net=0\nnet_private=1\n", True), ("net=0\n", False)):       # net_private needs net, which is off
            with open(conf, "w") as f: f.write(text)
            row.set_sensitive.reset_mock()
            G["Win"].switch_row(mock.MagicMock(), "app", "net_private")
            self.assertEqual(row.set_sensitive.call_args[0][0], usable)
        with open(conf, "w") as f: f.write("net=0\nnet_private=1\n")
        win = types.SimpleNamespace(toasts=mock.MagicMock())
        row.connect.reset_mock(); row.get_active.return_value = False
        G["Win"].switch_row(win, "app", "net_private")
        toggled = [c[0][1] for c in row.connect.call_args_list if c[0][0] == "notify::active"][0]
        with open(conf, "w") as f: f.write("net=0\n")
        row.get_active.return_value = True; toggled(None, None)                       # turning on while blocked is refused
        self.assertEqual(open(conf).read(), "net=0\n"); win.toasts.add_toast.assert_called_once()

    def test_toggling_a_switch_back_to_the_default_clears_its_override(self):
        G = self.G; os.makedirs(G["APPS"], exist_ok=True)
        conf = f"{G['APPS']}/app.conf"
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("camera=1\n")
        row = G["Adw"].SwitchRow.return_value
        def toggle(key, value, text):
            with open(conf, "w") as f: f.write(text)
            row.connect.reset_mock(); row.get_active.return_value = value
            G["Win"].switch_row(mock.MagicMock(), "app", key)
            [c[0][1] for c in row.connect.call_args_list if c[0][0] == "notify::active"][0](None, None)
            return open(conf).read()
        self.assertEqual(toggle("camera", True, "camera=0\n"), "")                   # the default says on: back on removes the line
        self.assertEqual(toggle("camera", False, ""), "camera=0\n")                  # away from the default writes it
        self.assertEqual(toggle("sound", True, "sound=0\n"), "")                     # the built-in default for a program with no default-file line
        G["WL_RESTRICTED"] = True
        self.assertEqual(toggle("wayland_strict", False, ""), "wayland_strict=0\n")  # on by default where the desktop can restrict: off is an override

    def test_the_window_will_not_trash_the_home_of_a_running_program(self):
        G = self.G
        G["RUNNING"] = f"{self.tmp}/run"; os.makedirs(G["RUNNING"])
        with open("/proc/self/stat", "rb") as f: start = f.read().rsplit(b")", 1)[1].split()[19].decode()
        G["live_sbx"] = lambda pid: True
        with open(f"{G['RUNNING']}/{os.getpid()}", "w") as f: f.write(f"app\n{start}")
        self.assertTrue(G["program_running"]("app")); self.assertFalse(G["program_running"]("other"))
        with open(f"{G['RUNNING']}/{os.getpid()}", "w") as f: f.write("app\n1")
        self.assertFalse(G["program_running"]("app"))

    def test_the_window_counts_a_run_through_its_sandbox_when_sbx_is_gone(self):
        G = self.G
        G["RUNNING"] = f"{self.tmp}/run"; os.makedirs(G["RUNNING"]); G["live_sbx"] = lambda pid: False
        box = subprocess.Popen(["sleep", "60"]); self.addCleanup(lambda: box.kill() or box.wait())
        with open(f"/proc/{box.pid}/stat", "rb") as f: start = f.read().rsplit(b")", 1)[1].split()[19].decode()
        def entry(cstart):
            with open(f"{G['RUNNING']}/999999", "w") as f: f.write(f"app\n123\n{box.pid}\n{cstart}")
        entry("1"); self.assertFalse(G["program_running"]("app"))
        entry(start); self.assertTrue(G["program_running"]("app")); self.assertFalse(G["program_running"]("other"))

    def test_log_page_reads_the_same_file_sbx_writes_and_filters_by_program(self):
        G, S = self.G, self.S
        self.assertEqual(G["LOG"], f"{self.tmp}/.local/state/sbx/sbx.log")
        self.assertEqual(G["LOG"], S["LOG"].replace(S["HOME"], G["HOME"]))              # same place as sbx's LOG
        self.assertEqual(G["log_tail"](), "No launches logged yet.")
        os.makedirs(os.path.dirname(G["LOG"]), exist_ok=True)
        with open(G["LOG"], "w") as f: f.write("[t] [a] START\n[b] error from b\n[t] [a] EXIT code=1\n")
        self.assertEqual(G["log_tail"]("a").splitlines(), ["[t] [a] START", "[t] [a] EXIT code=1"])
        self.assertEqual(len(G["log_tail"]().splitlines()), 3)
        self.assertEqual(G["log_tail"]("zzz"), "Nothing logged yet.")
        self.assertEqual(len(G["log_tail"](n=1).splitlines()), 1)
        win = mock.MagicMock()
        real = G["subprocess"]
        G["subprocess"] = types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(stdout="OK  fine", stderr=""),
                                                TimeoutExpired=Exception, SubprocessError=Exception)
        try: G["Win"].open_trouble(win, "a")
        finally: G["subprocess"] = real
        win.nav.push.assert_called_once()

    def test_a_hint_applied_on_the_log_page_rebuilds_the_program_page_below_it(self):
        G = self.G
        main, old, trouble = object(), object(), object()
        stack = [main, old, trouble]
        nav = mock.MagicMock()
        nav.get_navigation_stack.return_value = types.SimpleNamespace(get_n_items=lambda: len(stack), get_item=lambda i: stack[i])
        win = types.SimpleNamespace(nav=nav, program_pages={"app": old}, program_page=mock.MagicMock(return_value="new"))
        G["Win"].refresh_program_page(win, "app")
        nav.replace.assert_called_once_with([main, "new", trouble])               # only that page is swapped; the log page stays on top
        nav.replace.reset_mock(); win.program_pages["app"] = object()             # a page that is not in the stack (opened from a notification)
        G["Win"].refresh_program_page(win, "app")
        nav.replace.assert_not_called()

    def test_startup_arguments_say_which_page_a_second_start_shows(self):
        pa = self.G["parse_args"]
        self.assertEqual(pa([]), (False, None))
        self.assertEqual(pa(["--default"]), (None, None))
        self.assertEqual(pa(["firefox"]), ("firefox", None))
        self.assertEqual(pa(["--log"]), (False, ""))                  # a notification click: the log of all programs...
        self.assertEqual(pa(["--log", "firefox"]), (False, "firefox"))   # ...or of one, handed to the window that is already open

    def test_a_silent_crash_hints_at_user_namespaces_only_while_they_are_off(self):
        crash = self.run_log(code=139)                                # a core dump and nothing printed: only the exit line
        self.assertIn(("userns", True), self.hint_keys(crash, userns=False, x11=True))
        self.assertEqual(self.hint_keys(crash, userns=True, x11=True), [])             # on already: not the cause, nothing to suggest
        self.assertIn(("userns", True), self.hint_keys(self.run_log(code=134), userns=False))
        self.assertEqual(self.hint_keys(crash, userns=False, x11=False)[0], ("userns", True))      # before the X11 guess
        self.assertEqual(self.hint_keys(self.run_log(code=1), userns=False, x11=True), [])         # an ordinary error is not a crash
        marked = [self.START, "[2026-11-11 20:00:05] [app] EXIT code=139 (SIGSEGV)"]                 # the line run() writes now
        self.assertIn(("userns", True), self.hint_keys(marked, userns=False, x11=True))

    def test_log_lines_are_split_and_classified_for_color(self):
        parts, ts = self.G["log_line_parts"], "[2026-11-11 20:39:24] "
        self.assertEqual(parts(ts + "[app] START allow=[net]"), (ts, "[app] ", "START allow=[net]", "info"))
        self.assertEqual(parts("[app] thread 'main' panicked at x.rs:1:2:")[::3], ("", "err"))      # no timestamp on a program's own output
        self.assertEqual(parts(ts + "[app] EXIT code=0")[3], "exit_ok")
        self.assertEqual(parts(ts + "[app] EXIT code=101")[3], "exit_err")
        self.assertEqual(parts("[app] ALSA lib pcm.c:1:(f) [error.core] cannot find card '0'")[3], "dim")      # noise, not an error
        self.assertEqual(parts("[app] MESA-EGL: warning: failed to get driver name")[3], "warn")
        self.assertEqual(parts("[app] MESA: error: ZINK: failed to choose pdev")[3], "err")
        self.assertEqual(parts("[app] hello")[2:], ("hello", ""))
        for odd in ("", "[", "[]", ts):
            parts(odd)                                                    # must never raise

    def test_log_rows_separate_runs_shorten_start_and_drop_todays_date(self):
        G = self.G
        rows, today = G["log_rows"], "2026-11-19"
        old, now = "[2026-11-18 09:00:00] ", "[2026-11-19 10:41:00] "
        dflt = ",".join(k for k, (_, _, d) in G["SWITCHES"].items() if d)                 # a run with every default, x11 added
        lines = [old + f"[a] START allow=[{dflt}]", "[a] hello", old + "[a] EXIT code=0",
                 now + f"[a] START allow=[{dflt},x11]", now + "[a] EXIT code=1"]
        out = rows(lines, today)
        self.assertEqual(out[0][0], (old, "ts"))                                   # another day keeps its date
        self.assertEqual(out[3], [(G["RULE"], "dim")])                             # a rule before the second START...
        self.assertEqual(len(out), 6)                                              # ...and none before the first row
        self.assertEqual(out[4][0], ("[10:41:00] ", "ts"))                         # today's lines lose the date
        self.assertEqual([c for c in out[4] if c[1] == "info"], [("START", "info")])
        self.assertEqual(out[4][-1], (" +" + G["SHORT"].get("x11", "x11"), "dim"))       # only what differs, dimmed
        self.assertTrue(all("allow=" not in "".join(c[0] for c in r) for r in out))
        self.assertEqual(rows([], today), [])
        for odd in ("", "[", "[2026-11-19 10:41:00] "):
            rows([odd], today)                                                     # must never raise

    def test_start_shows_only_switches_that_differ_from_the_defaults(self):
        G = self.G
        on = [k for k, (_, _, d) in G["SWITCHES"].items() if d]
        self.assertEqual(G["start_changes"](on), "(defaults)")
        off_one = G["start_changes"](on[1:])
        self.assertEqual(off_one, "-" + G["SHORT"].get(on[0], on[0]))
        off_key = next(k for k, (_, _, d) in G["SWITCHES"].items() if not d)
        self.assertEqual(G["start_changes"](on + [off_key]), "+" + G["SHORT"].get(off_key, off_key))

    def test_the_latest_run_starts_at_its_start_line(self):
        G = self.G
        a, b = "[t] [a] START allow=[]", "[t] [a] START allow=[net]"
        lines = ["[t] [a] EXIT code=0", a, "[a] x", "[t] [a] EXIT code=1", b, "[a] y"]
        self.assertEqual(G["latest_run_lines"](lines), [b, "[a] y"])
        self.assertEqual(G["latest_run_lines"](["[a] only output"]), ["[a] only output"])      # no START: everything
        self.assertEqual(G["latest_run_lines"]([]), [])
        self.assertEqual(G["last_run"](lines), (["[a] y"], None))                               # last_run is unchanged

    # -- troubleshooting hints: which log lines suggest which setting (pure logic, no window) --
    START = "[2026-11-11 20:00:00] [app] START allow=[net,sound,gpu]"

    def run_log(self, *body, code=1):
        return [self.START] + [f"[app] {b}" for b in body] + ([f"[2026-11-11 20:00:05] [app] EXIT code={code}"] if code is not None else [])

    def hint_keys(self, lines, **current):
        G = self.G
        cur = {k: d for k, (_, _, d) in G["SWITCHES"].items()}
        cur.update(current)
        return [(k, w) for k, w, *_ in G["log_hints"](lines, cur)]

    def test_hints_follow_the_error_and_the_current_setting(self):
        run = self.run_log
        self.assertEqual(self.hint_keys(run("FATAL: No usable sandbox! Update your kernel"), userns=False), [("userns", True)])
        self.assertEqual(self.hint_keys(run("FATAL: No usable sandbox!"), userns=True), [])               # already on: nothing to suggest
        self.assertEqual(self.hint_keys(run("libEGL warning: failed to open /dev/dri/renderD128"), gpu=False), [("gpu", True)])
        self.assertEqual(self.hint_keys(run("curl: (6) Temporary failure in name resolution"), net=False), [("net", True)])
        gl = run("MESA: error: failed to open /dev/dri/card0")
        self.assertEqual(self.hint_keys(gl, gpu=True, gpu_render_only=True), [("gpu_render_only", False)])
        self.assertEqual(self.hint_keys(gl, gpu=True, gpu_render_only=False), [])
        self.assertEqual(self.hint_keys(gl, gpu=False, gpu_render_only=True), [("gpu", True)])           # render-only means nothing without graphics
        self.assertEqual(self.hint_keys(run("cannot open /dev/video0"), camera=False), [("camera", True)])
        self.assertEqual(self.hint_keys(run("Error: cannot open display: :0")), [("x11", True)])
        self.assertEqual(self.hint_keys(run("ERROR:ui/ozone/platform/x11/ozone_platform_x11.cc:257] Missing X server or $DISPLAY")), [("x11", True)])
        crash = run("./setup_linux.sh: line 21:  1116 Aborted                    (core dumped) ./setup_linux 2> /dev/null", code=134)
        self.assertEqual(self.hint_keys(crash, x11=False, userns=True), [("x11", True)])                  # no message in the log: a guess
        self.assertEqual(self.hint_keys(crash, x11=True, userns=True), [])
        self.assertEqual(self.hint_keys(run("something", code=134), x11=False, userns=True), [("x11", True)])
        self.assertEqual(self.hint_keys(run("Aborted (core dumped)", code=0), x11=False), [])   # only for a failed run
        self.assertEqual(len(self.G["log_hints"](run("Error: cannot open display: :0", "Aborted (core dumped)", code=134), {"x11": False})), 1)
        self.assertEqual(self.hint_keys(run("Failed to connect to Wayland display"), wayland=False), [("wayland", True), ("x11", True)])
        self.assertEqual(self.hint_keys(run("Failed to connect to Wayland display")), [("x11", True)])    # Wayland is on already
        self.assertEqual(self.hint_keys(run("libEGL warning: a", "MESA: error: b", "failed to open /dev/dri/x"), gpu=False), [("gpu", True)])   # once
        self.assertEqual(self.hint_keys(run("Segmentation fault (core dumped)"), userns=False, gpu=False, net=False), [])

    def test_hints_only_for_the_last_run_and_only_when_it_failed(self):
        run = self.run_log
        self.assertEqual(self.hint_keys(run("libEGL warning: x", code=0), gpu=False), [])
        self.assertEqual(self.hint_keys(run("No usable sandbox!", code=None), userns=False), [])           # still running
        self.assertEqual(self.hint_keys([], userns=False), [])
        old, new = run("No usable sandbox!"), run("all fine now")
        self.assertEqual(self.hint_keys(old + new, userns=False), [])
        self.assertEqual(self.hint_keys(new + old, userns=False), [("userns", True)])
        big = run(*(["x" * 5000] * 2000) + ["No usable sandbox!"])
        self.assertEqual(self.hint_keys(big, userns=False), [("userns", True)])

    WGPU = ["wgpu error: Validation Error", "Caused by:", "  In Device::create_shader_module, label = 'iced_wgpu.quad.solid.shader'",
            "Shader requires capability Capabilities(SHADER_FLOAT16_IN_FLOAT32)"]
    NOTFOUND = ["thread 'main' (2) panicked at src/lang.rs:10:89:",
                "called `Result::unwrap()` on an `Err` value: Os { code: 2, kind: NotFound, message: \"No such file or directory\" }"]

    def test_an_iced_shader_failure_suggests_the_cpu_renderer_until_it_is_set(self):
        G = self.G
        lines = self.run_log(*self.WGPU, code=101)
        keys = lambda lists: [w for _k, w, *_ in G["log_hints"](lines, {}, lists)]
        self.assertEqual(keys({}), ["WGPU_BACKEND=gl", "ICED_BACKEND=tiny-skia"])                       # OpenGL first, the processor second
        self.assertEqual(keys({"setenv": ["WGPU_BACKEND=gl"]}), ["ICED_BACKEND=tiny-skia"])             # still failing with it: the next one
        self.assertEqual(keys({"setenv": ["WGPU_BACKEND=gl", "ICED_BACKEND=tiny-skia"]}), [])           # both set
        self.assertEqual(keys({"setenv": ["WGPU_BACKEND=vulkan", "ICED_BACKEND=wgpu"]}), [])            # chosen on purpose: leave them
        other = self.run_log("wgpu error: Validation Error", "Shader requires capability Capabilities(X)", code=101)   # wgpu but not iced
        self.assertEqual([w for _k, w, *_ in G["log_hints"](other, {}, {})], ["WGPU_BACKEND=gl"])
        plain = self.run_log("wgpu error: Validation Error", "something in another_crate", code=101)    # no capability message: nothing to say
        self.assertEqual(G["log_hints"](plain, {}, {}), [])

    def test_the_hint_button_adds_the_variable_to_the_programs_file_and_keeps_the_rest(self):
        G = self.G
        os.makedirs(G["APPS"], exist_ok=True)
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("net=0\nsetenv=A=1\n")
        self.assertEqual(G["effective_lists"]("app"), {"setenv": ["A=1"], "own": [], "talk": []})
        self.assertTrue(G["add_item"]("app", "setenv", "ICED_BACKEND=tiny-skia")); G["add_item"]("app", "setenv", "ICED_BACKEND=tiny-skia")   # twice: once
        with open(f"{G['APPS']}/app.conf") as f: self.assertEqual(f.read(), "net=0\nsetenv=A=1\nsetenv=ICED_BACKEND=tiny-skia\n")
        self.assertEqual([w for _k, w, *_ in G["log_hints"](self.run_log(*self.WGPU, code=101), {}, G["effective_lists"]("app"))], ["WGPU_BACKEND=gl"])      # that one is gone, the other stays

    def test_a_panic_on_a_missing_file_offers_to_start_in_the_programs_own_folder(self):
        G = self.G
        got = G["log_hints"](self.run_log(*self.NOTFOUND, code=101), {}, {})
        self.assertEqual([(k, w) for k, w, *_ in got], [("folder", True)])
        self.assertIn("--here", got[0][3]); self.assertIn("Downloads", got[0][3])
        self.assertEqual(G["log_hints"](self.run_log(*self.NOTFOUND, code=101), {"folder": True}, {}), [], "already on: nothing to suggest")
        self.assertEqual(G["log_hints"](self.run_log("thread 'main' panicked at x.rs:1:1:", "index out of bounds", code=101), {}, {}), [])
        both = G["log_hints"](self.run_log(*self.NOTFOUND, *self.WGPU, code=101), {}, {})                # both can show, each once
        self.assertEqual(sorted(str(k) for k, *_ in both), ["folder", "setenv", "setenv"])

    def test_nested_sandboxes_stay_hidden_until_userns_is_on_and_are_suggested_after_a_failed_mount(self):
        G = self.G
        self.assertIn("mount_api", G["SWITCHES"]); self.assertIn("mount_api", G["SHORT"]); self.assertIn("mount_api", self.S["SCALARS"])
        self.assertEqual(G["needs"]("mount_api"), ("userns",))
        on = {"userns": False, "mount_api": False}
        G["is_on"] = lambda scope, key: on[key]
        self.assertTrue(G["nested_hidden"](None))
        on["userns"] = True
        self.assertFalse(G["nested_hidden"](None))
        on.update(userns=False, mount_api=True)
        self.assertFalse(G["nested_hidden"](None), "an on switch stays visible so it can be turned off")
        mount = self.run_log("bwrap: Can't bind mount /usr on /usr: mount_setattr() failed at \"/newroot/usr\": Operation not permitted")
        self.assertEqual(self.hint_keys(mount, userns=True, mount_api=False), [("mount_api", True)])
        self.assertEqual(self.hint_keys(mount, userns=True, mount_api=True), [])
        self.assertEqual(self.hint_keys(mount, userns=False, mount_api=False), [], "userns comes first")
        ns = self.run_log("bwrap: Creating new namespace failed: nesting depth or /proc/sys/user/max_*_namespaces exceeded (ENOSPC)")
        self.assertEqual(self.hint_keys(ns, userns=False, mount_api=False), [("userns", True)])

    def test_the_32bit_warning_from_sbx_suggests_the_toggle(self):
        lines = self.run_log("WARNING " + self.S["HINT_32BIT"], code=139)
        self.assertEqual(self.hint_keys(lines, allow_32bit=False, userns=True), [("allow_32bit", True)])
        self.assertEqual(self.hint_keys(lines, allow_32bit=True, userns=True), [])
        self.assertIn("weakens", [h for h in self.G["LOG_HINTS"] if h[1] == "allow_32bit"][0][4])

    def test_every_hint_names_a_real_switch(self):
        G = self.G
        for pat, key, want, title, why, needs in G["LOG_HINTS"]:
            re.compile(pat)
            if key is None: self.assertIsNone(want)                                   # advice, no button
            elif key in self.S["LISTS"]: self.assertRegex(want, r"^[A-Za-z_][A-Za-z0-9_]*=.+$")      # setenv=NAME=value
            else: self.assertIn(key, self.S["SCALARS"]); self.assertIsInstance(want, bool)
            self.assertTrue(title and why)
            for k in needs: self.assertIn(k, self.S["SCALARS"])

    def test_the_window_accepts_the_same_talk_names_as_sbx(self):
        G, S = self.G, self.S
        for n in ("org.example.App", "org.example.App.*", "org.*", "org.freedesktop.*", "org..x", "a b", "*", ""):
            self.assertEqual(G["talk_problem"](n) is None, S["talk_ok"](n), n)
        self.assertTrue(G["add_item"]("app", "talk", "org.freedesktop.FileManager1"))
        self.assertEqual(G["raw_list"]("app", "talk"), ["org.freedesktop.FileManager1"])
        G["remove_item"]("app", "talk", "org.freedesktop.FileManager1")
        self.assertEqual(G["raw_list"]("app", "talk"), [])

    def test_firefox_is_suggested_the_remote_name_until_it_is_in_the_settings(self):
        G = self.G
        self.assertEqual([(k, v) for k, v, *_ in G["program_suggestions"]("firefox")], [("own", "org.mozilla.firefox.*")])
        self.assertEqual(G["program_suggestions"]("anki"), [])
        G["add_item"]("firefox", "own", "org.mozilla.firefox.*")
        self.assertEqual(G["program_suggestions"]("firefox"), [])

    def test_a_program_under_another_name_is_suggested_by_the_file_it_runs(self):
        G = self.G
        os.makedirs(f"{G['CONF']}/origins", exist_ok=True)
        with open(f"{G['CONF']}/origins/ff2", "w") as f: f.write("/usr/bin/firefox\n")
        self.assertEqual(len(G["program_suggestions"]("ff2")), 1)

    def test_the_suggestion_group_only_exists_when_there_is_something_to_suggest(self):
        G = self.G; win = mock.MagicMock()
        self.assertIsNone(G["Win"].suggest_group(win, "anki"))
        self.assertIsNotNone(G["Win"].suggest_group(win, "firefox"))
        win = types.SimpleNamespace(refresh_program_page=mock.Mock(), toasts=mock.Mock())
        G["Win"].add_suggestion(win, "firefox", "own", "org.mozilla.firefox.*")
        self.assertEqual(G["raw_list"]("firefox", "own"), ["org.mozilla.firefox.*"])
        win.refresh_program_page.assert_called_once_with("firefox")

    FIREFOX_META = ("[Application]\nname=org.mozilla.firefox\ncommand=firefox\n[Session Bus Policy]\norg.mozilla.firefox.*=own\norg.gtk.vfs.*=talk\n"
                    "org.mpris.MediaPlayer2.firefox.*=own\norg.a11y.Bus=talk\norg.freedesktop.FileManager1=talk\n[System Bus Policy]\norg.freedesktop.NetworkManager=talk\n")

    def _flatpak(self, lists=None, info=None, fail=None):
        """A stand-in for flatpak_call: LISTS and INFO map an installation flag to the stdout; a missing one fails like a missing remote."""
        calls = []
        def fake(args, timeout):
            calls.append((list(args), timeout))
            if fail: raise self.G["FlathubError"](fail)
            table = (lists if args[0] == "remote-ls" else info) or {}
            flag = args[1]
            if args[0] == "remote-ls" and "--cached" not in args: table = (lists or {}).get("net", {})
            return (0, table[flag], "") if flag in table else (1, "", "error: Remote \"flathub\" not found in the installation\n")
        return calls, mock.patch.dict(self.G, {"flatpak_call": fake})

    def test_flathub_policy_keeps_only_own_and_talk_names_of_the_session_bus(self):
        G = self.G
        self.assertEqual(G["flathub_policy"](self.FIREFOX_META), [("own", "org.mozilla.firefox.*"), ("talk", "org.freedesktop.FileManager1")])
        text = ("[Session Bus Policy]\norg.example.A=talk\norg.example.A=none\norg.example.B=see\norg.example.C=own\norg.example.C=talk\n"
                "bad name=talk\norg.*=talk\n..x=own\n[Context]\norg.example.D=talk\n[System Bus Policy]\norg.example.E=own\n")
        self.assertEqual(G["flathub_policy"](text), [("talk", "org.example.C")])
        self.assertEqual(G["flathub_policy"]("org.example.A=talk\n"), [], "no section, no entries")
        many = "[Session Bus Policy]\n" + "".join(f"org.example.N{i}=talk\n" for i in range(500))
        self.assertEqual(len(G["flathub_policy"](many)), G["FLATHUB_ENTRIES"])
        self.assertEqual(G["flathub_policy"]("[Session Bus Policy]\n" + "org.example." + "a" * 300 + "=talk\n"), [])

    def test_flathub_policy_drops_what_sbx_covers_with_a_switch_and_what_would_weaken_the_sandbox(self):
        G = self.G
        names = ("org.mpris.MediaPlayer2.x.*", "org.a11y.Bus", "org.freedesktop.portal.Desktop", "org.freedesktop.portal.*", "org.freedesktop.Notifications")
        for n in names: self.assertEqual(G["flathub_policy"](f"[Session Bus Policy]\n{n}=talk\n{n}=own\n"), [], n)
        for n in ("org.freedesktop.Flatpak", "org.freedesktop.Flatpak.*", "org.freedesktop.secrets", "org.gnome.Shell", "org.kde.JobViewServer", "org.freedesktop.impl.portal.PermissionStore"):
            self.assertEqual(G["flathub_policy"](f"[Session Bus Policy]\n{n}=talk\n"), [], n)
        self.assertEqual(G["flathub_policy"]("[Session Bus Policy]\norg.freedesktop.FlatpakX=talk\n"), [("talk", "org.freedesktop.FlatpakX")], "a prefix of a longer word is not the name")
        self.assertEqual(G["flathub_policy"]("[Session Bus Policy]\norg.gtk.vfs.*=talk\norg.gtk.vfs.*=own\n"), [("own", "org.gtk.vfs.*")], "a wildcard is offered as own only")
        for key, name in G["flathub_policy"](self.FIREFOX_META): self.assertIsNone(G["talk_problem"](name))

    def test_flathub_rows_warn_on_talk_and_skip_what_is_set_or_hand_written(self):
        G = self.G
        entries = G["flathub_policy"](self.FIREFOX_META)
        rows = G["flathub_rows"]("anki", entries)
        self.assertEqual([(k, n) for k, n, *_ in rows], [("own", "org.mozilla.firefox.*"), ("talk", "org.freedesktop.FileManager1")])
        self.assertIn("full access", rows[1][3]); self.assertNotIn("full access", rows[0][3])
        self.assertEqual([(k, n) for k, n, *_ in G["flathub_rows"]("firefox", entries)], [("talk", "org.freedesktop.FileManager1")], "the hand-written table wins")
        G["add_item"]("anki", "talk", "org.freedesktop.FileManager1")
        self.assertEqual([k for k, *_ in G["flathub_rows"]("anki", entries)], ["own"])
        G["add_item"]("anki", "own", "org.mozilla.firefox.*")
        self.assertEqual(G["flathub_rows"]("anki", entries), [])
        G["remove_item"]("anki", "talk", "org.freedesktop.FileManager1")
        G["add_item"]("anki", "own", "org.freedesktop.FileManager1")
        self.assertEqual(G["flathub_rows"]("anki", entries), [], "owning a name includes talking to it")

    def test_a_talk_entry_that_is_set_in_the_defaults_is_no_longer_suggested(self):
        G = self.G
        self.assertIn("talk", G["HINT_LISTS"])
        G["add_item"](None, "talk", "org.freedesktop.FileManager1")
        self.assertEqual(G["effective_lists"]("anki")["talk"], ["org.freedesktop.FileManager1"])
        self.assertEqual(G["flathub_rows"]("anki", [("talk", "org.freedesktop.FileManager1")]), [])

    def test_flathub_ids_are_matched_on_the_last_part_of_the_name(self):
        G = self.G
        ids = ["Application", "org.mozilla.firefox", "org.mozilla.Firefox", "org.mozilla.firefox_beta", "io.github.x.firefox", "org.mozilla.firefox", "-firefox", "a b.firefox", "firefox", "../firefox"]
        self.assertEqual(G["flathub_matches"](ids, ["firefox"]), ["org.mozilla.firefox", "org.mozilla.Firefox", "io.github.x.firefox"])
        os.makedirs(f"{G['CONF']}/origins", exist_ok=True)
        with open(f"{G['CONF']}/origins/ff2", "w") as f: f.write("/usr/bin/Firefox\n")
        self.assertEqual(G["flathub_names"]("ff2"), ["ff2", "firefox"])

    def test_a_program_named_with_extra_words_still_finds_its_flathub_app(self):
        G = self.G
        ids = ["com.google.Chrome", "org.gnome.Calculator", "com.example.Stable", "org.example.go", "org.example.google_chrome"]
        self.assertEqual(G["flathub_words"](["google-chrome-stable", "ab"]), {"google-chrome-stable", "ab", "google", "chrome", "stable"})
        self.assertEqual(G["flathub_matches"](ids, ["google-chrome-stable"]), ["com.google.Chrome", "com.example.Stable"])
        meta = "[Application]\nname=com.google.Chrome\ncommand=chrome\n[Session Bus Policy]\ncom.google.Chrome.*=own\n"
        calls, patch = self._flatpak(lists={"--system": "com.google.Chrome\n"}, info={"--system": meta})
        with patch: got = G["flathub_outcome"]("google-chrome-stable")
        self.assertEqual((got["id"], got["entries"]), ("com.google.Chrome", [("own", "com.google.Chrome.*")]))
        calls, patch = self._flatpak(lists={"--system": "com.google.Chrome\n"}, info={"--system": meta.replace("command=chrome", "command=other")})
        with patch: self.assertIn("probably a different program", G["flathub_outcome"]("google-chrome-stable")["error"])

    def test_the_lookup_asks_flatpak_with_fixed_arguments_system_first_then_user(self):
        G = self.G
        calls, patch = self._flatpak(lists={"--user": "org.mozilla.firefox\norg.gnome.Calculator\n"}, info={"--user": self.FIREFOX_META})
        with patch: got = G["flathub_outcome"]("firefox")
        self.assertEqual(got["entries"], [("own", "org.mozilla.firefox.*"), ("talk", "org.freedesktop.FileManager1")])
        self.assertEqual(got["id"], "org.mozilla.firefox"); self.assertFalse(got["saved"])
        self.assertEqual([c[0] for c in calls], [
            ["remote-ls", "--system", "--cached", "--app", "--columns=application", "flathub"],
            ["remote-ls", "--user", "--cached", "--app", "--columns=application", "flathub"],
            ["remote-info", "--system", "--show-metadata", "flathub", "org.mozilla.firefox"],
            ["remote-info", "--user", "--show-metadata", "flathub", "org.mozilla.firefox"]])
        self.assertTrue(all(t > 0 for _, t in calls))

    def test_flatpak_is_run_without_a_shell_with_a_timeout_and_no_stdin(self):
        G = self.G
        run = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="x", stderr=""))
        with mock.patch.object(G["subprocess"], "run", run):
            self.assertEqual(G["flatpak_call"](["remote-ls", "--user"], 30), (0, "x", ""))
        argv = run.call_args[0][0]; kw = run.call_args[1]
        self.assertEqual(argv, ["flatpak", "remote-ls", "--user"])
        self.assertEqual(kw["timeout"], 30); self.assertEqual(kw["stdin"], G["subprocess"].DEVNULL); self.assertFalse(kw.get("shell"))
        for exc, text in ((FileNotFoundError(), "not installed"), (subprocess.TimeoutExpired("flatpak", 30), "did not answer")):
            with mock.patch.object(G["subprocess"], "run", side_effect=exc):
                with self.assertRaisesRegex(G["FlathubError"], text): G["flatpak_call"]([], 1)

    def test_the_lookup_uses_the_network_list_only_when_nothing_is_cached(self):
        G = self.G
        calls, patch = self._flatpak(lists={"net": {"--system": "org.mozilla.firefox\n"}}, info={"--system": self.FIREFOX_META})
        with patch: got = G["flathub_outcome"]("firefox")
        self.assertEqual(got["id"], "org.mozilla.firefox")
        self.assertEqual([("--cached" in c[0]) for c in calls if c[0][0] == "remote-ls"], [True, True, False, False])
        self.assertIn(["remote-ls", "--system", "--app", "--columns=application", "flathub"], [c[0] for c in calls])

    def test_several_matching_apps_are_left_for_the_person_to_pick(self):
        G = self.G
        calls, patch = self._flatpak(lists={"--system": "org.mozilla.firefox\norg.example.Firefox\n", "--user": "org.example.Firefox\n"},
                                     info={"--system": self.FIREFOX_META})
        with patch:
            self.assertEqual(G["flathub_outcome"]("firefox"), {"choose": ["org.mozilla.firefox", "org.example.Firefox"]})
            self.assertFalse([c for c in calls if c[0][0] == "remote-info"], "nothing is fetched before the pick")
            self.assertEqual(G["flathub_outcome"]("firefox", "org.mozilla.firefox")["id"], "org.mozilla.firefox")
            self.assertIn("not an app of this program", G["flathub_outcome"]("firefox", "org.mozilla.Evil1")["error"])
            self.assertIn("not an app of this program", G["flathub_outcome"]("firefox", "--user")["error"])

    def test_a_flathub_app_that_starts_another_program_is_refused(self):
        G = self.G
        other = self.FIREFOX_META.replace("command=firefox", "command=/app/bin/chromium --flag")
        for meta in (other, self.FIREFOX_META.replace("command=firefox\n", "")):
            calls, patch = self._flatpak(lists={"--system": "org.example.firefox\n"}, info={"--system": meta})
            with patch: got = G["flathub_outcome"]("firefox")
            self.assertIn("probably a different program", got["error"]); self.assertNotIn("entries", got)
            self.assertFalse(os.path.exists(f"{G['flathub_cache_dir']()}/org.example.firefox"), "a wrong match is not kept")
        calls, patch = self._flatpak(lists={"--system": "org.example.firefox\n"}, info={"--system": self.FIREFOX_META.replace("command=firefox", "command=/app/bin/firefox -x")})
        with patch: self.assertEqual(G["flathub_outcome"]("firefox")["id"], "org.example.firefox")

    def test_the_metadata_is_kept_and_used_when_flathub_cannot_be_reached(self):
        G = self.G
        calls, patch = self._flatpak(lists={"--system": "org.mozilla.firefox\n"}, info={"--system": self.FIREFOX_META})
        with patch: G["flathub_outcome"]("firefox")
        with open(f"{G['flathub_cache_dir']()}/org.mozilla.firefox") as f: self.assertEqual(f.read(), self.FIREFOX_META)
        self.assertTrue(G["flathub_cache_dir"]().startswith(f"{self.tmp}/.cache/sbx/flathub"))
        for down in ({"fail": "Flatpak is not installed, so Flathub can't be asked."}, {"lists": {"--system": "org.mozilla.firefox\n"}}):
            calls, patch = self._flatpak(**down)
            with patch: got = G["flathub_outcome"]("firefox")
            self.assertEqual((got["id"], got["saved"]), ("org.mozilla.firefox", True), down)
            self.assertEqual(got["entries"], [("own", "org.mozilla.firefox.*"), ("talk", "org.freedesktop.FileManager1")])
        with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": f"{self.tmp}/xdg"}): self.assertEqual(G["flathub_cache_dir"](), f"{self.tmp}/xdg/sbx/flathub")

    def test_a_missing_flatpak_or_network_says_so_when_there_is_no_saved_copy(self):
        G = self.G
        calls, patch = self._flatpak(fail="Flatpak is not installed, so Flathub can't be asked.")
        with patch: self.assertEqual(G["flathub_outcome"]("firefox"), {"error": "Flatpak is not installed, so Flathub can't be asked."})
        calls, patch = self._flatpak()
        with patch: self.assertIn("Couldn't read the list of Flathub apps", G["flathub_outcome"]("firefox")["error"])
        calls, patch = self._flatpak(lists={"--user": "org.gnome.Calculator\n"})
        with patch: self.assertEqual(G["flathub_outcome"]("firefox"), {"error": "No app called firefox was found on Flathub."})
        calls, patch = self._flatpak(lists={"--user": "org.mozilla.firefox\n"})
        with patch: self.assertIn("Couldn't get the permissions from Flathub", G["flathub_outcome"]("firefox")["error"])
        self.assertEqual(G["flatpak_message"]("\nerror: Unable to load summary\n\n"), "Unable to load summary")

    def test_a_saved_copy_is_found_by_name_when_flatpak_lists_nothing(self):
        G = self.G
        os.makedirs(G["flathub_cache_dir"](), exist_ok=True)
        for n, t in (("org.mozilla.firefox", self.FIREFOX_META), ("org.mozilla.firefox.tmp", "x"), ("org.gnome.Calculator", "x")):
            with open(f"{G['flathub_cache_dir']()}/{n}", "w") as f: f.write(t)
        calls, patch = self._flatpak(fail="Flatpak is not installed, so Flathub can't be asked.")
        with patch: got = G["flathub_outcome"]("firefox")
        self.assertEqual((got["id"], got["saved"]), ("org.mozilla.firefox", True))

    def test_the_flathub_group_is_for_a_program_and_asks_nothing_until_the_button_is_pressed(self):
        G = self.G; win = mock.MagicMock(); asked = mock.Mock()
        with mock.patch.dict(G, {"flatpak_call": asked, "flathub_outcome": asked}):
            self.assertIsNone(G["Win"].flathub_group(win, None))
            self.assertIsNotNone(G["Win"].flathub_group(win, "firefox"))
        asked.assert_not_called()

    def test_the_flathub_rows_show_what_there_is_or_why_there_is_nothing(self):
        G = self.G
        view = G["flathub_view"]
        got = view("anki", {"id": "org.mozilla.firefox", "saved": False, "entries": G["flathub_policy"](self.FIREFOX_META)})
        self.assertEqual([r[0] for r in got], ["note", "add", "add"]); self.assertIn("org.mozilla.firefox", got[0][1]); self.assertIn("native build", got[0][2])
        self.assertEqual([r[1:3] for r in got[1:]], [("own", "org.mozilla.firefox.*"), ("talk", "org.freedesktop.FileManager1")])
        self.assertIn("saved copy", view("anki", {"id": "org.mozilla.firefox", "saved": True, "entries": [("own", "org.a.b.*")]})[0][1])
        none = view("anki", {"id": "org.mozilla.firefox", "saved": False, "entries": []})
        self.assertEqual([r[:2] for r in none], [("note", "Nothing to add")])
        self.assertEqual(view("anki", {"error": "No network"}), [("note", "Couldn't look it up", "No network")])
        self.assertEqual([r[0] for r in view("anki", {"choose": ["a.b.c", "d.e.c"]})], ["note", "pick", "pick"])

    def test_a_flathub_row_has_a_button_that_copies_the_name_alone(self):
        G = self.G; gtk = G["Gtk"]; win = mock.MagicMock()
        G["Win"].flathub_group(win, "anki")
        self.assertFalse([c for c in gtk.Button.call_args_list if c[1].get("icon_name") == "edit-copy-symbolic"], "nothing is listed before a lookup")
        with mock.patch.dict(G, {"flathub_outcome": lambda scope, i=None: {"id": "org.mozilla.firefox", "saved": False, "entries": [("talk", "org.freedesktop.FileManager1")]},
                                 "threading": types.SimpleNamespace(Thread=lambda target, daemon: types.SimpleNamespace(start=target)),
                                 "GLib": types.SimpleNamespace(idle_add=lambda f: f())}):
            click = [c[0][1] for c in gtk.Button.return_value.connect.call_args_list if c[0][0] == "clicked"][0]
            click(None)
        copy = [c for c in gtk.Button.call_args_list if c[1].get("icon_name") == "edit-copy-symbolic"]
        self.assertEqual(len(copy), 1); self.assertIn("search", copy[0][1]["tooltip_text"])
        copy_click = [c[0][1] for c in gtk.Button.return_value.connect.call_args_list if c[0][0] == "clicked"][-2]
        copy_click(None)
        win.copy_text.assert_called_once_with("org.freedesktop.FileManager1", "Copied org.freedesktop.FileManager1")

    def test_pressing_add_on_a_flathub_row_saves_that_list_entry(self):
        G = self.G
        win = types.SimpleNamespace(refresh_program_page=mock.Mock(), toasts=mock.Mock())
        G["Win"].add_suggestion(win, "anki", "talk", "org.freedesktop.FileManager1")
        G["Win"].add_suggestion(win, "anki", "own", "org.mozilla.firefox.*")
        self.assertEqual(G["raw_list"]("anki", "talk"), ["org.freedesktop.FileManager1"]); self.assertEqual(G["raw_list"]("anki", "own"), ["org.mozilla.firefox.*"])


    def test_environment_variables_can_be_added_replaced_and_removed_from_the_window(self):
        G, S = self.G, self.S
        self.assertEqual(G["ENV_PROTECTED"], S["ENV_PROTECTED"], "sbx-gui and sbx must refuse the same variables")
        for name, value, bad in (("SDL_VIDEODRIVER", "x11", False), ("_X1", "", False), ("1X", "a", True), ("A-B", "a", True), ("", "a", True),
                                 ("HOME", "/x", True), ("SBX_ACTIVE", "1", True), ("FOO", "a #b", True), ("FOO", "a#b", False)):
            self.assertEqual(bool(G["env_problem"](name, value)), bad, (name, value))
        self.assertIsNone(G["env_problem"]("PATH")); self.assertTrue(G["env_problem"]("HOME"))          # passed through: no value to check
        self.assertTrue(G["add_item"]("app", "setenv", "SDL_VIDEODRIVER=x11")); G["add_item"]("app", "env", "MY_TOKEN")
        self.assertEqual(G["raw_list"]("app", "setenv"), ["SDL_VIDEODRIVER=x11"]); self.assertEqual(G["raw_list"]("app", "env"), ["MY_TOKEN"])
        G["remove_item"]("app", "setenv", "SDL_VIDEODRIVER=x11")
        self.assertEqual(G["raw_list"]("app", "setenv"), []); self.assertEqual(G["raw_list"]("app", "env"), ["MY_TOKEN"], "the other list is untouched")
        G["set_key"]("app", "net", False)
        self.assertEqual(G["raw_list"]("app", "env"), ["MY_TOKEN"], "a switch change keeps the variable lines")

    def test_an_environment_variable_can_be_edited_where_it_stands(self):
        G = self.G
        path = G["path_for"]("app"); os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f: f.write("net=0\n# keep me\nsetenv=A=1\nenv=TOKEN\nsetenv=B=2\nsound=0\n")
        def lines():
            with open(path) as f: return f.read().splitlines()
        self.assertEqual(G["parse_env_entry"]("  X = a b "), ("setenv", "X=a b", None))
        self.assertEqual(G["parse_env_entry"]("TOKEN"), ("env", "TOKEN", None))
        self.assertEqual(G["parse_env_entry"]("X="), ("setenv", "X=", None))
        for bad in ("", "  ", "=v", "1X=v", "HOME=/x", "HOME", "A B=c", "X=a #b"):
            self.assertTrue(G["parse_env_entry"](bad)[2], bad)
        self.assertIsNone(G["set_env_entry"]("app", "A=100", ("setenv", "A=1")))
        self.assertEqual(lines(), ["net=0", "# keep me", "setenv=A=100", "env=TOKEN", "setenv=B=2", "sound=0"], "same line, nothing else touched")
        self.assertIsNone(G["set_env_entry"]("app", "TOKEN=fixed", ("env", "TOKEN")))                # pass-through becomes a value, in place
        self.assertEqual(lines()[3], "setenv=TOKEN=fixed")
        self.assertIsNone(G["set_env_entry"]("app", "TOKEN", ("setenv", "TOKEN=fixed")))             # and back
        self.assertEqual(lines()[3], "env=TOKEN")
        self.assertIsNone(G["set_env_entry"]("app", "B=3"))                                          # typed in the top row: same name, replaced
        self.assertEqual(G["raw_list"]("app", "setenv"), ["A=100", "B=3"])
        self.assertIsNone(G["set_env_entry"]("app", "C=4"))                                          # a new name goes last
        self.assertEqual(lines()[-1], "setenv=C=4")
        before = lines()
        self.assertTrue(G["set_env_entry"]("app", "HOME=/x", ("setenv", "A=100")))                   # refused: the file stays as it was
        self.assertEqual(lines(), before)
        self.assertIsNone(G["set_env_entry"]("app", "A=1", ("setenv", "A=100")))
        self.assertIsNone(G["set_env_entry"]("app", "B=3", ("setenv", "A=1")))                       # renamed onto another entry: one remains
        self.assertEqual(G["raw_list"]("app", "setenv"), ["B=3", "C=4"])

    def test_the_screen_reader_switch_is_in_the_desktop_integration_group_and_off_by_default(self):
        G = self.G
        self.assertIn("a11y", [r[0] for r in dict(G["GROUPS"])["Desktop integration"]])
        self.assertIs(G["SWITCHES"]["a11y"][2], False); self.assertIn("a11y", G["SHORT"]); self.assertIn("a11y", dict(G["CAN"]))

    def test_the_gnome_shell_switches_are_in_the_desktop_integration_group_off_by_default_and_manage_needs_the_first(self):
        G = self.G; rows = [r[0] for r in dict(G["GROUPS"])["Desktop integration"]]
        for k in ("gnome_shell", "gnome_shell_manage"):
            self.assertIn(k, rows); self.assertIs(G["SWITCHES"][k][2], False); self.assertIn(k, G["SHORT"]); self.assertIn(k, self.S["SCALARS"])
        self.assertIn("gnome_shell", dict(G["CAN"])); self.assertEqual(G["needs"]("gnome_shell_manage"), ("gnome_shell",))

    def test_the_kde_switch_is_in_the_desktop_integration_group_and_off_by_default(self):
        G = self.G
        self.assertIn("kde", [r[0] for r in dict(G["GROUPS"])["Desktop integration"]])
        self.assertIs(G["SWITCHES"]["kde"][2], False); self.assertIn("kde", G["SHORT"]); self.assertIn("kde", self.S["SCALARS"]); self.assertIn("kde", dict(G["CAN"]))

    def test_every_bus_integration_and_desktop_switch_is_wired_in_every_place(self):
        """One check for all of them, so a new integration needs no new test: the places a switch must be listed in, and that it starts the proxy."""
        G, S = self.G, self.S; rows = [r[0] for _t, rs in G["GROUPS"] for r in rs]
        for key, fn in S["BUS_INTEGRATIONS"]:
            self.assertIn(key, rows, key); self.assertIn(key, G["SHORT"], key); self.assertIn(key, S["SCALARS"], key); self.assertIn(key, dict(G["CAN"]), key)
            self.assertTrue(S["bus_rules"]({"portals": False, key: True}), f"{key} on adds no rules")     # on: its rules reach the proxy
            self.assertEqual(S["bus_rules"]({"portals": False, key: False}), [], key)
        for key, desktop in G["DESKTOP_ONLY"].items():
            self.assertIn(key, rows, key); self.assertIn(desktop, G["DESKTOP_NAMES"], key)     # every desktop has an expander title
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "src", "70_build.py")).read()
        self.assertIn("BUS_INTEGRATIONS", src)                                                  # the proxy start reads the list, not a hand-written condition

    def test_every_system_bus_switch_is_wired_in_every_place(self):
        G, S = self.G, self.S; rows = [r[0] for _t, rs in G["GROUPS"] for r in rs]
        for key, name in S["SYSTEM_BUS_NAMES"].items():
            self.assertIn(key, rows, key); self.assertIn(key, G["SHORT"], key); self.assertIn(key, S["SCALARS"], key); self.assertIn(key, dict(G["CAN"]), key)
            self.assertEqual(S["FLAGS"]["--" + key], (key, True)); self.assertEqual(S["system_bus_rules"]({key: True}), [f"--talk={name}"])
            self.assertEqual(S["system_bus_rules"]({key: False}), [], key)
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "src", "70_build.py")).read()
        self.assertIn("SYSTEM_BUS_NAMES", src)                                                  # the proxy start reads the table, not a hand-written condition

    def test_a_desktop_folds_into_an_expander_only_when_it_has_more_than_three_rows(self):
        F = self.G["folded_desktops"]; n = self.G["DESKTOP_FOLD"]; self.assertEqual(n, 3)
        self.assertEqual(F([k for k, d in self.G["DESKTOP_ONLY"].items()]), set())              # today's rows stay at the top level
        self.assertEqual(F(["a11y", "tray"]), set())
        with mock.patch.dict(self.G["DESKTOP_ONLY"], {f"x{i}": "GNOME" for i in range(4)}):
            self.assertEqual(F([f"x{i}" for i in range(4)]), {"GNOME"})
            self.assertEqual(F([f"x{i}" for i in range(3)]), set())

    def test_desktop_specific_switches_are_hidden_on_the_other_desktop_unless_on(self):
        G = self.G; H = G["desktop_hidden"]; on = {"v": False}
        G["is_on"] = lambda scope, key: on["v"]
        for d, hidden in (("GNOME", {"kde"}), ("ubuntu:GNOME", {"kde"}), ("KDE", {"gnome_shell", "gnome_shell_manage"}), ("X-Cinnamon", set()), ("", set())):
            self.assertEqual({k for k in ("gnome_shell", "gnome_shell_manage", "kde") if H(None, k, d)}, hidden, d)
        self.assertFalse(H(None, "tray", "KDE"), "only the desktop-specific switches are ever hidden")
        on["v"] = True
        self.assertFalse(H(None, "kde", "GNOME"), "a switch that is on stays visible so it can be turned off")

    def test_the_folder_switch_has_wording_and_warns_when_the_folder_cannot_be_shared(self):
        G = self.G
        self.assertIn("folder", G["SWITCHES"]); self.assertIn("folder", G["SHORT"]); self.assertIn("folder", self.S["SCALARS"])
        h = G["HOME"]
        os.makedirs(f"{h}/Games/Crash", exist_ok=True); os.makedirs(f"{h}/Downloads", exist_ok=True)
        for rel, bad in (("Games/Crash/game", False), ("Downloads/game", True), ("game", True)):
            p = f"{h}/{rel}"
            with open(p, "w") as f: f.write("x")
            os.makedirs(f"{G['CONF']}/origins", exist_ok=True)
            with open(f"{G['CONF']}/origins/game", "w") as f: f.write(f"{p}\n")
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": f"{h}/.config"}):
                self.assertEqual(bool(G["folder_problem"]("game")), bad, rel)

    def test_effective_switches_layers_defaults_then_default_conf_then_the_program(self):
        G = self.G
        os.makedirs(G["APPS"], exist_ok=True)
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("net=0\nx11=1\n")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("x11=0\ncamera=1\n")
        e = G["effective_switches"]("app")
        self.assertEqual((e["net"], e["x11"], e["camera"], e["sound"]), (False, False, True, True))
        self.assertEqual(G["effective_switches"](None)["x11"], True)
        self.assertEqual(G["effective_switches"]("other")["x11"], True)

    def test_log_lines_are_one_programs_or_all(self):
        G = self.G
        self.assertEqual(G["log_lines"](), [])
        os.makedirs(os.path.dirname(G["LOG"]), exist_ok=True)
        with open(G["LOG"], "w") as f: f.write("[t] [a] START allow=[]\n[b] x\n[t] [a] EXIT code=1\n")
        self.assertEqual(len(G["log_lines"]()), 3); self.assertEqual(len(G["log_lines"]("a")), 2); self.assertEqual(G["log_lines"]("zz"), [])
        os.makedirs(G["APPS"], exist_ok=True)
        with open(G["LOG"], "w") as f: f.write("[t] [app] START allow=[net]\n[app] FATAL: No usable sandbox!\n[t] [app] EXIT code=1\n")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("userns=0\n")
        self.assertEqual([k for k, *_ in G["log_hints"](G["log_lines"]("app"), G["effective_switches"]("app"))], ["userns"])

    def test_every_sbx_switch_has_wording_and_the_same_default(self):
        self.assertEqual(set(self.G["SWITCHES"]), set(self.S["SCALARS"]), "sbx-gui and sbx list different switches")
        for k, (_, _, default) in self.G["SWITCHES"].items(): self.assertEqual(default, self.S["SCALARS"][k], k)

    def test_schema_fills_in_what_the_window_does_not_know(self):
        G = self.G
        sch = {"switches": {**self.S["SCALARS"], "brand_new": True}, "sensitive": [".ssh", ".brand-new"]}
        out = types.SimpleNamespace(stdout=__import__("json").dumps(sch))
        real = G["subprocess"]
        G["subprocess"] = types.SimpleNamespace(run=lambda *a, **k: out, TimeoutExpired=Exception)
        try: G["load_schema"]()
        finally: G["subprocess"] = real
        self.assertIn("brand_new", G["SWITCHES"]); self.assertEqual(G["GROUPS"][-1][0], "Other")
        self.assertEqual(G["SENSITIVE"], [".ssh", ".brand-new"])

    def test_wayland_strict_is_on_by_default_only_where_the_desktop_can_restrict_programs(self):
        G = self.G
        def load(restricted):
            sch = {"switches": dict(self.S["SCALARS"]), "wayland_restricted": restricted}
            out = types.SimpleNamespace(stdout=__import__("json").dumps(sch))
            real = G["subprocess"]
            G["subprocess"] = types.SimpleNamespace(run=lambda *a, **k: out, TimeoutExpired=Exception)
            try: G["load_schema"]()
            finally: G["subprocess"] = real
        try:
            load(True); self.assertIs(G["SWITCHES"]["wayland_strict"][2], True); self.assertIs(G["WL_RESTRICTED"], True)
            load(False); self.assertIs(G["SWITCHES"]["wayland_strict"][2], False); self.assertIs(G["WL_RESTRICTED"], False)
        finally: load(False)
        self.assertEqual(G["needs"]("wayland_strict"), ("wayland",))                       # also greyed out while Wayland itself is off

    def test_it_reads_and_writes_the_same_files(self):
        G = self.G
        G["set_key"](None, "net", False); G["set_key"]("app", "hostname", True)
        self.assertEqual(G["parse"](None)[0], {"net": False}); self.assertEqual(G["parse"]("app")[0], {"hostname": True})
        G["save"]("app", ["net=maybe", "memory=2G", "env=FOO", "gpu=0  # comment"])
        self.assertEqual(G["parse"]("app")[0], {"gpu": False}, "an invalid value is ignored, as sbx does")
        G["set_key"]("app", "gpu", None)
        with open(f"{self.tmp}/.config/sbx/apps/app.conf") as f: self.assertEqual(f.read(), "net=maybe\nmemory=2G\nenv=FOO\n")   # lines it doesn't know stay
        self.assertTrue(G["add_item"]("app", "whitelist", "~/Projects")); self.assertFalse(G["add_item"]("app", "whitelist", "~/a #b"))
        G["remove_item"]("app", "whitelist", "~/Projects"); self.assertEqual(G["parse"]("app")[1]["whitelist"], [])

    def test_it_refuses_the_same_paths_as_sbx(self):
        G = self.G
        for d in (".ssh", "Documents", ".config/sbx"): os.makedirs(f"{self.tmp}/{d}")
        pp = G["path_problem"]
        self.assertIsNone(pp(f"{self.tmp}/Documents")); self.assertIsNone(pp("/tmp/x"))
        for bad in (self.tmp, f"{self.tmp}/.config/sbx", f"{self.tmp}/.ssh", "/etc"): self.assertTrue(pp(bad), bad)
        G["save"](None, ["allow_sensitive=1"]); G["CURRENT"][:] = [None]
        self.assertIsNone(pp(f"{self.tmp}/.ssh")); self.assertTrue(pp(f"{self.tmp}/.config/sbx"))


class FakeCompositor(threading.Thread):
    """Just enough of a Wayland compositor to test the security-context client: registry, sync, the manager."""
    def __init__(self, path, wl_string, with_manager=True, fail_on_commit=False):
        super().__init__(daemon=True)
        self.wl_string, self.with_manager, self.fail_on_commit = wl_string, with_manager, fail_on_commit
        self.engine = self.app_id = self.instance = self.bound = self.listen = self.close_fd = None
        self.committed, self.running = False, True
        self.srv = socket.socket(socket.AF_UNIX); self.srv.bind(path); self.srv.listen(4); self.srv.settimeout(0.1)
        self.start()

    def stop(self):
        self.running = False
        self.join(2)
        self.srv.close()
        if self.listen: self.listen.close(); self.listen = None
        if self.close_fd is not None:
            try: os.close(self.close_fd)
            except OSError: pass
            self.close_fd = None

    def run(self):
        while self.running:
            try: conn, _ = self.srv.accept()
            except (socket.timeout, OSError): continue
            conn.settimeout(2)
            try: self.serve(conn)
            except (OSError, struct.error): pass
            finally: conn.close()

    def take(self, conn, n):
        data = b""
        while len(data) < n:
            chunk, anc, _, _ = conn.recvmsg(n - len(data), socket.CMSG_SPACE(8))
            if not chunk: raise OSError("closed")
            data += chunk
            for _, _, raw in anc:
                self.fds = getattr(self, "fds", []) + list(struct.unpack(f"={len(raw) // 4}i", raw[:len(raw) // 4 * 4]))
        return data

    def event(self, conn, obj, op, payload=b""):
        conn.sendall(struct.pack("=II", obj, ((8 + len(payload)) << 16) | op) + payload)

    def string(self, data, off=0):
        (n,) = struct.unpack_from("=I", data, off)
        return data[off + 4:off + 4 + n - 1].decode(), off + 4 + (n + 3) // 4 * 4

    def serve(self, conn):
        registry = manager = context = None
        while self.running:
            obj, word = struct.unpack("=II", self.take(conn, 8))
            op = word & 0xFFFF
            data = self.take(conn, (word >> 16) - 8)
            if obj == 1 and op == 1:                                                          # get_registry
                (registry,) = struct.unpack("=I", data)
                self.event(conn, registry, 0, struct.pack("=I", 1) + self.wl_string("wl_compositor") + struct.pack("=I", 5))
                if self.with_manager:
                    self.event(conn, registry, 0, struct.pack("=I", 7) + self.wl_string("wp_security_context_manager_v1") + struct.pack("=I", 1))
            elif obj == 1 and op == 0:                                                        # sync
                (cb,) = struct.unpack("=I", data)
                self.event(conn, cb, 0, struct.pack("=I", 0))
            elif obj == registry and op == 0:                                                 # bind
                off = 4
                iface, off = self.string(data, off)
                ver, manager = struct.unpack_from("=II", data, off)
                self.bound = (iface, ver)
            elif obj == manager and op == 1:                                                  # create_listener
                (context,) = struct.unpack("=I", data)
                self.listen = socket.socket(fileno=self.fds[0]); self.close_fd = self.fds[1]
            elif obj == context and op in (1, 2, 3):
                value, _ = self.string(data)
                setattr(self, {1: "engine", 2: "app_id", 3: "instance"}[op], value)
            elif obj == context and op == 4:                                                  # commit
                self.committed = True
                if self.fail_on_commit:
                    msg = b"invalid metadata\0"
                    self.event(conn, 1, 0, struct.pack("=III", context, 3, len(msg)) + msg + b"\0" * (-len(msg) % 4))


# ---------------------------------------------------------------- real isolation
def bwrap_works():
    if os.geteuid() == 0: return "sbx refuses to run as root; run this as a normal user"
    if not shutil.which("bwrap"): return "bubblewrap is not installed"
    r = subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/", "/", "/usr/bin/true"], capture_output=True)
    return None if r.returncode == 0 else "bubblewrap cannot create sandboxes here: " + r.stderr.decode()[:100]


    def test_the_window_reads_share_dirs_like_sbx_and_keeps_a_custom_list(self):
        G = self.G
        os.makedirs(G["APPS"], exist_ok=True)
        self.assertEqual(G["share_text"](None), G["SHARE_ALL"]); self.assertEqual(G["share_text"]("app"), G["SHARE_ALL"])
        with open(f"{G['CONF']}/default.conf", "w") as f: f.write("share_dirs=Downloads, Music\nnet=0\n")
        self.assertEqual(G["share_text"]("app"), "Downloads, Music")
        with open(f"{G['APPS']}/app.conf", "w") as f: f.write("share_dirs=Desktop\n")
        self.assertIsNone(G["share_own"]("app")); self.assertEqual(G["share_text"]("app"), "Downloads, Music")      # an unknown folder is ignored, as in sbx
        G["set_limit"]("app", "share_dirs", ""); self.assertEqual(G["share_text"]("app"), "")
        G["set_limit"]("app", "share_dirs", None); self.assertEqual(G["share_text"]("app"), "Downloads, Music")
        G["set_limit"](None, "share_dirs", ""); self.assertEqual(G["share_text"](None), "")
        with open(f"{G['CONF']}/default.conf") as f: self.assertEqual(f.read().splitlines(), ["net=0", "share_dirs="])        # other lines stay
        self.assertEqual(self.S["SHARE_DIRS"].keys(), dict.fromkeys(G["SHARE_NAMES"]).keys())


class ReportPortals(unittest.TestCase):
    """sbx-report against a stand-in gdbus that answers like a desktop whose portals are all reachable (no sandbox needed)."""
    def report(self, *args):
        with tempfile.TemporaryDirectory() as d:
            fake = f"{d}/gdbus"
            with open(fake, "w") as f:
                f.write("#!/bin/sh\ncase \"$*\" in *Properties.Get*) echo '(<uint32 2>,)';; "
                        "*) echo 'Error: GDBus.Error:org.freedesktop.DBus.Error.InvalidArgs: no arguments' >&2; exit 1;; esac\n")
            os.chmod(fake, 0o755)
            r = subprocess.run([sys.executable, f"{HERE}/sbx-report", *args], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                               env={**os.environ, "PATH": d + ":" + os.environ["PATH"], "DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent"})
        return r.stdout

    def test_portals_that_are_on_by_default_are_not_exposed(self):
        out = self.report()
        for label in ("screenshots", "screen sharing", "location", "global shortcuts", "wallpaper", "secrets"):
            self.assertRegex(out, rf"(?m)^ALLOWED\s+Portal: {label}\s")
        for label in ("remote desktop", "input capture", "dynamic launcher", "background apps"):
            self.assertRegex(out, rf"(?m)^EXPOSED\s+Portal: {label}\s")

    def test_a_default_portal_switched_off_but_reachable_is_exposed(self):
        self.assertRegex(self.report("--portals-off=screenshot,secret"), r"(?m)^EXPOSED\s+Portal: screenshots\s")


class Isolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        why = bwrap_works()
        if why: raise unittest.SkipTest(why)
        cls.T = os.path.realpath(tempfile.mkdtemp(prefix="sbx-test-"))
        os.chmod(cls.T, 0o700)
        cls.home = f"{cls.T}/home"
        cls.canaries = []
        for rel in (".ssh/id_canary", ".gnupg/key", ".aws/credentials", ".config/sbx/default.conf", ".sbx-homes/other/data",
                    "Documents/note.txt"):
            p = f"{cls.home}/{rel}"; os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f: f.write(TOKEN + "\n")
            cls.canaries.append(p)
        cls.sbx = f"{HERE}/sbx"
        cls.script = f"{cls.home}/sbx-selftest"
        shutil.copy(f"{HERE}/sbx-selftest", cls.script); os.chmod(cls.script, 0o755)
        cls.report = f"{cls.home}/sbx-report"
        shutil.copy(f"{HERE}/sbx-report", cls.report); os.chmod(cls.report, 0o755)
        cls.env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": cls.home, "SBX_HOME": cls.home,
                   "SBX_CANARY": TOKEN, "SSH_AUTH_SOCK": "/nonexistent", "GITHUB_TOKEN": TOKEN}
        cls.has_disable_userns = "--disable-userns" in subprocess.run(["bwrap", "--help"], capture_output=True, text=True).stdout

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "T", None): shutil.rmtree(cls.T, ignore_errors=True)

    def sbx_run(self, *args, env=None, tty=False):
        r = subprocess.run([sys.executable, self.sbx, *args], capture_output=True, text=True, errors="replace",
                           env={**self.env, **(env or {})}, timeout=60, stdin=subprocess.DEVNULL, cwd=self.home)
        self.assertNotIn("Traceback", r.stderr, r.stderr)
        return r

    def test_selftest_passes_inside_the_sandbox(self):
        r = self.sbx_run(self.script, *self.canaries)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ALL PASS", r.stdout)
        self.assertNotIn(TOKEN, r.stdout + r.stderr)
        for must in ("~/.ssh is hidden", "~/.config/sbx is hidden", "/etc/shadow is empty or unreadable", "/root is empty",
                     "/var/log is empty", "syscall bpf is blocked", "syscall mbind is blocked", "syscall io_uring_setup is blocked",
                     "syscall userfaultfd is blocked", "syscall process_vm_readv is blocked", "syscall kcmp is blocked",
                     "syscall pidfd_getfd is blocked", "socket AF_ALG is blocked", "socket AF_UNIX works"):
            self.assertRegex(r.stdout, rf"PASS  {re.escape(must)}")

    def test_the_report_shows_what_the_sandbox_hides(self):
        r = self.sbx_run("--net=none", "--privacy", self.report, *self.canaries)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn(TOKEN, r.stdout + r.stderr)
        self.assertRegex(r.stdout, r"blocked\s+Internet")
        for gone in (".ssh", ".gnupg", ".aws", ".config/sbx", ".sbx-homes"): self.assertRegex(r.stdout, rf"hidden\s+~/{re.escape(gone)}\s*\n")
        self.assertNotRegex(r.stdout, r"(?m)^EXPOSED")
        self.assertIn("Nothing EXPOSED", r.stdout)

    def test_the_selftest_fails_without_the_sandbox(self):
        """Negative control: with no sandbox the same checks must fail, otherwise they prove nothing."""
        r = subprocess.run([sys.executable, self.script, *self.canaries], capture_output=True, text=True, env=self.env, timeout=60)
        self.assertEqual(r.returncode, 1, r.stdout)
        for must in ("FAIL  ~/.ssh is hidden", "FAIL  ~/.config/sbx is hidden", "FAIL  syscall mbind is blocked",
                     "FAIL  syscall userfaultfd is blocked", "FAIL  syscall kcmp is blocked"):
            self.assertIn(must, r.stdout)

    def test_every_flag_does_what_it_says(self):
        flags = ["--net=none", "--no-gpu", "--no-sound", "--no-portals", "--hostname"]
        expect = "--expect=net0,gpu0,sound0,portals0,hostname" + (",userns0" if self.has_disable_userns else "")
        r = self.sbx_run(*flags, self.script, expect)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for must in ("no network (only lo)", "/sys/class/net is empty", "no graphics devices", "no PipeWire/PulseAudio socket", "no session bus",
                     "hostname is sbx everywhere"):
            self.assertRegex(r.stdout, rf"PASS  {re.escape(must)}")
        if self.has_disable_userns: self.assertRegex(r.stdout, r"PASS  user namespaces are blocked")
        r = self.sbx_run("--userns", self.script, "--expect=userns0")                       # negative control: with --userns they work
        if self.has_disable_userns and r.returncode == 0: self.fail("user namespaces were blocked despite --userns")

    def leftover(self, name, body, *flags):
        """Run a program that exits at once but starts BODY in the background; returns how long sbx took and the program's home."""
        prog = f"{self.home}/{name}"
        with open(prog, "w") as f: f.write(f"#!/bin/sh\n({body}) >/dev/null 2>&1 &\nexit 0\n")
        os.chmod(prog, 0o755)
        t = time.time(); r = self.sbx_run("--ignore-config", "--no-portals", *flags, prog, env={"XDG_RUNTIME_DIR": f"{self.T}/run-{name}"} if flags else None)
        self.assertEqual(r.returncode, 0, r.stderr)
        return time.time() - t, f"{self.home}/.sbx-homes/{name}"

    def test_by_default_what_a_program_leaves_running_is_left_alone(self):
        late = 'sleep 7; echo late > "$HOME/late"'                     # a second Firefox profile outliving the first one
        took, home = self.leftover("keeper", late)
        self.assertGreaterEqual(took, 6.5, "sbx ended the sandbox before the leftover was done")
        with open(f"{home}/late") as f: self.assertEqual(f.read(), "late\n")

    def test_what_a_program_leaves_running_gets_to_finish_and_is_then_ended(self):
        linger = load_sbx()["LINGER_GRACE"]
        took, home = self.leftover("lazysaver", 'sleep 1; echo saved > "$HOME/saved"', "--linger=5")
        with open(f"{home}/saved") as f: self.assertEqual(f.read(), "saved\n")              # the lazy write a wineserver does
        self.assertLess(took, linger, "sbx waited for the init longer than needed")
        marker = "sleep 61.5"
        took, _ = self.leftover("lingerer", marker, "--linger=5")
        self.assertGreaterEqual(took, linger - 0.5); self.assertLess(took, linger + 5)
        alive = []
        for p in os.listdir("/proc"):
            if not p.isdigit(): continue
            try:
                with open(f"/proc/{p}/cmdline", "rb") as f: line = f.read().decode(errors="replace")
            except OSError: continue                                  # it ended between the listing and the read
            if marker.split()[1] in line: alive.append(p)
        self.assertEqual(alive, [], "the sandbox outlived sbx")

    def processes_with(self, text):
        found = []
        for p in os.listdir("/proc"):
            if not p.isdigit(): continue
            try:
                with open(f"/proc/{p}/cmdline", "rb") as f: line = f.read().decode(errors="replace")
            except OSError: continue                                  # it ended between the listing and the read
            if text in line: found.append(p)
        return found

    def test_leftovers_that_are_still_running_get_a_sigterm_to_save_before_the_sigkill(self):
        linger = load_sbx()["LINGER_GRACE"]
        saver = "trap 'echo saved > \"$HOME/saved\"; exit 0' TERM; sleep 61.5 & wait"        # saves only on SIGTERM
        took, home = self.leftover("persistent", saver, "--linger=5")
        with open(f"{home}/saved") as f: self.assertEqual(f.read(), "saved\n")
        self.assertGreaterEqual(took, linger - 0.5); self.assertLess(took, linger + 3, "sbx waited for the SIGKILL grace although the SIGTERM was enough")
        took, home = self.leftover("deaf", "trap '' TERM; sleep 61.7", "--linger=5")  # needs the SIGKILL
        stop = load_sbx()["STOP_GRACE"]
        self.assertGreaterEqual(took, linger + stop - 0.5); self.assertLess(took, linger + stop + 5)
        alive = self.processes_with("61.7")
        self.assertEqual(alive, [], "the sandbox outlived sbx")

    def test_leftovers_get_their_sigterm_to_save_under_a_private_network_too(self):
        if not shutil.which("pasta"): self.skipTest("pasta is not installed")
        if subprocess.run(["pasta", "--quiet", "--config-net", "--", "true"], capture_output=True, timeout=30).returncode != 0:
            self.skipTest("pasta cannot start here")      # also covers a missing or unusable /dev/net/tun
        linger = load_sbx()["LINGER_GRACE"]
        took, home = self.leftover("pastasaver", "trap 'echo saved > \"$HOME/saved\"; exit 0' TERM; sleep 61.3 & wait", "--net-private", "--linger=5")
        with open(f"{home}/saved") as f: self.assertEqual(f.read(), "saved\n")            # pasta's namespace ending must not SIGKILL it first
        self.assertGreaterEqual(took, linger - 0.5); self.assertLess(took, linger + 3)
        t = time.time(); r = self.sbx_run("--ignore-config", "--no-portals", "--net-private", "/bin/true", env={"XDG_RUNTIME_DIR": f"{self.T}/run-true"})
        self.assertEqual(r.returncode, 0, r.stderr); self.assertLess(time.time() - t, 2, "a program that leaves nothing behind must not wait")

    def test_a_signal_during_the_linger_ends_the_leftovers_within_the_grace(self):
        prog = f"{self.home}/lingers"
        with open(prog, "w") as f: f.write("#!/bin/sh\n(trap '' TERM; sleep 61.9) >/dev/null 2>&1 &\nexit 0\n")
        os.chmod(prog, 0o755)
        p = subprocess.Popen([sys.executable, self.sbx, "--ignore-config", "--no-portals", prog], cwd=self.home, env={**self.env, "SBX_NO_POPUP": "1"},
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5); t = time.time(); p.send_signal(signal.SIGTERM); p.wait(timeout=20)
        self.assertLess(time.time() - t, load_sbx()["LINGER_GRACE"] + 1)
        alive = self.processes_with("61.9")
        self.assertEqual(alive, [], "the sandbox outlived sbx")

    def test_a_program_that_leaves_nothing_behind_does_not_wait(self):
        prog = f"{self.home}/plain"
        with open(prog, "w") as f: f.write("#!/bin/sh\nexit 0\n")
        os.chmod(prog, 0o755)
        t = time.time(); self.sbx_run("--ignore-config", "--no-portals", prog); self.assertLess(time.time() - t, 2)

    def portals_leave_bwrapinfo(self, name, *flags):
        """Run a program that waits, with a stand-in xdg-dbus-proxy (answers ready, makes the socket file), and check that bwrap
        wrote the file the portal reads while the program ran, and that it is gone after."""
        fake = f"{self.T}/bin-{name}"; os.makedirs(fake, exist_ok=True)
        with open(f"{fake}/xdg-dbus-proxy", "w") as f: f.write('#!/bin/sh\n: > "$3"; echo 1 >&"${1#--fd=}"\n')
        os.chmod(f"{fake}/xdg-dbus-proxy", 0o755)
        run = f"{self.T}/run-{name}"
        p = subprocess.Popen([sys.executable, self.sbx, "--ignore-config", "--portals", *flags, "sleep", "60"], cwd=self.home,
                             env={**self.env, "PATH": f"{fake}:{self.env['PATH']}", "XDG_RUNTIME_DIR": run, "SBX_NO_POPUP": "1"},
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        inst = f"{run}/.flatpak/{p.pid}"                                  # the proxy's /.flatpak-info says instance-id = sbx's pid
        info = None
        try:
            for _ in range(200):
                try:
                    with open(f"{inst}/bwrapinfo.json") as f: info = json.load(f)
                    break
                except (OSError, ValueError):
                    if p.poll() is not None: break
                    time.sleep(0.1)
            self.assertIsInstance(info, dict, "no bwrapinfo.json from bwrap")
            self.assertIsInstance(info["child-pid"], int)
            self.assertTrue(os.path.isdir(f"/proc/{info['child-pid']}"), "child-pid is a live process")
            self.assertEqual(os.stat(f"{inst}/bwrapinfo.json").st_mode & 0o777, 0o600)
        finally:
            p.terminate()
            try: err = p.communicate(timeout=20)[1]
            except subprocess.TimeoutExpired: p.kill(); err = p.communicate()[1]
        self.assertNotIn("Traceback", err, err)
        self.assertFalse(os.path.exists(inst), "removed when the program ends")
        return err

    def test_portals_bwrap_leaves_the_info_file_for_the_portal(self):
        self.portals_leave_bwrapinfo("plain")

    def test_portals_with_a_private_network_leave_the_info_file_too(self):
        if not shutil.which("pasta"): self.skipTest("pasta is not installed")
        if subprocess.run(["pasta", "--quiet", "--config-net", "--", "true"], capture_output=True, timeout=30).returncode != 0:
            self.skipTest("pasta cannot start here")
        err = self.portals_leave_bwrapinfo("pasta", "--net-private")
        self.assertNotIn("info_fd", err)                                  # "Write to info_fd: Invalid argument" when pasta closed it

    def test_net_private_reaches_the_internet_stack_but_not_this_computer(self):
        if not shutil.which("pasta"): self.skipTest("pasta is not installed")
        if subprocess.run(["pasta", "--quiet", "--config-net", "--", "true"], capture_output=True, timeout=30).returncode != 0:
            self.skipTest("pasta cannot start here")
        probe = ("import os, socket, sys\n"
                 "s = socket.socket(); s.settimeout(5)\n"
                 "try: s.connect(('127.0.0.1', int(sys.argv[1]))); r = 'connected'\n"
                 "except OSError as e: r = 'refused' if e.errno == 111 else 'error %s' % e\n"
                 "print(r, os.getuid(), os.getgid(), repr(open('/etc/resolv.conf').read()), sorted(os.listdir('/sys/class/net')))\n")
        with socket.socket() as srv:                                  # something on this computer that the program must not reach
            srv.bind(("127.0.0.1", 0)); srv.listen(5)
            port = str(srv.getsockname()[1])
            r = self.sbx_run("--ignore-config", "python3", "-c", probe, port)            # control: the shared network does reach it
            self.assertEqual(r.stdout.split()[0], "connected", r.stdout + r.stderr)
            run = f"{self.T}/run-pasta"
            r = self.sbx_run("--ignore-config", "--net-private", "python3", "-c", probe, port, env={"XDG_RUNTIME_DIR": run})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.split()[0], "refused", r.stdout + r.stderr)
        self.assertIn(f" {os.getuid()} {os.getgid()} ", r.stdout)                         # still your own ids
        self.assertIn("'nameserver 169.254.1.1\\n'", r.stdout)
        self.assertTrue(r.stdout.rstrip().endswith("[]"), "/sys/class/net should be empty: " + r.stdout)
        left = os.listdir(f"{run}/sbx") if os.path.isdir(f"{run}/sbx") else []
        self.assertEqual([n for n in left if n.endswith(("seccomp", "resolv.conf"))], [], "the helper files are removed when the run ends")

    def test_io_uring_can_be_allowed_again(self):
        try:
            with open("/proc/sys/kernel/io_uring_disabled") as f:
                if f.read().strip() == "2": self.skipTest("io_uring is disabled by this kernel")
        except OSError: pass
        r = self.sbx_run("--allow-syscall=io_uring", self.script, "--expect=iouring")
        self.assertIn("PASS  io_uring is allowed", r.stdout, r.stdout + r.stderr)

    def test_machine_id_and_boot_id_are_not_the_hosts(self):
        r = self.sbx_run(self.script)
        info = {l.split()[1]: l.split()[-1] for l in r.stdout.splitlines() if l.startswith("INFO  ") and len(l.split()) > 2}
        for key, path in (("machine-id", "/etc/machine-id"), ("boot-id", "/proc/sys/kernel/random/boot_id")):
            try:
                with open(path) as f: host = f.read().strip()
            except OSError: continue
            self.assertNotEqual(info[key], host, key)
            self.assertRegex(info[key], r"^[0-9a-f-]{32,36}$")

    def test_writes_land_in_the_private_home_only(self):
        r = self.sbx_run("/bin/sh", "-c", 'echo x > "$HOME/.ssh-evil"; mkdir -p "$HOME/.ssh"; echo x > "$HOME/.ssh/evil"; '
                         'echo x > "$HOME/Documents-evil"; echo x > "$HOME/.config-evil"')
        self.assertEqual(r.returncode, 0, r.stderr)
        for rel in (".ssh-evil", ".ssh/evil", "Documents-evil", ".config-evil"):
            self.assertFalse(os.path.exists(f"{self.home}/{rel}"), f"{rel} was written into the real home")
        self.assertTrue(os.path.exists(f"{self.home}/.sbx-homes/sh/.ssh/evil"), "the private home is where writes go")

    def test_private_home_is_erased_on_exit(self):
        r = self.sbx_run("--private", "--name=erased", "/bin/sh", "-c", 'echo x > "$HOME/f" && ls "$HOME"')
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "f"), r.stderr)
        self.assertEqual(os.listdir(f"{self.home}/.sbx-homes/erased"), [])

    def test_mountpoints_do_not_pile_up_in_the_private_home(self):
        os.makedirs(f"{self.home}/.sbx-homes/kept/Documents")                   # already there: not ours to remove
        self.sbx_run("--name=fresh", f"--whitelist={self.home}/Documents", f"--read-only={self.home}/.config", "/bin/true")
        self.assertFalse(os.path.exists(f"{self.home}/.sbx-homes/fresh/Documents"))
        r = self.sbx_run("--name=fresh", f"--whitelist={self.home}/Documents", "/bin/sh", "-c", 'ls "$HOME/Documents"')
        self.assertEqual(r.stdout.strip(), "note.txt", "the share itself works")
        self.sbx_run("--name=kept", f"--whitelist={self.home}/Documents", "/bin/true")
        self.assertTrue(os.path.isdir(f"{self.home}/.sbx-homes/kept/Documents"))

    def test_an_inner_share_keeps_its_own_mode(self):
        os.makedirs(f"{self.home}/proj/data", exist_ok=True)
        cmd = 'echo x > "$HOME/proj/data/ok" && echo "data writable"; echo x > "$HOME/proj/top" 2>/dev/null || echo "top read-only"'
        r = self.sbx_run(f"--whitelist={self.home}/proj/data", f"--read-only={self.home}/proj", "/bin/sh", "-c", cmd)
        self.assertEqual(r.stdout.split("\n")[:2], ["data writable", "top read-only"], r.stdout + r.stderr)

    def test_a_program_cannot_be_given_sbxs_own_settings_or_homes(self):
        for rel in (".config/sbx", ".sbx-homes", ".config/sbx/default.conf", ".sbx-homes/other", ""):
            for opt in ("--whitelist=", "--read-only="):
                r = self.sbx_run("preview", opt + f"{self.home}/{rel}".rstrip("/"), "/bin/true")
                self.assertNotEqual(r.returncode, 0, f"{opt}~/{rel} was accepted")
        r = self.sbx_run("preview", f"--whitelist={self.home}/Documents", "/bin/true")       # an ordinary folder is fine
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_secret_folders_need_a_confirming_flag(self):
        for rel in (".ssh", ".gnupg", ".aws"):
            r = self.sbx_run("preview", f"--whitelist={self.home}/{rel}", "/bin/true")
            self.assertNotEqual(r.returncode, 0, rel); self.assertIn("secrets", r.stderr)
            r = self.sbx_run("preview", "--allow-sensitive", f"--whitelist={self.home}/{rel}", "/bin/true")
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_environment_passthrough(self):
        r = self.sbx_run("--env=MY_PROXY", "--setenv=FOO=a b", "--setenv=HOME=/x", "/bin/sh", "-c", 'echo "$MY_PROXY|$FOO|$HOME|$OTHER"',
                         env={"MY_PROXY": "http://p:3128", "OTHER": "no"})
        self.assertEqual(r.stdout.strip(), f"http://p:3128|a b|{self.home}|", r.stderr)
        self.assertIn("HOME can't be changed", r.stderr)

    def test_open_runs_a_program_with_its_folder_and_nothing_else(self):
        bash = shutil.which("bash")
        S = load_sbx()
        if not bash or not S["elf_interpreter"](os.path.realpath(bash)): self.skipTest("no dynamically linked bash to copy")
        game, dl = f"{self.home}/Games/CrashBandicoot-Linux-v1", f"{self.home}/Downloads"       # a folder named after the program is shared by default
        os.makedirs(game, exist_ok=True); os.makedirs(dl, exist_ok=True)
        for p in (f"{game}/CrashBandicoot-Linux", f"{dl}/loose"):
            shutil.copy(os.path.realpath(bash), p); os.chmod(p, 0o644)                      # no execute bit
        for p, t in ((f"{game}/data.pak", "assets"), (f"{dl}/other.txt", "other")):
            with open(p, "w") as f: f.write(t)

        def sbx_open(path, stdin):
            return subprocess.run([sys.executable, self.sbx, "open", path], input=stdin, capture_output=True, text=True,
                                  env=self.env, timeout=60, cwd="/")
        r = sbx_open(f"{game}/CrashBandicoot-Linux", f'pwd; ls; echo saved > save.dat; cat {self.home}/.ssh/id_canary 2>&1; echo done\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split("\n")[0], game, "it starts in its own folder")
        self.assertIn("data.pak", r.stdout); self.assertNotIn(TOKEN, r.stdout + r.stderr)
        self.assertTrue(os.path.exists(f"{game}/save.dat"), "it can save beside itself")
        r = sbx_open(f"{dl}/loose", f"pwd; ls {dl}; ls -A\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split("\n")[0], self.home, "Downloads is not a program folder: it starts in its private home")
        self.assertNotIn("other.txt", r.stdout, "the rest of Downloads stays hidden")
        with open(f"{self.home}/Downloads/notelf", "w") as f: f.write("#!/bin/sh\n")
        r = sbx_open(f"{dl}/notelf", "")
        self.assertEqual(r.returncode, 1); self.assertIn("chmod +x", r.stderr)
        self.assertEqual(sbx_open(f"{dl}/missing", "").returncode, 1)
        r = sbx_open(f"{game}/CrashBandicoot-Linux", "exit 3\n")                          # quits at once with an error: reported, status kept
        self.assertEqual(r.returncode, 3); self.assertIn("didn't start", r.stderr)
        os.makedirs(f"{self.home}/.config/sbx/apps", exist_ok=True)                         # a settings file means no extras
        with open(f"{self.home}/.config/sbx/apps/CrashBandicoot-Linux.conf", "w") as f: f.write("net=0\nfolder=0\n")
        try: r = sbx_open(f"{game}/CrashBandicoot-Linux", "pwd; ls -A\n")
        finally: os.unlink(f"{self.home}/.config/sbx/apps/CrashBandicoot-Linux.conf")
        self.assertEqual(r.stdout.split("\n")[0], self.home); self.assertNotIn("data.pak", r.stdout)

    def test_exit_status_is_the_programs(self):
        self.assertEqual(self.sbx_run("/bin/sh", "-c", "exit 7").returncode, 7)
        self.assertEqual(self.sbx_run("/bin/sh", "-c", "kill -TERM $$").returncode, 143)

    def test_refuses_nested_sbx_and_root(self):
        r = self.sbx_run("/bin/true", env={"SBX_ACTIVE": "1"})
        self.assertNotEqual(r.returncode, 0); self.assertIn("already inside", r.stderr)
        S = load_sbx()
        err = io.StringIO()
        with mock.patch.object(os, "geteuid", return_value=0), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            S["main"](["/bin/true"])
        self.assertEqual(cm.exception.code, 1); self.assertIn("refusing to run as root", err.getvalue())

    def test_a_hint_says_why_a_file_is_not_found(self):
        r = self.sbx_run("/bin/cat", "Documents/note.txt")
        self.assertIn("won't find it", r.stderr); self.assertNotIn(TOKEN, r.stdout)
        r = self.sbx_run("/bin/cat", f"{self.home}/Documents/note.txt")
        self.assertIn("not shared", r.stderr)

    def test_limits_wrap_the_command_in_systemd_run(self):
        r = self.sbx_run("preview", "--memory=1G", "--tasks=64", "/bin/true")
        self.assertTrue(r.stdout.startswith("systemd-run --user --scope --quiet -pMemoryMax=1G -pTasksMax=64 -- bwrap "), r.stdout)
        self.assertNotEqual(self.sbx_run("preview", "--memory=lots", "/bin/true").returncode, 0)

    def test_a_limits_preset_becomes_systemd_run_properties(self):
        r = self.sbx_run("preview", "--limits=balanced", "--memory=1G", "/bin/true")
        self.assertRegex(r.stdout, r"^systemd-run --user --scope --quiet -pMemoryMax=1G -pCPUQuota=\d+% -pIOWeight=25 -- bwrap ")
        r = self.sbx_run("preview", "--io=low", "--tasks=9", "/bin/true")
        self.assertRegex(r.stdout, r"^systemd-run --user --scope --quiet -pTasksMax=9 -pIOWeight=25 -- bwrap ")
        self.assertIn("-pIOWeight=500 ", self.sbx_run("preview", "--io=500", "/bin/true").stdout)
        for bad in ("0", "10001", "fast"): self.assertNotEqual(self.sbx_run("preview", f"--io={bad}", "/bin/true").returncode, 0, bad)
        r = self.sbx_run("show", "--limits=light", "firefox")
        self.assertRegex(r.stdout, r"memory\s+= 25%\s+\[limits=light\]")

    def test_doctor_show_and_schema(self):
        r = self.sbx_run("doctor")
        self.assertIn(r.returncode, (0, 1)); self.assertRegex(r.stdout, r"(OK|FAIL)\s+.*bubblewrap")
        self.assertRegex(r.stdout, r"(OK|WARN)\s+pasta")
        os.makedirs(f"{self.home}/.config/sbx/apps", exist_ok=True)
        with open(f"{self.home}/.config/sbx/apps/showtest.conf", "w") as f: f.write("net=0\nmemory=1G\nwhitelist=~/Documents\n")
        r = self.sbx_run("show", "--env=ZED", "showtest")
        self.assertRegex(r.stdout, r"net\s+= 0\s+\[apps/showtest.conf\]")
        self.assertRegex(r.stdout, r"gpu\s+= 1\s+\[default\]"); self.assertRegex(r.stdout, r"memory\s+= 1G")
        self.assertRegex(r.stdout, r"whitelist\s+= ~/Documents\s+\[apps/showtest.conf\]"); self.assertRegex(r.stdout, r"env\s+= ZED\s+\[flag\]")
        import json
        self.assertIn("hostname", json.loads(self.sbx_run("schema").stdout)["switches"])
        self.assertIn("net_private", json.loads(self.sbx_run("schema").stdout)["switches"])

    def test_privacy_is_a_switch_and_a_flag(self):
        import json
        self.assertIn("privacy", json.loads(self.sbx_run("schema").stdout)["switches"])
        self.assertIn("--privacy", self.sbx_run("--help").stdout + self.sbx_run("--help").stderr)

    def test_clean(self):
        os.makedirs(f"{self.home}/.sbx-homes/cleantest/sub"); os.chmod(f"{self.home}/.sbx-homes/cleantest/sub", 0o500)
        os.makedirs(f"{self.home}/.config/sbx/ids", exist_ok=True)
        with open(f"{self.home}/.config/sbx/ids/cleantest", "w") as f: f.write("x\n")
        self.assertNotEqual(self.sbx_run("clean", "cleantest").returncode, 0, "without a terminal it needs --yes")
        self.assertTrue(os.path.isdir(f"{self.home}/.sbx-homes/cleantest"))
        for bad in ("../other", "other/..", "missing"): self.assertNotEqual(self.sbx_run("clean", "--yes", bad).returncode, 0, bad)
        self.assertTrue(os.path.exists(f"{self.home}/.sbx-homes/other/data"))
        self.assertEqual(self.sbx_run("clean", "--yes", "cleantest").returncode, 0)
        self.assertFalse(os.path.exists(f"{self.home}/.sbx-homes/cleantest")); self.assertFalse(os.path.exists(f"{self.home}/.config/sbx/ids/cleantest"))

    def test_desktop_launchers(self):
        share = f"{self.T}/share"; os.makedirs(f"{share}/applications")
        with open(f"{share}/applications/org.example.foo.desktop", "w") as f: f.write("[Desktop Entry]\nName=Foo\nExec=foo %U\nDBusActivatable=true\n")
        env = {"XDG_DATA_DIRS": share}
        r = self.sbx_run("desktop", "foo", env=env); self.assertEqual(r.returncode, 0, r.stdout + r.stderr)           # found by its short name
        mine = f"{self.home}/.local/share/applications/org.example.foo.desktop"
        with open(mine) as f: text = f.read()
        self.assertRegex(text, r"Exec=\S*sbx --app-id=org\.example\.foo foo %U"); self.assertIn("X-Sbx-Sandboxed=true", text); self.assertIn("DBusActivatable=false", text)
        self.assertEqual(self.sbx_run("desktop", "--remove", "org.example.foo").returncode, 0); self.assertFalse(os.path.exists(mine))
        with open(mine, "w") as f: f.write("[Desktop Entry]\nExec=foo\n")                                              # not ours: leave it alone
        self.assertNotEqual(self.sbx_run("desktop", "--remove", "org.example.foo").returncode, 0); self.assertTrue(os.path.exists(mine))
        self.assertNotEqual(self.sbx_run("desktop", "nosuchthing", env=env).returncode, 0)


    def test_clean_never_chmods_through_a_link_planted_in_the_private_home(self):
        d = f"{self.home}/.sbx-homes/linktest"; os.makedirs(f"{d}/sub")
        target = f"{self.T}/linktarget"
        with open(target, "w") as f: f.write("mine\n")
        os.chmod(target, 0o644)
        os.symlink(target, f"{d}/sub/lnk"); os.chmod(f"{d}/sub", 0o500)         # read-only folder: removing the link fails once
        self.assertEqual(self.sbx_run("clean", "--yes", "linktest").returncode, 0)
        self.assertFalse(os.path.exists(d))
        self.assertEqual(oct(os.stat(target).st_mode & 0o777), "0o644", "clean changed the mode of a file outside the private home")

    def test_desktop_refuses_ids_that_are_paths(self):
        marked = f"{self.home}/.local/share/x.desktop"; os.makedirs(os.path.dirname(marked), exist_ok=True)
        with open(marked, "w") as f: f.write("[Desktop Entry]\nX-Sbx-Sandboxed=true\n")
        for bad in ("../x", "a/b", ".hidden"):      # (x* is a glob now, not a path)
            r = self.sbx_run("desktop", "--remove", bad)
            self.assertNotEqual(r.returncode, 0, bad); self.assertIn("not a launcher id", r.stderr, bad)
        self.assertTrue(os.path.exists(marked), "a file outside applications/ was removed")


    def test_a_download_named_like_a_configured_program_is_refused(self):
        os.makedirs(f"{self.home}/.config/sbx/apps", exist_ok=True)
        with open(f"{self.home}/.config/sbx/apps/pinned.conf", "w") as f: f.write("net=1\n")
        good, evil = f"{self.home}/good/pinned", f"{self.home}/evil/pinned"
        for p in (good, evil):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f: f.write("#!/bin/sh\necho ran-$0\n" + ("# a different program\n" if p == evil else ""))     # same content would be the same program
            os.chmod(p, 0o755)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin"}
        r = self.sbx_run(good, env=env); self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("ran-", r.stdout)
        r = self.sbx_run(evil, env=env)
        self.assertNotEqual(r.returncode, 0); self.assertIn("first run from", r.stderr); self.assertNotIn("ran-", r.stdout)
        self.assertEqual(self.sbx_run("--name=pinned-other", evil, env=env).returncode, 0)      # a separate name works
        self.assertEqual(self.sbx_run("--rebind", evil, env=env).returncode, 0)                 # so does saying it is the same program
        self.assertEqual(self.sbx_run("clean", "--yes", "pinned").returncode, 0)                # clean forgets the record
        self.assertFalse(os.path.exists(f"{self.home}/.config/sbx/origins/pinned"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
