#| 55_portals: SECURITY-CRITICAL: xdg-dbus-proxy filter rules and the proxy process.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

# ---------------------------------------------------------------- portals
def portal_rules(cfg=None):
    on = lambda k: not cfg or cfg.get(k, True)          # a default-on switch: on unless the settings say 0
    rules = (["--talk=org.freedesktop.Notifications"] if on("portal_notification") else []) + [f"--see={PORTAL_NAME}"]
    extra = [i for k, i in PORTAL_EXTRA.items() if cfg and cfg.get(k)] + [i for k, i in PORTAL_DEFAULT_ON.items() if on(k)]
    if cfg and cfg.get("camera"): extra.append("Camera")          # the Camera portal follows the camera switch
    off = {i for k, v in PORTAL_TOGGLES.items() if not on(k) for i in v}
    basic = [i for i in PORTAL_BASIC if i not in off and not (i == "Account" and cfg and cfg.get("privacy"))]     # Account hands out the real name
    rules += [f"--call={PORTAL_NAME}=org.freedesktop.portal.{i}.*" for i in basic + extra]
    if on("portal_file_transfer"):
        rules += [f"--see={PORTAL_DOCS_NAME}", f"--call={PORTAL_DOCS_NAME}=org.freedesktop.portal.FileTransfer.*@{PORTAL_DOCS_PATH}"]
    rules += [f"--call={PORTAL_NAME}=org.freedesktop.portal.Request.*@/org/freedesktop/portal/desktop/request/*",
              f"--call={PORTAL_NAME}=org.freedesktop.portal.Session.*@/org/freedesktop/portal/desktop/session/*",   # screencast etc. sessions
              f"--call={PORTAL_NAME}=org.freedesktop.DBus.Properties.*@/org/freedesktop/portal/desktop",
              "--broadcast=org.freedesktop.portal.*=@/org/freedesktop/portal/*"]
    return rules


def portal_app_id(name):
    """The application id the desktop portals know this program by: org.sbx.Run.NAME, with anything outside letters, digits and _
    turned into _ and a p put in front of a digit (an id part may not start with one). The Documents portal keeps the files you picked
    for it under doc/by-app/ID."""
    part = re.sub(r"[^A-Za-z0-9_]", "_", name) or "_"
    return "org.sbx.Run." + ("p" + part if part[0].isdigit() else part)


def portal_export(paths, app):
    """{path: document id} for the files the Documents portal took, with read access for APP. {} when it can't (no PyGObject, no portal)."""
    try:
        from gi.repository import Gio, GLib
    except ImportError:
        return {}
    paths = sorted(set(paths))
    try:
        fds = [os.open(p, os.O_PATH | os.O_CLOEXEC) for p in paths]
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        reply, _ = bus.call_with_unix_fd_list_sync(
            PORTAL_DOCS_NAME, PORTAL_DOCS_PATH, PORTAL_DOCS_NAME, "AddFull",
            GLib.Variant("(ahusas)", (list(range(len(fds))), 1, app, ["read"])),    # 1: reuse a document that already exists
            GLib.VariantType("(asa{sv})"), Gio.DBusCallFlags.NONE, 3000, Gio.UnixFDList.new_from_array(fds), None)
        ids = reply.unpack()[0]
    except (OSError, GLib.Error):
        return {}
    return dict(zip(paths, ids)) if len(ids) == len(paths) else {}


def tray_rules():
    """Show a tray icon (StatusNotifierItem). Nothing else on the bus."""
    return ["--talk=org.kde.StatusNotifierWatcher"] + [
        f"--own=org.kde.StatusNotifierItem-{p}-{i}" for p in TRAY_PIDS for i in TRAY_IDS]


def mpris_rules():
    """Show up as a media player and answer media keys (MPRIS). Nothing else on the bus."""
    return ["--own=org.mpris.MediaPlayer2.*"]


# ---------------------------------------------------------------- GNOME Shell integration
# The browser's GNOME Shell connector (gnome-browser-connector, run by the browser inside the sandbox) talks to the Shell as org.gnome.Shell at
# /org/gnome/Shell, interface org.gnome.Shell.Extensions (not the org.gnome.Shell.Extensions name that gnome-extensions uses). The rules name that
# interface and path only: org.gnome.Shell, the interface of Eval, stays closed, and nothing is --talk. The host itself is a GApplication that registers
# as org.gnome.BrowserConnector on the session bus when it starts and exits at once if the bus refuses (the proxy answers ServiceUnknown), so that one
# name is --own: the program runs the connector itself, and no service outside the sandbox is reached.
GNOME_SHELL_OWN = "org.gnome.BrowserConnector"
GNOME_SHELL = "org.gnome.Shell"
GNOME_SHELL_PATH = "/org/gnome/Shell"
GNOME_SHELL_EXT = "org.gnome.Shell.Extensions"
GNOME_SHELL_CALLS = ("ListExtensions", "GetExtensionInfo", "GetExtensionErrors", "InstallRemoteExtension")     # InstallRemoteExtension: the Shell asks you before it installs
GNOME_SHELL_MANAGE = ("EnableExtension", "DisableExtension", "UninstallExtension")                             # gnome_shell_manage=1 adds these


def gnome_shell_rules(cfg=None):
    """Let the program list, inspect and (after your confirmation in the Shell) install GNOME Shell extensions, and read the Shell's version.
    gnome_shell_manage=1 adds enabling, disabling and uninstalling. Properties.Get and GetAll are read-only (no Set, so UserExtensionsEnabled can't
    be changed); the broadcasts are the signals the connector listens to. Nothing else of org.gnome.Shell is reachable; the connector's own name is the only one the program may own."""
    if not cfg or not cfg.get("gnome_shell"): return []
    p = GNOME_SHELL_PATH; props = "org.freedesktop.DBus.Properties"
    calls = GNOME_SHELL_CALLS + (GNOME_SHELL_MANAGE if cfg.get("gnome_shell_manage") else ())
    return ([f"--own={GNOME_SHELL_OWN}"] + [f"--call={GNOME_SHELL}={GNOME_SHELL_EXT}.{m}@{p}" for m in calls]
            + [f"--call={GNOME_SHELL}={props}.Get@{p}", f"--call={GNOME_SHELL}={props}.GetAll@{p}"]
            + [f"--broadcast={GNOME_SHELL}={GNOME_SHELL_EXT}.{s}@{p}" for s in ("ExtensionStateChanged", "ExtensionStatusChanged")]
            + [f"--broadcast={GNOME_SHELL}={props}.PropertiesChanged@{p}"])


# ---------------------------------------------------------------- KDE Plasma browser integration
# The browser's Plasma integration (plasma-browser-integration-host, run by the browser inside the sandbox) does four things on the session bus, and
# nothing here is --talk: (1) it owns org.kde.plasma.browser_integration, where KRunner finds its tab and history runners (/TabsRunner, /HistoryRunner;
# KRunner calls in, so no rule is needed for that) and, when that name is taken, the same name with -PID; (2) it owns org.mpris.MediaPlayer2.plasma-browser-integration
# (the same -PID fallback) for the media controls; (3) it shows downloads as progress jobs: KUiServerV2JobTracker calls org.kde.JobViewServer.requestView, which
# answers with an object path /org/kde/notificationmanager/jobs/JobView_N, then calls update and terminate on that object and listens to its
# cancel, suspend and resume signals; (4) with "inhibit suspend while downloading" on in the extension (off in Chrome by default) KInhibitionJobTracker calls
# Inhibit and UnInhibit on org.freedesktop.PowerManagement.Inhibit (Powerdevil; the portal is used only inside Flatpak or Snap, and sbx is neither).
# The host's other plugins stay closed: KDE Connect (it can run commands you saved), the Purpose share menu, and the old org.kde.kuiserver and JobViewV2.
KDE_NAMES = ("org.kde.plasma.browser_integration", "org.mpris.MediaPlayer2.plasma-browser-integration")
KDE_JOBS = "org.kde.JobViewServer"
KDE_JOB_PATH = "/org/kde/notificationmanager/jobs/*"
KDE_INHIBIT = "org.freedesktop.PowerManagement.Inhibit"
KDE_INHIBIT_PATH = "/org/freedesktop/PowerManagement/Inhibit"


def kde_rules(cfg=None):
    """Let the browser's Plasma integration show downloads as jobs in Plasma, answer KRunner and the media controls, and keep the computer awake
    while it downloads. Per-method rules and the host's own names only: org.kde.JobViewServer is never --talk, and the object paths are the ones Plasma hands out."""
    if not cfg or not cfg.get("kde"): return []
    own = [f"--own={n}{s}" for n in KDE_NAMES for s in [""] + [f"-{p}" for p in TRAY_PIDS]]
    jobs = [f"--call={KDE_JOBS}=org.kde.JobViewServerV2.requestView@/JobViewServer"]
    jobs += [f"--call={KDE_JOBS}=org.kde.JobViewV3.{m}@{KDE_JOB_PATH}" for m in ("update", "terminate")]
    jobs += [f"--broadcast={KDE_JOBS}=org.kde.JobViewV3.{s}@{KDE_JOB_PATH}" for s in ("updateRequested", "suspendRequested", "resumeRequested", "cancelRequested")]
    return own + jobs + [f"--call={KDE_INHIBIT}={KDE_INHIBIT}.{m}@{KDE_INHIBIT_PATH}" for m in ("Inhibit", "UnInhibit")]


# ---------------------------------------------------------------- extra session-bus names (talk=)
TALK_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)*(\.\*)?")     # no empty parts: "org..x" is not a name


def talk_ok(n):
    """A plain D-Bus name, or NAME.* with three parts before the .*: 'org.*' and 'org.freedesktop.*' would reach secrets, systemd and more."""
    return bool(TALK_RE.fullmatch(n)) and (not n.endswith(".*") or n.count(".") >= 3)


def talk_rules(cfg):
    return [f"--talk={n}" for n in cfg["talk"] if talk_ok(n)]


def own_rules(cfg):
    return [f"--own={n}" for n in cfg["own"] if talk_ok(n)]      # owning a name includes talking to it


# Every switch that opens the session-bus proxy, with the function that gives its rules. A new integration is one line here: bus_rules() and the
# check that starts the proxy (70_build.py) both read this list, so the switch can't be added without the proxy starting for it.
BUS_INTEGRATIONS = (("tray", lambda cfg: tray_rules()), ("mpris", lambda cfg: mpris_rules()), ("gnome_shell", gnome_shell_rules), ("kde", kde_rules))


def bus_rules(cfg=None):
    """What the proxy lets through: the portal rules when portals is on (also when nothing is said), plus the rules of each integration that is on."""
    rules = portal_rules(cfg) if cfg is None or cfg.get("portals") else []
    for key, fn in BUS_INTEGRATIONS:
        if cfg and cfg.get(key): rules = rules + fn(cfg)
    if cfg and cfg.get("talk"): rules = rules + talk_rules(cfg)      # a list, not a switch, so it is not in BUS_INTEGRATIONS
    if cfg and cfg.get("own"): rules = rules + own_rules(cfg)
    return rules


# ---------------------------------------------------------------- accessibility bus
# Screen readers (Orca) don't read the screen: each program publishes its widgets on the accessibility bus, a second D-Bus apart from the
# session bus, and the reader reads them there. The program gets a filtered copy of that bus (a11y=1) with the rules Flatpak uses.
A11Y_REGISTRY = "org.a11y.atspi.Registry"
A11Y_ROOT = "/org/a11y/atspi/accessible/root"
A11Y_REG_PATH = "/org/a11y/atspi/registry"
A11Y_DEC_PATH = "/org/a11y/atspi/registry/deviceeventcontroller"


def a11y_rules():
    """What the accessibility proxy lets through. The program may plug its widgets into the registry (Socket.Embed), ask who listens for events
    and keys, and hear that a reader started or stopped listening. There is no --talk, so it can't call anything else: not the other programs'
    widgets, and not GenerateKeyboardEvent or the other calls that send keys and clicks. --sloppy-names: the peers on this bus use unique names."""
    r = A11Y_REGISTRY
    return ["--sloppy-names",
            f"--call={r}=org.a11y.atspi.Socket.Embed@{A11Y_ROOT}",
            f"--call={r}=org.a11y.atspi.Socket.Unembed@{A11Y_ROOT}",
            f"--call={r}=org.a11y.atspi.Registry.GetRegisteredEvents@{A11Y_REG_PATH}",
            f"--call={r}=org.a11y.atspi.DeviceEventController.GetKeystrokeListeners@{A11Y_DEC_PATH}",
            f"--call={r}=org.a11y.atspi.DeviceEventController.GetDeviceEventListeners@{A11Y_DEC_PATH}",
            f"--call={r}=org.a11y.atspi.DeviceEventController.NotifyListenersSync@{A11Y_DEC_PATH}",
            f"--call={r}=org.a11y.atspi.DeviceEventController.NotifyListenersAsync@{A11Y_DEC_PATH}",
            f"--broadcast={r}=org.a11y.atspi.Registry.EventListenerRegistered@{A11Y_REG_PATH}",      # so the program emits only what a reader asked for
            f"--broadcast={r}=org.a11y.atspi.Registry.EventListenerDeregistered@{A11Y_REG_PATH}"]


def a11y_bus_address():
    """Where your accessibility bus is: $AT_SPI_BUS_ADDRESS if it is set, else what org.a11y.Bus says (asking also starts the bus, which a
    session only starts when something needs it), else the socket in your runtime folder. None when there is none."""
    addr = os.environ.get("AT_SPI_BUS_ADDRESS", "")
    if addr.startswith("unix:"): return addr
    ask = (("gdbus", ["gdbus", "call", "--session", "--dest", "org.a11y.Bus", "--object-path", "/org/a11y/bus", "--method", "org.a11y.Bus.GetAddress"]),
           ("busctl", ["busctl", "--user", "call", "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus", "GetAddress"]))
    for tool, cmd in ask:
        if not shutil.which(tool): continue
        try: r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError): continue
        m = re.search(r"unix:[^'\"\s)]+", r.stdout) if r.returncode == 0 else None
        if m: return m.group(0)
    socks = sorted(glob.glob(f"{runtime_dir()}/at-spi/bus_*"))
    return f"unix:path={socks[0]}" if socks else None


def start_filter_proxy(px, addr, sock, rules, what, where):
    """Run xdg-dbus-proxy PX on the bus at ADDR with RULES, listening on SOCK. Returns (process, pipe) or None (a warning says why)."""
    os.makedirs(os.path.dirname(sock), mode=0o700, exist_ok=True)
    r, w = os.pipe()
    try:
        proc = subprocess.Popen([px, f"--fd={w}", addr, sock, "--filter"] + rules, pass_fds=[w],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        os.close(r); os.close(w)
        stop_proxy(None, sock)
        warn(f"could not start xdg-dbus-proxy ({e}); running without {what}")
        return None
    os.close(w)
    ok = False
    try: ok = bool(select.select([r], [], [], 3)[0]) and bool(os.read(r, 1))
    except OSError: pass
    if ok: return proc, r
    stop_proxy((proc, r), sock)
    warn(f"could not start xdg-dbus-proxy on {where}; running without {what}")
    return None


def start_a11y_proxy(sock):
    """Start xdg-dbus-proxy on your accessibility bus with the a11y rules, listening on SOCK. Returns (process, pipe) or None (a warning says why)."""
    px = shutil.which("xdg-dbus-proxy")
    if not px:
        warn(f"xdg-dbus-proxy missing, so a11y is off: {install_hint('xdg-dbus-proxy')}")
        return None
    addr = a11y_bus_address()
    if not addr:
        warn("a11y=1, but your accessibility bus was not found (is at-spi2-core installed and a desktop session running?); running without it")
        return None
    return start_filter_proxy(px, addr, sock, a11y_rules(), "a11y", "the accessibility bus")


# ---------------------------------------------------------------- system bus (bluetooth, battery, avahi)
# Services that run for the whole computer: each switch opens one fixed name, and there is no free-form list on purpose.
SYSTEM_BUS_SOCKET = "/run/dbus/system_bus_socket"
SYSTEM_BUS_NAMES = {"bluetooth": "org.bluez", "battery": "org.freedesktop.UPower", "avahi": "org.freedesktop.Avahi"}


def system_bus_address():
    """$DBUS_SYSTEM_BUS_ADDRESS if it is a unix address, else the standard socket if it exists, else None."""
    addr = os.environ.get("DBUS_SYSTEM_BUS_ADDRESS", "")
    if addr.startswith("unix:"): return addr
    return f"unix:path={SYSTEM_BUS_SOCKET}" if os.path.exists(SYSTEM_BUS_SOCKET) else None


def system_bus_rules(cfg):
    return [f"--talk={n}" for k, n in SYSTEM_BUS_NAMES.items() if cfg.get(k)]


def start_system_proxy(sock, cfg):
    """Start xdg-dbus-proxy on the system bus with one --talk for each switch that is on, listening on SOCK. Returns (process, pipe) or None."""
    px = shutil.which("xdg-dbus-proxy")
    if not px:
        warn(f"xdg-dbus-proxy missing, so Bluetooth, battery and Avahi are off: {install_hint('xdg-dbus-proxy')}")
        return None
    addr = system_bus_address()
    if not addr:
        warn("a system bus switch is on, but the system bus was not found; running without it")
        return None
    return start_filter_proxy(px, addr, sock, system_bus_rules(cfg), "the system bus switches", "the system bus")


PROXY_ROOT_SKIP = ("proc", "dev", "sys", "home", "root", "mnt", "media", "srv", "boot", "lost+found")


def top_binds(skip=()):
    """One read-only bind for each top-level folder of this computer (links stay links), for the proxy's small root.
    The new root is then a filesystem a file can be added to, such as /.flatpak-info: bwrap can't make a file on a read-only /."""
    a = []
    try: top = sorted(os.listdir("/"))
    except OSError: top = []
    for e in top:
        p = "/" + e
        if e in skip: continue
        if os.path.islink(p): a += ["--symlink", os.readlink(p), p]
        elif os.path.isdir(p): a += ["--ro-bind", p, p]
    return a


def app_info_text(app, instance=0):
    """The .flatpak-info the portal reads from the proxy. It wants an [Instance] group too, or it refuses every call."""
    return f"[Application]\nname={app}\n\n[Instance]\ninstance-id={instance}\n"


def proxy_sandbox(info, rt):
    """bwrap arguments for a small root to run xdg-dbus-proxy in: the system read-only, your runtime folder read-write (the bus is there,
    and the proxy makes its own socket there), your home and other private folders not at all, and the program's .flatpak-info at
    /.flatpak-info. xdg-desktop-portal reads that file from the process that talks to it, which is the proxy, so it knows the program as an
    app of its own and the file chooser hands out files through the document portal, not as real paths the sandbox can't see."""
    a = ["bwrap", "--die-with-parent", "--new-session", "--clearenv", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try",
         "--proc", "/proc", "--dev", "/dev"]
    return a + top_binds(PROXY_ROOT_SKIP) + ["--bind", rt, rt, "--ro-bind", info, "/.flatpak-info"]


def write_app_info(path, app):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f: f.write(app_info_text(app, os.getpid()))


def start_proxy(sock, cfg=None, app=None):
    """Start xdg-dbus-proxy with the portal and tray rules. Returns (process, pipe) or None (a warning says why).
    With APP (an application id) the proxy runs in a small sandbox that tells the portals which app it is; if that fails it runs plainly."""
    px = shutil.which("xdg-dbus-proxy")
    if not px:
        warn(f"xdg-dbus-proxy missing, so portals and the tray are off: {install_hint('xdg-dbus-proxy')}")
        return None
    addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS") or f"unix:path={runtime_dir()}/bus"
    os.makedirs(os.path.dirname(sock), mode=0o700, exist_ok=True)
    info = sock + ".info"
    for wrapped in ((True, False) if app and shutil.which("bwrap") else (False,)):
        cmd = [px, "--fd=%d", addr, sock, "--filter"] + bus_rules(cfg)
        if wrapped:
            try: write_app_info(info, app)
            except OSError: continue
        r, w = os.pipe()
        cmd[1] = f"--fd={w}"
        if wrapped: cmd = proxy_sandbox(info, runtime_dir()) + cmd
        try:
            proc = subprocess.Popen(cmd, pass_fds=[w], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as e:
            os.close(r); os.close(w)
            stop_proxy(None, sock)
            if wrapped: continue
            warn(f"could not start xdg-dbus-proxy ({e}); running without portals or tray")
            return None
        os.close(w)
        ok = False
        try: ok = bool(select.select([r], [], [], 3)[0]) and bool(os.read(r, 1))
        except OSError: pass
        if ok: return proc, r
        stop_proxy((proc, r), sock)
        if wrapped: warn("the portal proxy could not start as an app of its own; the file chooser may give paths the program can't see")
    stop_proxy(None, sock)
    warn("could not start xdg-dbus-proxy; running without portals or tray")
    return None


def stop_proxy(px, sock):
    if px:
        try: os.close(px[1])
        except OSError: pass
        try:
            px[0].terminate()
            try: px[0].wait(2)
            except subprocess.TimeoutExpired: px[0].kill(); px[0].wait(2)       # a stuck proxy must not outlive us
        except (OSError, subprocess.SubprocessError): pass
    for p in (sock, sock + ".info"):
        try: os.unlink(p)
        except OSError: pass
