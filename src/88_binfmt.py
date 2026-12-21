#| 88_binfmt: `sbx appimage`: the advanced AppImage options. on|off: a system-wide handler that runs every AppImage you start the way "Run in sbx" does; compressed on|off: keep installed AppImages compressed.

BINFMT_NAME = "sbx-appimage"
BINFMT_DIR = "/proc/sys/fs/binfmt_misc"
BINFMT_CONF = f"/etc/binfmt.d/{BINFMT_NAME}.conf"
BINFMT_LINK = f"/usr/local/bin/{BINFMT_NAME}"


def binfmt_rule(interp):
    # type 2 AppImages carry "AI\x02" at offset 8 of the ELF header
    magic, mask = "\\x7fELF\\x00\\x00\\x00\\x00AI\\x02", "\\xff\\xff\\xff\\xff\\x00\\x00\\x00\\x00\\xff\\xff\\xff"
    return f":{BINFMT_NAME}:M::{magic}:{mask}:{interp}:"


def other_appimage_handlers():
    out = []
    try: names = sorted(os.listdir(BINFMT_DIR))
    except OSError: return out
    for n in names:
        if n in ("register", "status", BINFMT_NAME): continue
        try:
            with open(f"{BINFMT_DIR}/{n}") as f: text = f.read()
        except OSError: continue
        if "appimage" in n.lower() or re.search(r"^magic .*414902", text, re.M): out.append(n)
    return out


def appimage_on():
    try:
        with open(f"{BINFMT_DIR}/{BINFMT_NAME}") as f: return f.read().startswith("enabled")
    except OSError:
        return False


def root_owned_sbx():
    for d in ("/usr/local/bin", "/usr/bin"):
        try: st = os.stat(d + "/sbx")
        except OSError: continue
        if st.st_uid == 0 and not st.st_mode & 0o022: return os.path.realpath(d + "/sbx")
    return None


def appimage_root(on):
    me = os.path.realpath(sys.argv[0])
    if os.geteuid() != 0 or root_owned_sbx() != me: die("sbx appimage --root is run by sbx appimage on|off, through pkexec, from a root-owned install")
    entry = f"{BINFMT_DIR}/{BINFMT_NAME}"
    try:
        if os.path.exists(entry):
            with open(entry, "w") as f: f.write("-1")
        if on:
            if not os.path.exists(f"{BINFMT_DIR}/register"): subprocess.run(["mount", "-t", "binfmt_misc", "none", BINFMT_DIR], check=True)
            os.makedirs(os.path.dirname(BINFMT_CONF), exist_ok=True)
            os.symlink(me, BINFMT_LINK + ".new"); os.replace(BINFMT_LINK + ".new", BINFMT_LINK)
            with open(BINFMT_CONF, "w") as f: f.write(binfmt_rule(BINFMT_LINK) + "\n")
            with open(f"{BINFMT_DIR}/register", "w") as f: f.write(binfmt_rule(BINFMT_LINK))
        else:
            for p in (BINFMT_CONF, BINFMT_LINK):
                try: os.unlink(p)
                except FileNotFoundError: pass
    except (OSError, subprocess.CalledProcessError) as e:
        die(f"couldn't {'register' if on else 'remove'} the handler: {e}")


def cmd_compressed_default(a):
    if len(a) != 1 or a[0] not in ("on", "off", "status"): die("usage: sbx appimage compressed on|off|status")
    if a[0] == "status": print(f"AppImages you install stay compressed by default: {'yes' if compressed_by_default() else 'no'}"); return
    if a[0] == "off":
        try: os.unlink(COMPRESS_FLAG)
        except FileNotFoundError: pass
        print("AppImages you install are unpacked again again."); return
    if image_tools(): die("compressed installs need: " + ", ".join(image_tools()))
    os.makedirs(CONF, exist_ok=True)
    open(COMPRESS_FLAG, "w").close()
    print("AppImages you install now stay compressed, mounted while they run (--unpacked for one that shouldn't). Experimental: your computer reads the "
          "image outside the sandbox when it mounts it, so only install programs you trust. Undo with: sbx appimage compressed off")


ASK_FLAG = f"{CONF}/appimage-ask"
ASK_SKIP = f"{CONF}/appimage-no-ask"                                   # one empty file per app you said not to ask about again


def ask_by_default():
    return os.path.exists(ASK_FLAG)


def cmd_ask_default(a):
    if len(a) != 1 or a[0] not in ("on", "off", "status", "reset"): die("usage: sbx appimage ask on|off|status|reset")
    skipped = sorted(os.listdir(ASK_SKIP)) if os.path.isdir(ASK_SKIP) else []
    if a[0] == "status":
        print(f"asking before a double-clicked AppImage runs: {'yes' if ask_by_default() else 'no'}")
        if skipped: print(f"not asked again for: {', '.join(skipped)}")
        return
    if a[0] == "reset":
        for n in skipped: os.unlink(f"{ASK_SKIP}/{n}")
        print("asking again for every app"); return
    if a[0] == "off":
        try: os.unlink(ASK_FLAG)
        except FileNotFoundError: pass
        print("double-clicked AppImages run once without asking."); return
    if not appimage_on(): die("this needs the handler first: sbx appimage on")
    os.makedirs(CONF, exist_ok=True)
    open(ASK_FLAG, "w").close()
    print("A double-clicked AppImage now asks: Install or Run once. Terminal starts never ask. Undo with: sbx appimage ask off")


def cmd_appimage(a):
    if a[:1] == ["compressed"]: return cmd_compressed_default(a[1:])
    if a[:1] == ["ask"]: return cmd_ask_default(a[1:])
    yes = "--yes" in a
    force = "--force" in a
    a = [x for x in a if x not in ("--yes", "--force")]
    if len(a) == 2 and a[0] == "--root" and a[1] in ("on", "off"): return appimage_root(a[1] == "on")
    if len(a) != 1 or a[0] not in ("on", "off", "status"): die("usage: sbx appimage on|off|status [--yes] [--force]")
    if os.environ.get("SBX_ACTIVE"): die("not from inside a sandbox")
    on, others = appimage_on(), other_appimage_handlers()
    if a[0] == "status":
        print(f"AppImages start in sbx: {'yes' if on else 'no'}")
        if others: print(f"other AppImage handlers: {', '.join(others)}")
        return
    sbx = root_owned_sbx()
    if not sbx: die("a root-owned sbx is needed. Install it first: sudo install -m755 sbx /usr/local/bin/")
    if not shutil.which("pkexec"): die(f"pkexec not found. As root, run: {sbx} appimage --root {a[0]}")
    if a[0] == "off":
        if not on and not os.path.exists(BINFMT_CONF): print("already off"); return
        if subprocess.run(["pkexec", sbx, "appimage", "--root", "off"]).returncode: sys.exit(1)
        print("AppImages start by themselves again."); return
    if on: print("already on"); return
    missing = [t for t in ("unsquashfs", "bwrap") if not shutil.which(t)]
    if missing: die(f"{' and '.join(missing)} missing: {install_hint('squashfs-tools' if missing[0] == 'unsquashfs' else 'bubblewrap')}")
    if others and not force: die(f"another AppImage handler is registered ({', '.join(others)}); two would race. Turn it off, or --force to register ours too")
    q = ("Start every AppImage in sbx, for everyone on this computer?\n"
         "This adds a system-wide handler (binfmt_misc) and asks for your administrator password. Each AppImage is unpacked to a temporary "
         "folder and deleted when it ends (like \"Run in sbx\"); sbx install keeps one. Undo with: sbx appimage off")
    if not yes:
        if sys.stdin.isatty() and sys.stderr.isatty(): ok = input(q + " [y/N] ").strip().lower() in ("y", "yes")
        else: ok = ask_without_terminal(q, "Start AppImages in sbx?", "Turn on")
        if not ok: print("nothing changed"); return
    if subprocess.run(["pkexec", sbx, "appimage", "--root", "on"]).returncode: sys.exit(1)
    print("AppImages you run now start in sbx. Undo with: sbx appimage off")


def has_terminal():
    return sys.stdin.isatty() or sys.stderr.isatty()


def should_ask(a, name):
    """Only a double-click on an AppImage you haven't installed: a desktop and no terminal, no arguments, not from inside sbx."""
    return bool(ask_by_default() and len(a) == 1 and name and clean(name) == name and not os.environ.get("SBX_ACTIVE") and not has_terminal()
                and (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"))
                and not os.path.isdir(f"{APPS}/{name}") and not os.path.exists(f"{ASK_SKIP}/{name}"))


def ask_in_window(name):
    """The question in sbx-gui's own window: 'install', 'once', 'always', 'cancel', or None when it can't be shown. Only a root-owned
    sbx-gui is started, as for the app-menu entry, so nothing you can write to runs here."""
    for d in ("/usr/local/bin", "/usr/bin"):
        path = d + "/sbx-gui"
        try: st = os.stat(path)
        except OSError: continue
        if st.st_uid != 0 or st.st_mode & 0o022: continue
        try: r = subprocess.run([path, "--ask-appimage", name], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
        except subprocess.TimeoutExpired: return "cancel"
        except OSError: return None
        got = r.stdout.strip()
        return got if r.returncode == 0 and got in ("install", "once", "always", "cancel") else None
    return None


def ask_install_or_once(name):
    """'install', 'once', 'always' (once, and never ask about this app again) or None (cancelled). Without sbx-gui it uses zenity or
    kdialog, and with neither it runs once."""
    got = ask_in_window(name)
    if got: return None if got == "cancel" else got
    q = f"Open {name} in sbx.\nRun once starts it from a temporary copy that is deleted afterwards. Install keeps it in ~/Apps and adds it to your app menu."
    try:
        if shutil.which("zenity"):
            r = subprocess.run(["zenity", "--question", "--no-markup", "--title=" + name, "--width=420", "--text=" + q, "--ok-label=Install", "--cancel-label=Cancel",
                                "--extra-button=Run once", "--extra-button=Run once, don't ask again"], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
            if r.returncode == 0: return "install"
            return {"Run once": "once", "Run once, don't ask again": "always"}.get(r.stdout.strip())
        if shutil.which("kdialog"):
            rc = subprocess.run(["kdialog", "--yesnocancel", q, "--title", name, "--yes-label", "Install", "--no-label", "Run once", "--cancel-label", "Cancel"],
                                stdin=subprocess.DEVNULL, timeout=300).returncode
            return {0: "install", 1: "once"}.get(rc)
    except (OSError, subprocess.TimeoutExpired): return None
    return "once"


def appimage_start(a):
    if not a: die("usage: sbx-appimage FILE [args]")
    if appimage_kind(a[0]) != "2": die(f"{os.path.basename(a[0])} is not a type 2 AppImage")
    f = os.path.abspath(a[0])
    name = guess_name(f)
    if should_ask(a, name):
        choice = ask_install_or_once(name)
        if choice is None: return
        if choice == "install": return install_with_popup([f], f)
        if choice == "always":
            os.makedirs(ASK_SKIP, exist_ok=True)
            open(f"{ASK_SKIP}/{name}", "w").close()
    run_appimage_once(a[0], a[1:])
