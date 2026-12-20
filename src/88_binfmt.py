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
        print("AppImages you install are unpacked again (the file manager asks first, where it can)."); return
    if image_tools(): die("compressed installs need: " + ", ".join(image_tools()))
    os.makedirs(CONF, exist_ok=True)
    open(COMPRESS_FLAG, "w").close()
    print("AppImages you install now stay compressed, mounted while they run (--unpacked for one that shouldn't). Experimental: your computer reads the "
          "image outside the sandbox when it mounts it, so only install programs you trust. Undo with: sbx appimage compressed off")


def cmd_appimage(a):
    if a[:1] == ["compressed"]: return cmd_compressed_default(a[1:])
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


def appimage_start(a):
    if not a: die("usage: sbx-appimage FILE [args]")
    if appimage_kind(a[0]) != "2": die(f"{os.path.basename(a[0])} is not a type 2 AppImage")
    run_appimage_once(a[0], a[1:])
