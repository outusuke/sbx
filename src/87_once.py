#| 87_once: run an AppImage once from the file manager's "Run in sbx": unpack to a temporary folder, run, delete the folder.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

# ---------------------------------------------------------------- run once
def run_appimage_once(f, args=()):
    """sbx open FILE.AppImage: nothing is installed. The unpacked folder lives in ~/.cache/sbx and goes away when the program ends."""
    if os.environ.get("SBX_ACTIVE"): die("not from inside a sandbox")
    if os.geteuid() == 0: die("refusing to run as root")
    f = os.path.abspath(f)
    name = guess_name(f)
    if not name or clean(name) != name: die(f"'{os.path.basename(f)}' can't be turned into a program name; rename the file")
    base = f"{os.environ.get('XDG_CACHE_HOME') or HOME + '/.cache'}/sbx"
    os.makedirs(base, mode=0o700, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="once.", dir=base)
    try:
        progress(f"unpacking {os.path.basename(f)}...", final=not sys.stderr.isatty())
        unpack_appimage(f, tmp)
        root = f"{tmp}/root"
        if not os.path.lexists(f"{root}/AppRun"): die("this AppImage has no AppRun, so there is nothing to start")
        bad = link_escapes(root)
        if bad: die(f"the AppImage holds a link that points outside its folder ({os.path.relpath(bad, root)}); not running it")
        cmd_open([f"{root}/AppRun"], name=name, extra=(f"--name={name}", f"--read-only={root}", f"--setenv=APPDIR={root}"), args=args)
    finally:
        for d, dirs, files in os.walk(tmp):
            try: os.chmod(d, 0o700)
            except OSError: pass
        shutil.rmtree(tmp, ignore_errors=True)
