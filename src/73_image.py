#| 73_image: compressed installs. The AppImage's squashfs stays one file and is mounted (squashfuse, as you, no root) while a program runs.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

# ---------------------------------------------------------------- compressed installs
COMPRESS_FLAG = f"{CONF}/compressed-installs"


def compressed_by_default():
    return os.path.exists(COMPRESS_FLAG)


def image_tools():
    """What a compressed install needs and this computer lacks, as short phrases."""
    out = []
    if not shutil.which("squashfuse"): out.append(f"squashfuse ({install_hint('squashfuse')})")
    if not (shutil.which("fusermount3") or shutil.which("fusermount")): out.append(f"fusermount3 ({install_hint('fuse3')})")
    if not os.access("/dev/fuse", os.R_OK | os.W_OK): out.append("read and write access to /dev/fuse")
    return out


def is_mounted(path):
    p = os.path.realpath(path)
    try:
        with open("/proc/self/mountinfo") as f: return any(line.split()[4].replace("\\040", " ") == p for line in f)
    except OSError:
        return os.path.ismount(p)


def fuse_unmount(mnt):
    for tool in ("fusermount3", "fusermount"):
        fm = shutil.which(tool)
        if fm:
            for flag in ("-u", "-uz"):                                     # -uz when something still holds it
                if subprocess.run([fm, flag, mnt], stderr=subprocess.DEVNULL).returncode == 0: return True
    return False


def mount_squashfs(img, mnt, offset=0):
    r = subprocess.run(["squashfuse", *(["-o", f"offset={offset}"] if offset else []), img, mnt], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace")
    if r.returncode != 0:
        why = re.sub(r"[\x00-\x1f]", " ", r.stderr).strip()[-300:]
        die(f"squashfuse couldn't mount {tilde(img)}: {why}")


def compressed_name(prog):
    """NAME when PROG is inside ~/Apps/NAME and NAME was installed with --compressed, else None."""
    p = os.path.abspath(prog)
    if not p.startswith(APPS + "/"): return None
    name = p[len(APPS) + 1:].split("/")[0]
    return name if name and not name.startswith(".") and installed_image(name) else None


def mount_image(name):
    """Mount NAME's image on its mount point if it isn't, and keep a shared lock until release_image. Returns the lock file."""
    d, mnt, img = f"{APPS}/.images", image_mount(name), installed_image(name)
    if not img: die(f"the compressed image of {name} is gone; install it again")
    # the program can write to the folder a bundled mount point sits in, so never follow a link there
    if os.path.islink(f"{APPS}/{name}") or os.path.islink(mnt): die(f"{tilde(mnt)} is a link; not mounting there")
    with open(f"{d}/{name}.mount", "a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        if is_mounted(mnt):
            try: os.listdir(mnt)
            except OSError: fuse_unmount(mnt)                                # the squashfuse behind it died
        if not is_mounted(mnt):
            missing = image_tools()
            if missing: die(f"{name} is a compressed install and needs: {', '.join(missing)}")
            os.makedirs(mnt, exist_ok=True)
            mount_squashfs(img, mnt, int(installed_value(name, "offset") or 0))     # older installs stored the bare squashfs
        users = open(f"{d}/{name}.users", "a")
        fcntl.flock(users, fcntl.LOCK_SH)
    return users


def release_image(name, users):
    """Let go of NAME's image; the last program to end unmounts it."""
    try:
        with open(f"{APPS}/.images/{name}.mount", "a") as guard:
            fcntl.flock(guard, fcntl.LOCK_EX)
            users.close()
            with open(f"{APPS}/.images/{name}.users", "a") as u:
                try: fcntl.flock(u, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError: return                                       # another sbx run still uses it
                fuse_unmount(image_mount(name))
    except OSError:
        pass


def drop_image(name):
    """Unmount NAME's image and delete it with its lock files."""
    for mnt in (f"{APPS}/{name}/{BUNDLE}", f"{APPS}/{name}"):
        if not os.path.islink(mnt) and is_mounted(mnt): fuse_unmount(mnt)
    for ext in ("AppImage", "sqfs", "mount", "users"):
        try: os.unlink(f"{APPS}/.images/{name}.{ext}")
        except OSError: pass
    try: os.rmdir(f"{APPS}/.images")
    except OSError: pass
