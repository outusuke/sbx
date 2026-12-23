#| 67_shared: Per-program shared folders: <your folder>/sbx/NAME mounted over the same folder in the private home.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

# ---------------------------------------------------------------- shared folders
def share_names(text):
    """The folder names in a share_dirs value, in SHARE_DIRS order."""
    want = {x.strip() for x in text.split(",")}
    return [n for n in SHARE_DIRS if n in want]


def share_hosts(names):
    """[(your real folder, its path inside the sandbox)] for NAMES. Left out: a folder that is unset, missing, your home, hidden,
    secret, or inside another one in the list."""
    found = []
    for n in names:
        d = user_dir(SHARE_DIRS[n])
        if d and os.path.isdir(d) and not d[len(HOME) + 1:].startswith(".") and not sensitive_match(d) and d not in found: found.append(d)
    found.sort(key=lambda d: d.count("/"))
    keep = []
    for d in found:
        if not any(d.startswith(k + "/") for k in keep): keep.append(d)
    return keep


def share_move(old, new):
    """Move what is in the folder OLD (the private home's own Downloads, ...) into NEW. Nothing is overwritten and nothing is deleted:
    (moved, left) counts; an entry whose name is taken, or that can't be renamed, stays."""
    moved = left = 0
    try: entries = sorted(os.listdir(old))
    except OSError: return 0, 0
    for e in entries:
        if os.path.lexists(f"{new}/{e}"): left += 1; continue
        try: os.rename(f"{old}/{e}", f"{new}/{e}"); moved += 1
        except OSError: left += 1
    return moved, left


def hold_shares(name):
    """A lock every run of NAME holds, so only the last one out removes its empty folders. None if it can't be taken."""
    try:
        os.makedirs(f"{runtime_dir()}/sbx", mode=0o700, exist_ok=True)
        fd = os.open(f"{runtime_dir()}/sbx/share-{name}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        fcntl.flock(fd, fcntl.LOCK_SH)
    except OSError:
        return None
    return fd


def drop_empty_shares(lock, folders):
    """Remove the empty FOLDERS of a run that ended, then their sbx/ parent if that is empty too."""
    if lock is None: return
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)      # fails while another run of this program is up
        for own in folders:
            for p in (own, os.path.dirname(own)):
                try: os.rmdir(p)                              # refuses anything that isn't empty
                except OSError: break
    except OSError:
        pass
    finally:
        os.close(lock)


def share_mounts(name, text, live):
    """[(folder for this program, path inside the sandbox)] to bind after the private home. live=True also makes the folders (mode
    0700) and moves what the private home already holds there. A folder that isn't safe to use (sbx or sbx/NAME is a link or not
    a plain folder, the private home's own folder is behind a link, it can't be made) is skipped with a warning: it stays in the
    private home."""
    out, moved, left = [], 0, 0
    home = os.path.realpath(f"{HOMES}/{name}")
    for d in share_hosts(share_names(text)):
        rel = d[len(HOME) + 1:]
        base, own = f"{d}/sbx", f"{d}/sbx/{name}"
        bad = next((p for p in (base, own) if os.path.lexists(p) and (os.path.islink(p) or not os.path.isdir(p))), None)
        inside = f"{HOMES}/{name}/{rel}"
        if bad: why = f"{tilde(bad)} is a link or not a plain folder"
        elif os.path.realpath(inside) != f"{home}/{rel}": why = f"{tilde(inside)} is behind a link"
        else: why = None
        if why is None and live:
            for again in (True, True, False):
                try:
                    for p in (base, own):
                        if not os.path.isdir(p): os.mkdir(p, 0o700)
                except FileNotFoundError as e:
                    if again: continue                        # another program closing just removed an empty sbx/
                    why = f"can't make {tilde(own)} ({e.strerror})"
                except OSError as e:
                    why = f"can't make {tilde(own)} ({e.strerror})"
                break
        if why:
            if live: warn(f"share_dirs: {rel} stays in the private home: {why}")
            continue
        if live and os.path.isdir(inside):
            m, k = share_move(inside, own)
            moved, left = moved + m, left + k
        out.append((own, f"{HOME}/{rel}"))
    if live and moved: warn(f"moved {moved} item{'s' if moved != 1 else ''} from the private home's shared folders into <folder>/sbx/{name}" + (f"; {left} left in place (the name is taken there)" if left else ""))
    return out


FOLDER_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def copy_new_file(e, src, dst, st):
    with os.fdopen(os.open(e, FILE_FLAGS, dir_fd=src), "rb") as f:
        try: fd = os.open(e, os.O_WRONLY | os.O_CREAT | os.O_EXCL, st.st_mode & 0o777 | 0o600, dir_fd=dst)
        except FileExistsError:
            old = os.stat(e, dir_fd=dst, follow_symlinks=False)
            if not stat.S_ISREG(old.st_mode) or old.st_size != st.st_size: return False
            with os.fdopen(os.open(e, FILE_FLAGS, dir_fd=dst), "rb") as g:
                while True:
                    one = f.read(1 << 20)
                    if one != g.read(1 << 20): return False
                    if not one: return True
        try:
            with os.fdopen(fd, "wb") as g: shutil.copyfileobj(f, g)
            os.utime(e, ns=(st.st_atime_ns, st.st_mtime_ns), dir_fd=dst)
        except BaseException:
            os.unlink(e, dir_fd=dst); raise              # half a save is worse than none
    return True


def copy_missing(src, dst):
    full = True                                          # False once dst has different data under a name
    for e in os.listdir(src):
        st = os.stat(e, dir_fd=src, follow_symlinks=False)
        if stat.S_ISREG(st.st_mode):
            full &= copy_new_file(e, src, dst, st)
        elif stat.S_ISLNK(st.st_mode):
            to = os.readlink(e, dir_fd=src)
            try: os.symlink(to, e, dir_fd=dst)
            except FileExistsError:
                try: full &= os.readlink(e, dir_fd=dst) == to
                except OSError: full = False
        elif stat.S_ISDIR(st.st_mode):
            try: os.mkdir(e, 0o700, dir_fd=dst)
            except FileExistsError: pass
            try: d = os.open(e, FOLDER_FLAGS, dir_fd=dst)
            except NotADirectoryError: full = False; continue
            try:
                s = os.open(e, FOLDER_FLAGS, dir_fd=src)
                try: full &= copy_missing(s, d)
                finally: os.close(s)
            finally: os.close(d)
    return full


def portable_homes(name):
    dest, out = f"{APPS}/{name}", []
    inner = installed_value(name, "bundle")             # a compressed one has no X.AppImage to go by
    for d, dirs, _files in os.walk(dest):
        if BUNDLE in dirs: dirs.remove(BUNDLE)
        for e in dirs:
            p = f"{d}/{e}"
            if e.lower().endswith(".appimage.home") or (inner and p == f"{dest}/{inner}.home"): out.append(p)
    return out


def move_to_trash(path):
    """Move PATH to the Trash (restorable) with `gio trash`. Raises OSError with the reason when that can't be done."""
    gio = shutil.which("gio")
    if not gio: raise OSError("gio is missing (the glib command-line tools: libglib2.0-bin on Debian and Ubuntu, glib2 elsewhere)")
    top = os.stat(path).st_mode
    if os.path.isdir(path) and not os.path.islink(path): os.chmod(path, top | 0o700)    # moving a folder to another parent needs write access to it
    r = subprocess.run([gio, "trash", path], stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True, errors="replace")
    if r.returncode != 0:
        if os.path.lexists(path) and not os.path.islink(path): os.chmod(path, top & 0o7777)
        raise OSError(r.stderr.strip() or f"gio trash exited with {r.returncode}")


def drop_copied_home(name, src, same):
    """Remove a copied portable home. One holding files that differ from yours goes to the Trash, or stays if that fails."""
    home = tilde(f"{HOMES}/{name}")
    try:
        if same:
            shutil.rmtree(src)
            warn(f"{name}: moved {tilde(src)} into {home}")
        else:
            move_to_trash(src)
            warn(f"{name}: kept your files in {home}; {tilde(src)} had different ones and is in the Trash")
    except OSError as e:
        warn(f"{name}: copied {tilde(src)} into {home}, but couldn't remove it ({e.strerror or e})")


def keep_portable_home(name):
    """Move a bundled AppImage's portable home into NAME's private home, once per install. What is there already wins."""
    dest = f"{APPS}/{name}"
    if not installed_launcher(name) or installed_value(name, "home") or not os.path.isdir(f"{dest}/{BUNDLE}"): return
    with open(f"{INSTALLED}/{name}", "a") as record:
        fcntl.flock(record, fcntl.LOCK_EX)                      # two starts at once must not both copy
        if installed_value(name, "home"): return
        st = os.fstat(record.fileno())
        for src in portable_homes(name):
            if not os.path.realpath(src).startswith(os.path.realpath(dest) + "/"):
                warn(f"{tilde(src)} is a link out of {tilde(dest)}; not copied"); continue
            home, fds = f"{HOMES}/{name}", []
            try:
                os.makedirs(home, mode=0o700, exist_ok=True)
                fds += [os.open(os.path.realpath(src), FOLDER_FLAGS)]
                fds += [os.open(home, FOLDER_FLAGS)]
                same = copy_missing(*fds)
            except OSError as e:
                die(f"couldn't copy {tilde(src)} into {tilde(home)} ({e.strerror or e}); nothing was removed")
            finally:
                for fd in fds: os.close(fd)
            if not os.path.islink(src): drop_copied_home(name, src, same)
        record.write("home=copied\n"); record.flush()
        os.utime(record.fileno(), ns=(st.st_atime_ns, st.st_mtime_ns))     # updates use this date to find what was written since
