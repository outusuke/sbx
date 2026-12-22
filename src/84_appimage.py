#| 84_appimage: recognise a type 2 AppImage and unpack it in a sandbox. Used by `sbx install` and by "Run in sbx" on an AppImage.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

# ---------------------------------------------------------------- AppImage
def appimage_kind(path):
    """'2' for a type 2 AppImage, '1' for a type 1 one, else None. Reads 64 bytes."""
    try:
        with open(path, "rb") as f: h = f.read(64)
    except OSError:
        return None
    if len(h) < 64 or h[:4] != b"\x7fELF": return None
    return {b"AI\x02": "2", b"AI\x01": "1"}.get(h[8:11])


def appimage_offset(path):
    """Where the squashfs image starts: right after the section header table of the ELF runtime in front of it."""
    with open(path, "rb") as f:
        h = f.read(64)
        e = "<" if h[5] == 1 else ">"
        if h[4] == 2:
            shoff, = struct.unpack_from(e + "Q", h, 0x28); size, num = struct.unpack_from(e + "HH", h, 0x3A)
        else:
            shoff, = struct.unpack_from(e + "I", h, 0x20); size, num = struct.unpack_from(e + "HH", h, 0x2E)
        off = shoff + size * num
        f.seek(off)
        if f.read(4) not in (b"hsqs", b"sqsh"): die("can't find the squashfs image inside this AppImage")
    return off


def unpack_box(src, into):
    # no network or home; INTO (/tmp/out) is the only place it can write on disk
    if not shutil.which("bwrap"): die(f"bubblewrap is missing: {install_hint('bubblewrap')}")
    return ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
            "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run", "--tmpfs", HOME,
            "--ro-bind", src, "/tmp/in", "--bind", into, "/tmp/out"]


def unpack_appimage(src, into):
    """Unpack the AppImage SRC into INTO/root. unsquashfs runs in a sandbox with no network and no home, so a bad image can't reach anything."""
    unsq = shutil.which("unsquashfs")
    if not unsq: die(f"unsquashfs is missing: {install_hint('squashfs-tools')}")
    off = appimage_offset(src)
    cmd = unpack_box(src, into) + [unsq, "-no-progress", "-no-xattrs", "-o", str(off), "-d", "/tmp/out/root", "/tmp/in"]
    r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace")
    if r.returncode != 0:
        why = re.sub(r"[\x00-\x1f\x7f]", " ", r.stderr[-400:]).strip()        # file names in it come from the image
        die(f"couldn't unpack {os.path.basename(src)}: {why}" + ("; run sbx doctor" if why.startswith("bwrap:") else ""))
    subprocess.run(["chmod", "-R", "u+rwX", f"{into}/root"], check=False)      # a read-only folder in the image would block moving or deleting it
