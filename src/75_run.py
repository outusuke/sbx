#| 75_run: Starting bwrap, signal handling, cleanup of what build() created.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

# ---------------------------------------------------------------- running it


def sweep_stale():
    """Remove helper files that a killed sbx left behind in $XDG_RUNTIME_DIR/sbx (named PID.bus, PID.a11y, PID.system, PID.xauth, PID.wl, PID.gsettings, PID.boot_id, PID.hostname, PID.hosts, PID.passwd, PID.resolv.conf, PID.seccomp, PID.status)."""
    d = f"{runtime_dir()}/sbx"
    try: names = os.listdir(d)
    except OSError: return
    for n in names:
        m = re.fullmatch(r"(\d+)\.(bus|a11y|system|xauth|wl|gsettings|boot_id|hostname|hosts|passwd|resolv\.conf|seccomp|status)", n)
        if not m: continue
        try: os.kill(int(m.group(1)), 0); continue          # still running
        except ProcessLookupError: pass
        except OSError: continue
        try: os.unlink(f"{d}/{n}")
        except OSError: pass


def sweep_orphans():
    """Kill the sandboxes of sbx processes that were killed outright: without --die-with-parent nothing else ends them."""
    try: entries = [f for f in os.listdir(RUNNING) if f.isdigit()]
    except OSError: return
    for e in entries:
        try:
            with open(f"{RUNNING}/{e}") as f: lines = [x.strip() for x in f.read().split("\n")] + [""] * 6
        except OSError: continue
        if not lines[1] or lines[1] == proc_start(e): continue          # that sbx is still there
        tree = [(int(p), s) for p, s in ((lines[2], lines[3]), (lines[4], lines[5])) if p.isdigit() and s]
        for pid, _ in tree[:]: tree += descendants(pid)
        signal_tree(tree, signal.SIGKILL)


def teardown(st):
    stop_proxy(st["proxy"], st["bus"])
    if st.get("a11y_bus"): stop_proxy(st.get("a11y"), st["a11y_bus"])
    if st.get("system_bus"): stop_proxy(st.get("system"), st["system_bus"])
    if st["wl"]: st["wl"].close()
    for f in st["files"]:
        try: os.unlink(f)
        except OSError: pass
    for p in reversed(st["cleanup"]):           # mountpoints bwrap made in the private home, if still empty
        try:
            if os.path.isdir(p) and not os.path.islink(p): os.rmdir(p)
            elif os.path.isfile(p) and os.path.getsize(p) == 0: os.unlink(p)
        except OSError:
            pass
    drop_empty_shares(st.get("share_lock"), st.get("shares", []))


def give_exec_bit(path):
    """For a dynamically linked ELF file without the execute bit: set the bit for this run and return the old mode.
    Returns False if it can't be set (the caller then uses the loader), None if there is nothing to do. Running through the
    loader instead would make /proc/self/exe the loader, which breaks programs that read their own file (.NET single-file apps)."""
    if not os.path.isfile(path) or os.access(path, os.X_OK) or not elf_interpreter(path): return None
    try:
        mode = os.stat(path).st_mode
        os.chmod(path, mode | 0o100)
        return mode
    except OSError:
        return False


def undo_exec_bit(prog, mode):
    if mode is not None:
        try: os.chmod(os.path.abspath(prog), mode)
        except OSError: pass


def tee_stderr(fd, name, x11_seen=None, out=None):
    """Copy a program's stderr to our own stderr and to the log, minus control characters, at most LOG_RUN_MAX bytes per run.
    Chunks, not lines, so a prompt without a newline shows at once."""
    if out is None: out = sys.stderr
    lf = open_log()
    n, pend = 0, ""                               # pend: the unfinished line, kept short so a flood without newlines can't fill memory
    dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
    try:
        while True:
            data = os.read(fd, 4096)
            text = CTRL.sub("", dec.decode(data, final=not data))
            try: out.write(text); out.flush()
            except (OSError, ValueError): pass
            lines = (pend + text).split("\n"); pend = lines.pop()
            lines = [x + "\n" for x in lines]
            while len(pend) > LOG_LINE_MAX: lines.append(pend[:LOG_LINE_MAX] + "\n"); pend = pend[LOG_LINE_MAX:]
            if not data and pend: lines.append(pend + "\n"); pend = ""
            for line in lines:
                if x11_seen is not None and NEEDS_X11.search(line): x11_seen[0] = True
                if lf and n < LOG_RUN_MAX:
                    n += len(line)
                    log_write(lf, f"[{name}] {line}" + (f"[{name}] (more output not logged)\n" if n >= LOG_RUN_MAX else ""))
            if not data: break
    except Exception:
        pass
    finally:
        if lf: lf.close()


def run(prog, args, opts):
    host = not os.environ.get("SBX_ACTIVE") and os.geteuid() != 0
    p = os.path.abspath(prog)
    if host and p.startswith(APPS + "/"): keep_portable_home(p[len(APPS) + 1:].split("/")[0])     # for older installs
    name = compressed_name(prog) if host else None
    held = mount_image(name) if name else None
    try: run_program(prog, args, opts)
    finally:
        if held: release_image(name, held)


def run_program(prog, args, opts):
    if os.geteuid() == 0: die("refusing to run as root")
    if os.environ.get("SBX_ACTIVE"): die("already inside an sbx sandbox")
    LOG_NAME[0] = clean(opts.get("name") or os.path.basename(prog))      # same name build() will use; from here on warnings and errors are logged too
    if not shutil.which("bwrap"): die(f"bubblewrap missing: {install_hint('bubblewrap')}")
    if platform.machine() not in ARCHES: die(f"no system-call filter for {platform.machine()}; not starting without it")
    sweep_stale(); sweep_orphans()
    os.makedirs(HOMES, mode=0o700, exist_ok=True)
    restore = None
    if not opts.get("loader") and "/" in prog:
        restore = give_exec_bit(os.path.abspath(prog))      # a dynamically linked ELF file without the execute bit
        if restore is False:                                # can't change it: go through the loader instead
            opts, restore = {**opts, "loader": elf_interpreter(os.path.abspath(prog))}, None
    try:
        name, cmd, st = build(prog, args, True, opts)
    except BaseException:
        undo_exec_bit(prog, restore); raise
    if st["prefix"] and not shutil.which("systemd-run"):
        teardown(st); undo_exec_bit(prog, restore); die(f"memory/tasks/cpu/io limits need systemd-run: {install_hint('systemd')}")
    os.makedirs(f"{HOMES}/{name}", mode=0o700, exist_ok=True)
    cfg, _ = effective(name, opts)
    off = unenforced_limits(cfg)
    if off: warn(f"not limiting {', '.join(off)}: systemd gives your user session no {', '.join(LIMIT_CONTROLLER[k] for k in off)} controller (sbx doctor shows the fix)")
    log("START allow=[" + ",".join(k for k in SCALARS if cfg[k]) + "]", name)
    try: mark_running(name)
    except OSError: pass                          # only `sbx stop`, `sbx list` and the running-check of `sbx clean` need it
    start, stopped, child, tree = time.time(), [False], [None], []
    x11_seen, init = [False], []                  # init: (pid, start) of the sandbox's init once known
    piped = not sys.stderr.isatty()               # started from the app menu or a file manager: no terminal, so the log keeps stderr
    jout = piped and on_journal(1)                # stdout goes only to the journal there, so log it and check it for hints too
    try:
        def stop(*_):                                  # first signal: ask politely, kill after STOP_GRACE s; a second one kills at once
            again, stopped[0] = stopped[0], True
            if not child[0]: return
            tree[:] = descendants(child[0].pid) + ([init[0]] + descendants(init[0][0]) if init else []) or tree           # pasta dies on SIGTERM but leaves bwrap and the program running
            if again: child[0].kill(); signal_tree(tree, signal.SIGKILL)
            else:
                child[0].terminate(); signal_tree(tree, signal.SIGTERM)
                t = threading.Timer(STOP_GRACE, lambda: child[0].kill()); t.daemon = True; t.start()
        for sg in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP): signal.signal(sg, stop)      # before the child exists, so no signal is missed
        p = child[0] = subprocess.Popen(st["prefix"] + st["wrap"] + cmd, pass_fds=st["fds"], stdout=subprocess.PIPE if jout else None, stderr=subprocess.PIPE if piped else None)
        mark_child(p.pid)
        def note_init():
            r = None if init or not st.get("status") else sandbox_init(st["status"])
            if r: init.append(r); mark_child(r[0])
        end = time.time() + 2
        while st.get("status") and not init and p.poll() is None and time.time() < end: note_init(); time.sleep(0.005)
        if stopped[0]: p.terminate()                  # a signal that came while it was starting
        ts = [threading.Thread(target=tee_stderr, args=a, daemon=True) for a in
              ([(p.stderr.fileno(), name, x11_seen)] if piped else []) + ([(p.stdout.fileno(), name, x11_seen, sys.stdout)] if jout else [])]
        for t in ts: t.start()
        rc = p.wait()
        note_init()
        how = end_leftovers(init[0], STOP_GRACE if stopped[0] else linger_seconds(cfg["linger"]), stopped) if init else ""
        if how: log(f"LEFTOVER still running after {STOP_GRACE if stopped[0] or linger_seconds(cfg['linger']) is None else linger_seconds(cfg['linger'])}s: ended with {'SIGTERM' if how == 'term' else 'SIGKILL'}", name)
        if stopped[0]: finish_tree(tree, STOP_GRACE)
        for t in ts: t.join(2)
    finally:
        unmark_running(); teardown(st); undo_exec_bit(prog, restore)
    code, sig = exit_code(rc), crash_signal(rc)
    log(f"EXIT code={code}" + (f" ({sig})" if sig else ""), name)
    exe = prog if "/" in prog else shutil.which(prog)
    hint = HINT_32BIT if rc != 0 and not stopped[0] and not cfg["allow_32bit"] and platform.machine() in COMPAT32 and exe and is_i386_elf(exe) else ""
    if not hint and rc != 0 and not stopped[0] and not cfg["x11"] and x11_seen[0]: hint = HINT_X11
    if hint: warn(hint)
    if not stopped[0] and not os.environ.get("SBX_NO_POPUP"):
        if sig: notify_crash(name, sig, hint)                            # at any time, not only right after starting
        elif rc != 0 and time.time() - start < 10: notify_failure(name, hint)
        elif rc != 0 and piped: notify_ended(name, code, hint)           # no terminal to show the error, so say it
    sys.exit(code)
