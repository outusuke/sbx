#| 35_flathub: the opt-in lookup of a program's D-Bus names from its Flathub build (Troubleshooting page).
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

FLATHUB_ID_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+")
FLATHUB_MAX = 200_000
FLATHUB_ENTRIES = 100
FLATHUB_INSTALLATIONS = ("--system", "--user")


class FlathubError(Exception):
    """The message is shown to the person as it is."""


def flatpak_call(args, timeout):
    """(exit code, stdout, stderr) of flatpak ARGS. Fixed argv, no shell, no stdin so it can never wait for an answer."""
    try:
        r = subprocess.run(["flatpak"] + args, capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise FlathubError("Flatpak is not installed, so Flathub can't be asked.")
    except subprocess.TimeoutExpired:
        raise FlathubError("Flathub did not answer in time. Check the network and try again.")
    except OSError as e:
        raise FlathubError(f"Couldn't run flatpak: {e.strerror or e}")
    return r.returncode, r.stdout, r.stderr


def flatpak_message(err):
    lines = [l.strip() for l in err.split("\n") if l.strip()]
    return re.sub(r"^error:\s*", "", lines[-1] if lines else "no message")[:200]


def flathub_cache_dir():
    return (os.environ.get("XDG_CACHE_HOME") or HOME + "/.cache") + "/sbx/flathub"


def flathub_names(scope):
    """The names a program goes by, lowercase: its own and the file it runs."""
    rec = read_origin(scope)
    return sorted({scope.lower()} | ({os.path.basename(rec[0]).lower()} if rec else set()))


def flathub_words(names):
    """NAMES and the words in them: google-chrome-stable gives google, chrome and stable."""
    return set(names) | {w for n in names for w in re.split(r"[-_.]", n) if len(w) >= 3}


def flathub_matches(ids, names):
    """The app IDs whose last part is one of the words of NAMES, each once."""
    words, out = flathub_words(names), []
    for i in (s.strip() for s in ids):
        if FLATHUB_ID_RE.fullmatch(i) and i.rsplit(".", 1)[1].lower() in words and i not in out: out.append(i)
    return out


def flathub_candidates(names):
    """Matching app IDs from the cached app lists (system, then user), then from saved copies. Raises FlathubError when there are none."""
    found, problem = [], None
    try:
        for cached in (True, False):
            ok = False
            for inst in FLATHUB_INSTALLATIONS:
                code, out, err = flatpak_call(["remote-ls", inst] + (["--cached"] if cached else []) + ["--app", "--columns=application", "flathub"], 30)
                if code != 0: continue
                ok = True
                found += [i for i in flathub_matches(out.split("\n"), names) if i not in found]
            if ok: break                                       # the network is tried only when no installation had a cached list
        else:
            problem = FlathubError(f"Couldn't read the list of Flathub apps: {flatpak_message(err)}")
    except FlathubError as e:
        problem = e
    try: saved = os.listdir(flathub_cache_dir())
    except OSError: saved = []
    found += [i for i in flathub_matches(saved, names) if i not in found]
    if not found:
        raise problem or FlathubError(f"No app called {names[0]} was found on Flathub.")
    return found


def flathub_section(text, section):
    """[(key, value)] of the lines of [SECTION] in a flatpak metadata text, in order."""
    out, inside = [], False
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("["): inside = line == f"[{section}]"
        elif inside and "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out.append((k.strip(), v.strip()))
    return out


def flathub_metadata(app_id):
    """(metadata text, whether it is the saved copy): from Flathub when it answers, else the copy kept from an earlier lookup."""
    problem = None
    try:
        for inst in FLATHUB_INSTALLATIONS:
            code, out, err = flatpak_call(["remote-info", inst, "--show-metadata", "flathub", app_id], 60)
            if code == 0 and out.strip(): return out[:FLATHUB_MAX], False
            problem = FlathubError(f"Couldn't get the permissions from Flathub: {flatpak_message(err)}")
    except FlathubError as e:
        problem = e
    try:
        with open(f"{flathub_cache_dir()}/{app_id}", errors="replace") as f: return f.read(FLATHUB_MAX), True
    except OSError:
        raise problem


def flathub_save(app_id, text):
    try:
        os.makedirs(flathub_cache_dir(), exist_ok=True)
        with open(f"{flathub_cache_dir()}/{app_id}.tmp", "w") as f: f.write(text)
        os.replace(f"{flathub_cache_dir()}/{app_id}.tmp", f"{flathub_cache_dir()}/{app_id}")
    except OSError:
        pass                                                   # the copy only helps offline


FLATHUB_COVERED = ("org.mpris.MediaPlayer2", "org.a11y.Bus", "org.freedesktop.portal", "org.freedesktop.Notifications")      # sbx has a switch for these
FLATHUB_DENY = ("org.freedesktop.Flatpak", "org.freedesktop.secrets", "org.freedesktop.systemd1", "org.freedesktop.PolicyKit1",
                "org.freedesktop.impl.portal", "org.gnome.keyring", "org.gnome.Shell", "org.kde.kwalletd5", "org.kde.kwalletd6", "org.kde.JobViewServer")      # would weaken the sandbox


def flathub_listed(name, prefixes):
    return any(name == p or name.startswith(p + ".") for p in prefixes)


def flathub_policy(text):
    """[(own or talk, name)] from the [Session Bus Policy] of a metadata text, and nothing else in it. The text is untrusted."""
    entries = {}
    for k, v in flathub_section(text[:FLATHUB_MAX], "Session Bus Policy")[:FLATHUB_ENTRIES * 2]:
        offered = (v in ("own", "talk") and len(k) <= 255 and not talk_problem(k) and not flathub_listed(k, FLATHUB_COVERED)
                   and not flathub_listed(k, FLATHUB_DENY) and not (v == "talk" and k.endswith(".*")))
        if offered: entries[k] = v
        else: entries.pop(k, None)                             # a later line that takes the access away wins
    return [(v, k) for k, v in entries.items()][:FLATHUB_ENTRIES]


def flathub_outcome(scope, app_id=None):
    """What a lookup found: {"choose": [IDs]} when several apps match, else {"id", "entries": [(key, name)], "saved"}; {"error": text} when it can't."""
    try:
        names = flathub_names(scope)
        if app_id is None:
            ids = flathub_candidates(names)
            if len(ids) > 1: return {"choose": ids}
            app_id = ids[0]
        if not flathub_matches([app_id], names): raise FlathubError("That is not an app of this program.")
        text, saved = flathub_metadata(app_id)
        command = dict(flathub_section(text, "Application")).get("command", "")
        if os.path.basename(command.split()[0] if command.split() else "").lower() not in flathub_words(names):
            raise FlathubError(f"{app_id} starts {command or 'no program'}, not {names[0]}, so it is probably a different program.")
        if not saved: flathub_save(app_id, text)
        return {"id": app_id, "entries": flathub_policy(text), "saved": saved}
    except FlathubError as e:
        return {"error": str(e)}


def flathub_rows(scope, entries):
    """[(list key, name, title, why)] for the entries not already in the program's settings and not in the hand-written suggestions."""
    rec = read_origin(scope)
    mine = {v for n in {scope, os.path.basename(rec[0]) if rec else scope} for _, v, _, _ in PROGRAM_SUGGESTIONS.get(n, [])}
    have = effective_lists(scope)
    out = []
    for key, name in entries:
        if name in mine or name in have.get(key, []) or (key == "talk" and name in have.get("own", [])): continue
        if key == "own": out.append((key, name, f"Own {name}", "Lets the program register this name. Low risk."))
        else: out.append((key, name, f"Talk to {name}", "Warning: this gives the program full access to this service. Add it only if something stops working without it."))
    return out


def flathub_view(scope, result):
    """The rows to show for a flathub_outcome: ("note", title, text), ("pick", app ID, text) or ("add", list key, name, title, text)."""
    if "error" in result: return [("note", "Couldn't look it up", result["error"])]
    if "choose" in result:
        return [("note", "Several Flathub apps match", "Pick the one that is this program.")] + [("pick", i, "Use this one") for i in result["choose"]]
    where = f"{result['id']}{' (saved copy)' if result['saved'] else ''}"
    rows = flathub_rows(scope, result["entries"])
    if not rows: return [("note", "Nothing to add", f"The Flatpak build {where} asks for no D-Bus names that are not set already or covered by a switch.")]
    return [("note", f"From the Flatpak build {where}", "A native build may use different names. Nothing changes until you press Add.")] + [("add",) + r for r in rows]
