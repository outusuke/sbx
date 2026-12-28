#| 10_tables: Wording for every switch (GROUPS, SWITCHES, SHORT) and the other constants the window starts from. Data only.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

# Wording for each switch: key, title, subtitle, default. The list of switches itself comes from `sbx schema` (see
# load_schema), so a switch added to sbx shows up here at once, under "Other", even before it has wording of its own.
GROUPS = [
    ("What can this program use?", [
        ("net", "Internet", "Network access. Also reaches localhost and your local network.", True),
        ("net_private", "Keep localhost private", "Internet only: the program can't reach services running on this computer (databases, dev servers). Other devices on your local network are still reachable. Needs pasta (passt).", False),
        ("sound", "Audio", "Play sound. Also allows microphone access.", True),
        ("wayland", "Wayland", "Lets graphical programs open a window", True),
        ("wayland_strict", "Wayland only if restricted", "No Wayland at all when the compositor can't limit what the program may do", False),
        ("x11", "X11 compatibility", "Only for programs that won't start otherwise. Weaker isolation: the program can read your clipboard at any time.", False),
        ("printing", "Printing", "Talk to the print service (CUPS)", False),
        ("ssh_agent", "SSH agent", "Use your SSH keys without seeing them. The program can sign in as you.", False)]),
    ("Devices", [
        ("gpu", "Graphics acceleration", "Needed by most programs; turn off only if the program crashes", True),
        ("gpu_render_only", "Graphics: render only", "Give the program only the GPU's render devices, not the ones that can also drive the display. Works for most programs; turn it off if graphics break. Needs Graphics acceleration.", False),
        ("camera", "Camera", "Webcams (/dev/video*)", False),
        ("input", "Game controllers and input devices", "Raw access to /dev/input", False),
        ("alsa", "ALSA sound devices", "/dev/snd, for programs that don't use PipeWire or PulseAudio", False),
        ("rocm", "AMD compute (ROCm)", "/dev/kfd", False),
        ("kvm", "Virtual machines", "/dev/kvm", False),
        ("ntsync", "Wine synchronization", "/dev/ntsync, for faster Wine and Proton", False),
        ("bluetooth", "Bluetooth", "Scan for and talk to Bluetooth devices (Web Bluetooth), through the system bus. Reaches nearby devices even without Internet. Needs xdg-dbus-proxy.", False),
        ("battery", "Battery and power state", "Read battery level and power source (the browser's battery API), through the system bus. Needs xdg-dbus-proxy.", False),
        ("avahi", "Network discovery (Avahi)", "Find printers, Cast devices and other services on your local network by name, through the system bus. Needs xdg-dbus-proxy.", False),
        ("compat", "Pass graphics and toolkit settings", "For programs that draw wrongly or won't start. Copies the graphics and toolkit variables of your session that are set (WGPU_*, MESA_*, SDL_*, QT_QPA_* and similar). Never tokens or other variables.", False)]),
    ("Desktop integration", [
        ("portals", "Desktop portals", "File chooser, dark mode and the portals below (needs xdg-dbus-proxy)", True),
        ("portal_file_chooser", "File chooser portal", "Pick files with the desktop's dialog, which can reach files outside the sandbox. Off: the app's own dialog, if it has one, sees only what the sandbox sees.", True),
        ("portal_notification", "Notifications", "Show desktop notifications.", True),
        ("portal_openuri", "Open links and files", "Let the app ask the desktop to open a link or file in another program.", True),
        ("open_outside", "Open files with your desktop apps", "Opening a file from the program, such as a zip in the browser's downloads, uses your normal apps. Those apps run outside the sandbox, so only open files you trust. Needs portals and Open links and files.", False),
        ("portal_print", "Printing dialog", "Let the app use the desktop's print dialog.", True),
        ("portal_trash", "Move files to trash", "Let the app move files it can reach to the trash.", True),
        ("portal_email", "Compose email", "Let the app open your mail program with a new message.", True),
        ("portal_inhibit", "Keep screen awake", "Let the app stop the screen from sleeping or locking.", True),
        ("portal_network", "Network state", "Let the app ask whether you are online and which proxy to use.", True),
        ("portal_file_transfer", "Drag and drop files", "Let the app receive files you drag in from other programs, through the Documents portal.", True),
        ("portal_screenshot", "Screenshots", "Let the app ask the desktop for a screenshot. The desktop shows its own prompt.", True),
        ("portal_screencast", "Screen sharing", "Let the app ask to share your screen or a window (Discord, Teams, Slack). The desktop shows its own picker.", True),
        ("tray", "Tray icon", "Let the app show an icon in your panel's tray (needs xdg-dbus-proxy)", False),
        ("mpris", "Media keys", "Let the app show up as a media player and answer play, pause and next keys (needs xdg-dbus-proxy)", False),
        ("a11y", "Screen reader support", "Let a screen reader such as Orca read the app (needs xdg-dbus-proxy)", False),
        ("gnome_shell", "GNOME Shell integration", "Let the browser's GNOME Shell connector list and install extensions (the Shell asks you first; needs xdg-dbus-proxy)", False),
        ("gnome_shell_manage", "Manage GNOME Shell extensions", "Also let it enable, disable and uninstall extensions (needs GNOME Shell integration)", False),
        ("kde", "KDE Plasma integration", "Let the browser's Plasma integration show downloads as Plasma jobs, answer KRunner and the media controls, and keep the computer awake while it downloads (needs xdg-dbus-proxy)", False),
        ("theme", "Your fonts and themes", "Read-only access to your installed fonts, icons and GTK settings, so the program looks like your desktop", True),
        ("portal_location", "Location", "Let the app ask the desktop where you are.", True),
        ("portal_shortcuts", "Global shortcuts", "Let the app register keyboard shortcuts that work in any window.", True),
        ("portal_wallpaper", "Wallpaper", "Let the app ask to change your desktop wallpaper.", True),
        ("portal_launcher", "Create launchers", "Let the app ask to add its own entries to your app menu.", False),
        ("portal_remote_desktop", "Remote desktop and input control", "Let the app ask to control your mouse and keyboard. Far-reaching access.", False),
        ("portal_input_capture", "Input capture", "Let the app ask to capture your keyboard and mouse input. Far-reaching access.", False),
        ("portal_clipboard", "Clipboard in remote control", "Also let a remote-control session read and set your clipboard. Normal copy and paste is not affected, and with X11 on the app can read your clipboard anyway.", True),
        ("portal_background", "Run in the background", "Let the app ask to keep running when closed or to start at login. The autostart it registers runs outside the sandbox.", False),
        ("portal_usb", "USB devices", "Let the app ask to use a USB device. The desktop shows its own prompt.", True),
        ("portal_secret", "App secret", "Let the app keep one secret of its own, such as the key that encrypts its saved logins (Chrome and Electron use it). It can't read your keyring or other apps' secrets.", True)]),
    ("Hardening", [
        ("private", "Temporary home", "Everything the program saves in its private home is erased when it closes. Shared folders are not affected.", False),
        ("hostname", "Hide the computer name", "The program sees the name sbx, also in /etc/hostname and /etc/hosts", False),
        ("privacy", "Hide your real name", "The program sees a minimal /etc/passwd: your username, root and nobody", False),
        ("allow_32bit", "Allow 32-bit programs", "Only for programs that are 32-bit. Weakens the network-socket filter for them, so leave it off unless a program needs it.", False),
        ("userns", "Allow the program's own sandbox", "Chromium, Electron and Flatpak programs need this. Off by default for stricter isolation.", False),
        ("mount_api", "Allow nested sandboxes", "For programs that start sandboxes of their own, such as the image loaders of GTK programs. Chrome and Electron don't need it.", False),
        ("folder", "Start in the program's own folder", "For programs that read or create files in the folder they start in. The folder the program file sits in is shared read-write and the program starts there. Put the program in a folder of its own, or a subfolder: your home, Downloads, Desktop, Documents and hidden folders are never shared. On by itself when the folder is named after the program; switch it off here", False),
        ("single_instance", "Open links and files in the window that's already running", "For Chrome, Chromium-based programs and others that hand a link or file to a copy that's already open: opening one goes to that copy instead of starting a second. Gives it a private temp folder shared by this program's sandboxes only; its temp files stay until you log out.", False),
        ("allow_sensitive", "Allow sharing secret folders", "Lets you share ~/.ssh, ~/.gnupg and similar. Only if you really mean it", False)]),
]
SHARE_NAMES = ("Downloads", "Documents", "Pictures", "Music", "Videos")      # the folders share_dirs may list (all of them by default)
SHARE_ALL = ",".join(SHARE_NAMES)
WL_RESTRICTED = False      # can this desktop restrict Wayland programs (wp_security_context_v1)? Learned from `sbx schema`; wayland_strict is on by default only where it can
SBX_VERSION = ""          # learned from `sbx schema`, so it is never a second copy of the number in sbx
PRESET_VALUES = {}        # limits preset -> the memory, cpu and io it sets on this machine; learned from `sbx schema`
CONTROLLERS = None        # the cgroup controllers your systemd user session manages (None: sbx can't tell); learned from `sbx schema`
GROUP_INFO = {"What can this program use?": "Changes apply the next time the program starts. Everything else on your computer stays hidden from it."}      # a line under a group's title
ADVANCED = ("portal_file_chooser", "portal_file_transfer", "portal_notification", "portal_openuri", "open_outside", "portal_print", "portal_trash", "portal_email", "portal_inhibit", "portal_network", "portal_location", "portal_shortcuts", "portal_wallpaper", "portal_launcher", "portal_remote_desktop", "portal_input_capture", "portal_secret", "portal_background", "portal_usb", "portal_clipboard")      # shown in one collapsed row, "More desktop portals"
SWITCHES = {k: (t, s, d) for _, rows in GROUPS for k, t, s, d in rows}
SHORT = {"net": "network", "net_private": "this computer private", "wayland": "Wayland", "wayland_strict": "strict Wayland", "x11": "X11", "gpu": "graphics", "gpu_render_only": "render-only graphics",
         "sound": "sound", "portals": "portals", "private": "private home", "hostname": "hostname", "privacy": "real name hidden", "userns": "user namespaces", "mount_api": "nested sandboxes", "allow_32bit": "32-bit programs",
         "theme": "theme", "camera": "camera", "alsa": "ALSA", "input": "input devices", "kvm": "KVM", "ntsync": "NTSYNC", "rocm": "ROCm", "bluetooth": "Bluetooth", "battery": "battery state", "avahi": "network discovery",
         "printing": "printing", "ssh_agent": "SSH agent", "allow_sensitive": "secret folders", "compat": "compat variables",
         "portal_file_chooser": "file chooser portal", "portal_notification": "notifications", "portal_openuri": "open links", "portal_print": "print dialog", "portal_trash": "trash",
         "portal_email": "email", "portal_inhibit": "keep awake", "portal_network": "network state", "portal_screenshot": "screenshots", "portal_screencast": "screen sharing", "portal_location": "location",
         "tray": "tray icon", "mpris": "media keys", "a11y": "screen reader", "gnome_shell": "GNOME Shell extensions", "gnome_shell_manage": "manage extensions", "kde": "KDE Plasma integration", "portal_shortcuts": "global shortcuts", "portal_wallpaper": "wallpaper", "portal_launcher": "create launchers",
         "folder": "own folder", "open_outside": "desktop apps for files", "portal_remote_desktop": "remote desktop", "portal_input_capture": "input capture", "portal_secret": "secrets", "portal_background": "background", "portal_usb": "USB devices", "portal_clipboard": "shared clipboard", "portal_file_transfer": "drag and drop"}
SENSITIVE = [".ssh", ".gnupg", ".aws"]          # replaced by the real list from sbx
SYSTEM_PROGRAMS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/opt/", "/snap/", "/nix/store/", "/gnu/store/", "/run/current-system/", "/var/lib/flatpak/")   # same as in sbx: where a system program lives
SOURCE_RANK = {"System": 0, "Downloaded": 2}   # same order as `sbx list --all`: of the programs only run from the terminal, System first, Downloaded last
LISTS = ("whitelist", "read_only")
# Resource limits: (key in the settings file, row title, subtitle, largest value, step). A row shows memory in MB, cpu in % of one core and tasks as a count;
# the file takes what sbx takes (2G, 50%, 200%, 512). The patterns are replaced by sbx's own, see load_schema.
LIMIT_ROWS = (("memory", "Memory limit (MB)", "The program can't use more memory than this.", 262144, 256),
              ("cpu", "CPU limit (% of one core)", "100 is one full core, 400 is four.", 6400, 25),
              ("tasks", "Process limit", "Most processes and threads the program may have at once.", 100000, 50))
LIMIT_PATTERNS = {"memory": r"\d+[KMGT]?|\d+%", "tasks": r"\d+", "cpu": r"\d+%", "limits": r"light|balanced|heavy", "io": r"low|normal|high|[1-9]\d{0,3}|10000", "gtk_portal": r"auto|0|1"}
LIMIT_CONTROLLER = {"memory": "memory", "cpu": "cpu", "tasks": "pids", "io": "io"}      # replaced by sbx's own table, see load_schema
PRESET_CHOICES = (("", "Custom"), ("light", "Light"), ("balanced", "Balanced"), ("heavy", "Heavy"))
IO_CHOICES = (("", "No limit"), ("low", "Low"), ("normal", "Normal"), ("high", "High"))
GTK_CHOICES = (("auto", "Automatic"), ("1", "Set"), ("0", "Unset"))
HINT_LISTS = ("setenv", "own", "talk")        # lists a suggestion may add to
ENV_PROTECTED = ("HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "SBX_ACTIVE")    # same as in sbx: env= and setenv= can't touch these
# The window edits whitelist, read_only, setenv, env, talk and own; allow_syscall and the limits stay in the settings file (other lines are kept as they are).
# What the summary line calls the switches that give a program something: key -> words.
CAN = (("gpu", "graphics"), ("sound", "sound"), ("camera", "camera"), ("input", "controllers"), ("alsa", "ALSA sound"), ("printing", "printing"),
       ("x11", "X11"), ("portals", "desktop portals"), ("tray", "tray icon"), ("mpris", "media keys"), ("a11y", "screen reader"), ("gnome_shell", "GNOME Shell extensions"), ("kde", "KDE Plasma integration"), ("kvm", "virtual machines"), ("ntsync", "Wine sync"), ("rocm", "AMD compute"), ("bluetooth", "Bluetooth"), ("battery", "battery state"), ("avahi", "network discovery"), ("ssh_agent", "your SSH agent"))
DESKTOP_NAMES = {"GNOME": "GNOME Shell", "KDE": "KDE Plasma"}      # desktop -> the title of its expander; a new desktop is one line here and one in DESKTOP_ONLY
DESKTOP_ONLY = {"gnome_shell": "GNOME", "gnome_shell_manage": "GNOME", "kde": "KDE"}      # switch -> the desktop it is for; hidden on the other one (see desktop_hidden())
NEEDS = {"gnome_shell_manage": ("gnome_shell",), "open_outside": ("portals",), "net_private": ("net",), "gpu_render_only": ("gpu", "rocm"), "wayland_strict": ("wayland",), "mount_api": ("userns",)}      # key -> switches of which one must be on for it to do anything (portal_* need portals, see needs())
# Troubleshooting hints: a pattern in a failed run's log -> the one setting that usually fixes it. Each entry is
# (pattern, setting, wanted value, title, why, only while these hold). A hint is shown only if the setting is not already as wanted.
# SETTING is a switch (WANTED True/False), a list key such as "setenv" (WANTED "NAME=value", added by the button), or None for
# advice with no button (WANTED None: something sbx cannot save as a setting). Nothing is ever changed without a click.
LOG_HINTS = [
    (r"no usable sandbox|suid sandbox|setuid sandbox|failed to move to a new (user )?namespace|clone.{0,40}operation not permitted|creating new namespace failed",
     "userns", True, "Allow the program's own sandbox",
     "The program tried to create its own sandbox and could not. Chromium, Electron and Flatpak programs need this.", {}),
    (r"mount_setattr\(\) failed|can't bind mount",
     "mount_api", True, "Allow nested sandboxes",
     "A sandbox the program started could not mount its folders. This lets it use the new mount system calls, which sbx blocks otherwise.", {"userns": True}),
    (r"libegl warning|mesa: error|/dev/dri|failed to create (an )?(egl|gl)|no (suitable|available|compatible) (gpu|vulkan|adapter)",
     "gpu", True, "Turn on the graphics card", "The program could not find a graphics device.", {}),
    (r"libegl warning|mesa: error|/dev/dri|failed to create (an )?(egl|gl)|no (suitable|available|compatible) (gpu|vulkan|adapter)",
     "gpu_render_only", False, "Turn off \"Graphics: render only\"",
     "The program may need a graphics device that this mode hides.", {"gpu": True}),
    (r"failed to connect to (the )?wayland|wayland.{0,30}(connection|display).{0,30}(fail|refused)",
     "wayland", True, "Turn on Wayland", "The program looked for Wayland, which is off. Better than X11 where it works.", {}),
    (r"cannot open display|could not connect to display|unable to open display|missing x server|platform plugin .?xcb|failed to connect to (the )?wayland",
     "x11", True, "Turn on X11", "The program looks for X11. This weakens isolation, so use it only for this program.", {}),
    (r"temporary failure in name resolution|name or service not known|network is unreachable",
     "net", True, "Allow the network", "The program tried to use the network.", {}),
    (r"/dev/video\d|no (such )?(video )?(capture )?device.{0,30}camera|camera.{0,30}(not found|no device)",
     "camera", True, "Allow the camera", "The program tried to open a camera.", {}),
    # A wgpu program whose shader needs a feature the chosen graphics adapter lacks. Tried on a real case: OpenGL got past it and
    # keeps the card; for iced programs the processor renderer is the second choice. Both are listed, OpenGL first.
    (r"wgpu error: validation error[\s\S]*requires capability",
     "setenv", "WGPU_BACKEND=gl", "Draw with OpenGL instead of Vulkan (a guess)",
     "The program's graphics library chose a Vulkan device that lacks a feature the program needs. OpenGL keeps the graphics card and often works.", {}),
    (r"wgpu error: validation error[\s\S]*iced_wgpu|iced_wgpu[\s\S]*wgpu error: validation error",
     "setenv", "ICED_BACKEND=tiny-skia", "If that does not help: draw on the processor (a guess)",
     "The program draws with iced, which can skip the graphics card entirely. Slower, but it needs nothing from the card.", {}),
    # A Rust panic on a file that is not there: sbx starts a program in its private home, so files it expects in the folder it was
    # started from are missing. "folder" starts it in the folder its file sits in (never Downloads or the home folder).
    (r"panicked at [^\n]*\n[^\n]*kind: NotFound|no such file or directory",
     "folder", True, "Start it in the program's own folder (a guess)",
     "The program looked for a file and it was not there. A program starts in its private home, so files next to it are missed. This starts it in the folder its file sits in, which only works from a folder of its own (a subfolder): your home, Downloads and hidden folders are never shared. In a terminal, sbx --here ./NAME starts it in the folder you are in.", {}),
    (r"32-bit program and 'allow 32-bit programs' is off",
     "allow_32bit", True, "Allow 32-bit programs",
     "The program is 32-bit, which is blocked while this is off. Turning it on weakens the network-socket filter for 32-bit programs, so use it only for this program.", {}),
    # A silent crash (segfault, abort, trap) while user namespaces are off: Chrome, Chromium and Electron die like this when they
    # cannot make their own sandbox, often with only a core dump and no message. Shown only while "userns" is off.
    (r"\] EXIT code=(13[2-6]|139|159)\b",
     "userns", True, "Allow the program's own sandbox (a guess)",
     "The program crashed and left no reason in the log. Chrome, Chromium and Electron crash like this when they cannot create their own sandbox, and user namespaces are off for this program.", {"userns": False}),
    # A guess, last so any specific X11 message above wins: a crash right after start, with nothing in the log saying why
    # (installers often send stderr to /dev/null). A GUI that only speaks X11 dies like this.
    (r"aborted \(core dumped\)|\] EXIT code=134\b",
     "x11", True, "Try X11 (a guess)",
     "The program crashed right after starting and left no reason in the log. It may be a GUI that needs X11. This weakens isolation, so use it only for this program.", {}),
]
# Suggestions that depend on the program, not on a failed run: file name -> [(list key, value, title, why)]. Shown on its page until set.
PROGRAM_SUGGESTIONS = {
    "firefox": [("own", "org.mozilla.firefox.*", "Let a second launch reach the running Firefox",
                 "Without it, opening a link or a new window from outside Firefox ends with \u201calready running but not responding\u201d.")],
}
# Log page colors: the first pattern that matches a line's text picks its kind (see log_line_parts).
LOG_KINDS = [
    (r"^EXIT code=0\b", "exit_ok"),
    (r"^EXIT code=", "exit_err"),
    (r"^START\b", "info"),
    (r"^WARNING\b|\bwarning\b", "warn"),
    (r"^ALSA lib\b", "dim"),
    (r"\bpanicked\b|\bfatal\b|\berror\b|\bfailed\b|\bcannot\b|\bdenied\b|not permitted|^Caused by|^note: ", "err"),
]
LOG_COLORS = {      # kind -> (light theme, dark theme); readable on both
    "ts": ("#77767b", "#9a9996"), "name": ("#613583", "#dc8add"), "dim": ("#77767b", "#9a9996"),
    "info": ("#1c71d8", "#99c1f1"), "warn": ("#9c5a00", "#f8e45c"), "err": ("#c01c28", "#ff7b63"),
    "exit_ok": ("#1a7f4b", "#8ff0a4"), "exit_err": ("#c01c28", "#ff7b63"),
}
CURRENT = []                                              # the scope (None or a name) of the page being shown
DEFAULTS_TITLE = "All programs (default)"                 # the first row of the list and the title of its page: the settings every program starts from
