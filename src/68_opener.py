#| 68_opener: stand-in xdg-open for open_outside=1. It runs inside the sandbox.
OPEN_SHIM = r'''#!/usr/bin/env python3
import os, sys, urllib.parse

def inside():
    here = os.path.dirname(os.path.abspath(__file__))
    for d in os.environ.get("PATH", "").split(":"):
        p = os.path.join(d, "xdg-open")
        if d != here and os.access(p, os.X_OK): os.execv(p, [p] + sys.argv[1:])
    sys.exit(3)

if len(sys.argv) != 2: inside()
path = sys.argv[1]
if path.startswith("file://"): path = urllib.parse.unquote(urllib.parse.urlparse(path).path)
if not os.path.isfile(path): inside()

code = [0]
try:
    from gi.repository import Gio, GLib
    bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    loop = GLib.MainLoop()
    def done(*a):
        code[0] = a[5].unpack()[0]; loop.quit()
    portal = "org.freedesktop.portal.Desktop"
    bus.signal_subscribe(portal, "org.freedesktop.portal.Request", "Response", None, None, Gio.DBusSignalFlags.NONE, done)
    fds = Gio.UnixFDList.new()
    handle = fds.append(os.open(path, os.O_RDONLY))
    bus.call_with_unix_fd_list_sync(portal, "/org/freedesktop/portal/desktop", "org.freedesktop.portal.OpenURI", "OpenFile",
        GLib.Variant("(sha{sv})", ("", handle, {})), GLib.VariantType("(o)"), Gio.DBusCallFlags.NONE, 30000, fds, None)
    # leaving early would close the app chooser
    GLib.timeout_add_seconds(300, loop.quit)
    loop.run()
except Exception as e:
    print(f"sbx: could not open outside the sandbox: {e}", file=sys.stderr)
    inside()
# 1 is a cancel, so only 2 (portal failure) falls back
if code[0] == 2: inside()
'''
