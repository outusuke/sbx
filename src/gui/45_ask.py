#| 45_ask: The question window `sbx` opens: Install, Run once or Cancel for an AppImage, OK or Cancel otherwise. Prints the choice.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

ASK_CSS = """
window.sbx-ask { background-color: @dialog_bg_color; }
window.sbx-ask button { min-height: 32px; padding: 6px 12px; border-radius: 12px; }
"""

class AskWin(Adw.ApplicationWindow):
    def __init__(self, app, heading, text, ok, appimage=None):
        super().__init__(application=app, title=heading, resizable=False, default_width=300)
        self.add_css_class("sbx-ask")     # css_classes= would drop "background", which sets the text colour
        self.app = app
        def label(value, **kw):     # paths have no spaces, so allow breaking inside a word
            return Gtk.Label(label=value, wrap=True, wrap_mode=Pango.WrapMode.WORD_CHAR, justify=Gtk.Justification.CENTER, max_width_chars=28, **kw)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=28, margin_bottom=24, margin_start=24, margin_end=24)
        box.append(label(heading, css_classes=["title-2"]))
        box.append(label(text))
        skip = None
        if appimage:
            skip = Gtk.CheckButton(valign=Gtk.Align.CENTER)
            row = Adw.ActionRow(title=f"Don't ask again for {appimage}", subtitle="Double-clicking this AppImage will run it once straight away. "
                                "Undo with: sbx appimage ask reset", use_markup=False)
            row.add_prefix(skip); row.set_activatable_widget(skip)
            card = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"], margin_top=6)
            card.append(row); box.append(card)
        buttons = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=6)
        main = Gtk.Button(label=ok, css_classes=["suggested-action"])
        main.connect("clicked", lambda *_: self.pick("install" if appimage else "ok"))
        buttons.append(main)
        if appimage:
            once = Gtk.Button(label="Run once")
            once.connect("clicked", lambda *_: self.pick("always" if skip.get_active() else "once"))
            buttons.append(once)
        cancel = Gtk.Button(label="Cancel")
        cancel.connect("clicked", lambda *_: self.pick("cancel"))
        buttons.append(cancel); box.append(buttons)
        self.set_content(Gtk.WindowHandle(child=box))     # no title bar, so the body is what you drag
        self.set_default_widget(main)
        main.grab_focus()
        esc = Gtk.ShortcutController()
        esc.add_shortcut(Gtk.Shortcut(trigger=Gtk.ShortcutTrigger.parse_string("Escape"), action=Gtk.CallbackAction.new(lambda *_: self.pick("cancel") or True)))
        self.add_controller(esc)

    def pick(self, choice):
        self.app.choice = choice
        self.close()


class AskApp(Adw.Application):
    def __init__(self, *question):
        super().__init__(application_id="org.sbx.Gui.Ask", flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.question, self.choice = question, "cancel"

    def do_startup(self):
        Adw.Application.do_startup(self)
        use_window_icon()
        css = Gtk.CssProvider()
        css.load_from_data(ASK_CSS.encode())
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    def do_activate(self):
        AskWin(self, *self.question).present()
