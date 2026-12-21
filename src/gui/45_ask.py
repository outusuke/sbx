#| 45_ask: The window `sbx` opens when you double-click an AppImage and asked to be asked: Install, Run once or Cancel. Prints the choice.
#| Layer rule: this fragment may use names from lower-numbered fragments (and its own) only; build.py enforces it.

class AskWin(Adw.ApplicationWindow):
    def __init__(self, app, name):
        super().__init__(application=app, title=name, resizable=False, default_width=440)
        self.app = app
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, margin_top=24, margin_bottom=24, margin_start=24, margin_end=24)
        head = Gtk.Label(label=f"Install {name}?", wrap=True, justify=Gtk.Justification.CENTER, css_classes=["title-2"])
        body = Gtk.Label(label="It runs in the sbx sandbox. Install keeps it in ~/Apps and adds it to your app menu; Run once starts it from a "
                         "temporary copy that is deleted afterwards.", wrap=True, justify=Gtk.Justification.CENTER)
        self.skip = Gtk.CheckButton()
        row = Adw.ActionRow(title=f"Don't ask again for {name}", subtitle="Double-clicking this AppImage will run it once straight away. "
                            "Undo with: sbx appimage ask reset")
        row.add_prefix(self.skip); row.set_activatable_widget(self.skip)
        card = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"], margin_top=6, margin_bottom=6)
        card.append(row)
        box.append(head); box.append(body); box.append(card)
        install = Gtk.Button(label="Install", css_classes=["suggested-action", "pill"])
        once = Gtk.Button(label="Run once", css_classes=["pill"])
        cancel = Gtk.Button(label="Cancel", css_classes=["pill"])
        install.connect("clicked", lambda *_: self.pick("install"))
        once.connect("clicked", lambda *_: self.pick("always" if self.skip.get_active() else "once"))
        cancel.connect("clicked", lambda *_: self.pick("cancel"))
        for b in (install, once, cancel): box.append(b)
        bar = Adw.HeaderBar(show_start_title_buttons=False, show_end_title_buttons=False, title_widget=Gtk.Label(label=""))
        view = Adw.ToolbarView(content=box)
        view.add_top_bar(bar)
        self.set_content(view)
        self.set_default_widget(install)
        install.grab_focus()
        esc = Gtk.ShortcutController()
        esc.add_shortcut(Gtk.Shortcut(trigger=Gtk.ShortcutTrigger.parse_string("Escape"), action=Gtk.CallbackAction.new(lambda *_: self.pick("cancel") or True)))
        self.add_controller(esc)

    def pick(self, choice):
        self.app.choice = choice
        self.close()


class AskApp(Adw.Application):
    def __init__(self, name):
        super().__init__(application_id="org.sbx.Gui.Ask", flags=Gio.ApplicationFlags.NON_UNIQUE)
        self.name, self.choice = name, "cancel"

    def do_startup(self):
        Adw.Application.do_startup(self)
        use_window_icon()

    def do_activate(self):
        AskWin(self, self.name).present()
