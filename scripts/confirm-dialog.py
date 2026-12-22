#!/usr/bin/env python3
"""FlameXSign — confirmation dialog with scrollable content and fixed buttons."""
import argparse
import sys

EXIT_OK = 0
EXIT_CANCEL = 1
EXIT_USAGE = 2
EXIT_NO_GUI = 3

try:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gtk, Gdk, GLib, Pango
except Exception as exc:  # pragma: no cover - depends on desktop packages
    print(f"FlameXSign: interfaz GTK no disponible: {exc}", file=sys.stderr)
    raise SystemExit(EXIT_NO_GUI)

LABELS = {
    "Origen", "Operación", "Documento", "Certificado", "Emisor", "Vigencia",
    "Motivo", "Documento remoto", "Aviso", "IMPORTANTE",
}


def insert_line(buffer, raw_line):
    line = raw_line.rstrip()
    if not line:
        buffer.insert(buffer.get_end_iter(), "\n")
        return
    stripped = line.lstrip()
    if stripped.startswith(("IMPORTANTE:", "Aviso:")):
        buffer.insert_with_tags_by_name(buffer.get_end_iter(), line, "warning")
        buffer.insert(buffer.get_end_iter(), "\n")
        return
    key = None
    if ":" in stripped:
        candidate = stripped.split(":", 1)[0].strip()
        if candidate in LABELS:
            key = candidate
    if key:
        buffer.insert_with_tags_by_name(buffer.get_end_iter(), key + ":", "key")
        buffer.insert(buffer.get_end_iter(), line[len(key) + 1:])
        buffer.insert(buffer.get_end_iter(), "\n")
    else:
        buffer.insert(buffer.get_end_iter(), line + "\n")


def main():
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--title", default="Confirmar firma — FlameXSign")
    parser.add_argument("--ok-label", default="Firmar")
    parser.add_argument("--cancel-label", default="Cancelar")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()

    text = sys.stdin.read().strip() or "¿Desea firmar el documento?"
    if not Gtk.init_check()[0]:
        print("FlameXSign: no se pudo abrir DISPLAY", file=sys.stderr)
        raise SystemExit(EXIT_NO_GUI)

    screen = Gdk.Screen.get_default()
    if screen is None:
        print("FlameXSign: no hay pantalla disponible", file=sys.stderr)
        raise SystemExit(EXIT_NO_GUI)
    try:
        display = Gdk.Display.get_default()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        area = monitor.get_workarea()
        area_w, area_h = area.width, area.height
    except Exception:
        area_w, area_h = screen.get_width(), screen.get_height()
    width = max(420, min(700, area_w - 80))
    height = max(360, min(620, area_h - 80))

    dialog = Gtk.Dialog(title=args.title, modal=True, destroy_with_parent=False)
    dialog.set_default_size(width, height)
    dialog.set_position(Gtk.WindowPosition.CENTER)
    try:
        dialog.set_icon_name("security-high")
        dialog.set_wmclass("flamexsign", "FlameXSign")
    except Exception:
        pass

    content = dialog.get_content_area()
    content.set_spacing(10)
    content.set_border_width(18)

    header = Gtk.Label()
    action = "Confirmar descarga" if args.ok_label == "Descargar" else "Confirmar firma"
    explanation = (
        "Revisá el nombre del archivo y el origen antes de permitir la descarga."
        if args.ok_label == "Descargar"
        else "Revisá el origen, el documento y el certificado antes de continuar."
    )
    header.set_markup(
        f"<b><span size='large'>{action}</span></b>\n"
        f"<span size='small'>{explanation}</span>"
    )
    header.set_xalign(0)
    header.set_line_wrap(True)
    header.set_max_width_chars(70)
    content.pack_start(header, False, False, 0)

    scroller = Gtk.ScrolledWindow()
    scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    try:
        scroller.set_overlay_scrolling(False)
    except Exception:
        pass
    scroller.set_shadow_type(Gtk.ShadowType.IN)
    scroller.set_hexpand(True)
    scroller.set_vexpand(True)
    scroller.set_min_content_height(160)

    view = Gtk.TextView()
    view.set_editable(False)
    view.set_cursor_visible(False)
    view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
    view.set_left_margin(14)
    view.set_right_margin(14)
    view.set_top_margin(12)
    view.set_bottom_margin(12)
    view.set_pixels_above_lines(3)
    view.set_pixels_below_lines(3)
    view.set_hexpand(True)
    view.set_vexpand(True)
    buffer = view.get_buffer()
    buffer.create_tag("key", weight=Pango.Weight.BOLD)
    buffer.create_tag("warning", weight=Pango.Weight.BOLD)
    for raw_line in text.splitlines():
        insert_line(buffer, raw_line)
    scroller.add(view)
    content.pack_start(scroller, True, True, 0)

    hint = Gtk.Label(label="Si no reconocés estos datos, presioná Cancelar.")
    hint.set_xalign(0)
    hint.set_line_wrap(True)
    hint.set_max_width_chars(70)
    content.pack_start(hint, False, False, 0)

    dialog.add_button(args.cancel_label, Gtk.ResponseType.CANCEL)
    ok_button = dialog.add_button(args.ok_label, Gtk.ResponseType.OK)
    try:
        ok_button.get_style_context().add_class("suggested-action")
    except Exception:
        pass
    dialog.set_default_response(Gtk.ResponseType.CANCEL)

    result = {"response": Gtk.ResponseType.CANCEL}

    def finish(response):
        result["response"] = response
        Gtk.main_quit()

    def on_timeout():
        finish(Gtk.ResponseType.CANCEL)
        return False

    dialog.connect("response", lambda _dialog, response: finish(response))
    dialog.connect("delete-event", lambda *_args: (finish(Gtk.ResponseType.CANCEL), True)[1])
    if args.timeout > 0:
        GLib.timeout_add_seconds(args.timeout, on_timeout)

    dialog.show_all()
    dialog.resize(width, height)
    Gtk.main()
    dialog.destroy()
    raise SystemExit(EXIT_OK if result["response"] == Gtk.ResponseType.OK else EXIT_CANCEL)


if __name__ == "__main__":
    main()
