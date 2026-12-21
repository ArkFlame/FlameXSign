#!/usr/bin/env python3
"""FlameXSign — taskbar window, status-bar icon and safe exit confirmation."""
import fcntl
import json
import os
import ssl
import subprocess
import sys
import tempfile
import urllib.request

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gtk, GLib, Gdk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = os.environ.get("SCBA_BRIDGE_PORT", "14972")
URL = "https://localhost:" + PORT
CA = os.path.join(ROOT, "certs", "local-ca.crt")
APP_NAME = "FlameXSign"
SERVICE = "scba-epass-bridge.service"
PORTAL_URL = "https://notificaciones.scba.gov.ar/"

AppIndicator = None
for _namespace in ("AyatanaAppIndicator3", "AppIndicator3"):
    try:
        gi.require_version(_namespace, "0.1")
        _module = __import__("gi.repository", fromlist=[_namespace])
        AppIndicator = getattr(_module, _namespace)
        break
    except Exception:
        continue

LOCK_HANDLE = None
tray_icon = None
status_item = None
status_label = None
window = None
quit_in_progress = False


def acquire_single_instance():
    runtime = os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir()
    path = os.path.join(runtime, f"flamexsign-tray-{os.getuid()}.lock")
    try:
        handle = open(path, "w", encoding="utf-8")
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        handle.write(str(os.getpid()))
        handle.flush()
        return handle
    except OSError:
        print("FlameXSign ya está iniciado; se omite una segunda ventana.", file=sys.stderr)
        return None


def open_url(url):
    subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def read_status():
    try:
        ctx = ssl.create_default_context(cafile=CA)
        with urllib.request.urlopen(URL + "/api/status", context=ctx, timeout=2) as response:
            status = json.loads(response.read().decode("utf-8"))
        device = status.get("device", {})
        if device.get("present"):
            return "Token conectado", "security-high"
        return "Token desconectado", "security-medium"
    except Exception:
        return "Servicio sin conexión", "security-low"


def refresh_status(*_args):
    text, icon_name = read_status()
    if isinstance(tray_icon, Gtk.StatusIcon):
        tray_icon.set_from_icon_name(icon_name)
        tray_icon.set_tooltip_text(f"{APP_NAME} · {text}")
    elif tray_icon is not None:
        try:
            tray_icon.set_icon_full(icon_name, f"{APP_NAME} · {text}")
        except Exception:
            try:
                tray_icon.set_icon(icon_name)
            except Exception:
                pass
        try:
            tray_icon.set_title(f"{APP_NAME} · {text}")
        except Exception:
            pass
    if status_item is not None:
        status_item.set_label(f"Estado: {text}")
    if status_label is not None:
        status_label.set_markup(f"<b>{GLib.markup_escape_text(text)}</b>")
    if window is not None:
        window.set_title(f"{APP_NAME} · {text}")
    return True


def tray_is_visible():
    if tray_icon is None:
        return False
    if isinstance(tray_icon, Gtk.StatusIcon):
        try:
            return bool(tray_icon.is_embedded())
        except Exception:
            return False
    return True


def show_window(*_args):
    if window is None:
        return
    window.show_all()
    window.deiconify()
    window.present_with_time(0)


def hide_window(*_args):
    if window is not None:
        window.hide()
    return True


def on_delete(_widget, _event):
    if tray_is_visible():
        hide_window()
    elif window is not None:
        window.iconify()
    return True


def stop_service():
    try:
        result = subprocess.run(
            ["systemctl", "--user", "stop", SERVICE],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=12,
        )
    except Exception as exc:
        systemd_error = str(exc)
        result = None
    else:
        systemd_error = (result.stderr or "").strip()
    if result is not None and result.returncode == 0:
        return None
    stop_script = os.path.join(ROOT, "scripts", "stop.sh")
    if os.path.exists(stop_script):
        try:
            fallback = subprocess.run(
                ["bash", stop_script],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=10,
            )
        except Exception as exc:
            return systemd_error or str(exc)
        if fallback.returncode == 0:
            return None
        return (fallback.stderr or "").strip() or systemd_error or "No se pudo detener el servicio."
    return systemd_error or "No se pudo detener el servicio."


def confirm_exit():
    parent = window if window is not None and window.get_visible() else None
    dialog = Gtk.MessageDialog(
        transient_for=parent,
        flags=Gtk.DialogFlags.MODAL | Gtk.DialogFlags.DESTROY_WITH_PARENT,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.NONE,
        text="¿Salir de FlameXSign?",
    )
    dialog.set_title("Salir de FlameXSign")
    dialog.format_secondary_text(
        "Se detendrá el servicio local de firma hasta el próximo inicio. "
        "Si solo querés ocultar la ventana, usá el botón de cerrar."
    )
    dialog.add_button("Cancelar", Gtk.ResponseType.CANCEL)
    dialog.add_button("Salir", Gtk.ResponseType.OK)
    dialog.set_default_response(Gtk.ResponseType.CANCEL)
    ok_button = dialog.get_widget_for_response(Gtk.ResponseType.OK)
    if ok_button is not None:
        try:
            ok_button.get_style_context().add_class("destructive-action")
        except Exception:
            pass
    dialog.set_position(Gtk.WindowPosition.CENTER_ON_PARENT if parent is not None else Gtk.WindowPosition.CENTER)
    dialog.set_keep_above(True)
    response = dialog.run()
    dialog.destroy()
    return response == Gtk.ResponseType.OK


def show_error(message):
    parent = window if window is not None and window.get_visible() else None
    dialog = Gtk.MessageDialog(
        transient_for=parent,
        flags=Gtk.DialogFlags.MODAL | Gtk.DialogFlags.DESTROY_WITH_PARENT,
        message_type=Gtk.MessageType.ERROR,
        buttons=Gtk.ButtonsType.OK,
        text="No se pudo salir de FlameXSign",
    )
    dialog.format_secondary_text(str(message))
    dialog.run()
    dialog.destroy()


def request_exit(*_args):
    global quit_in_progress
    if quit_in_progress:
        return
    if not confirm_exit():
        return
    quit_in_progress = True
    error = stop_service()
    if error:
        quit_in_progress = False
        show_error(error)
        return
    Gtk.main_quit()


def build_menu():
    global status_item
    menu = Gtk.Menu()
    status_item = Gtk.MenuItem(label="Estado: comprobando…")
    status_item.set_sensitive(False)
    menu.append(status_item)
    menu.append(Gtk.SeparatorMenuItem())
    for label, callback in [
        ("Abrir", show_window),
        ("Abrir panel del puente", lambda *_: open_url(URL + "/dashboard")),
        ("Abrir SCBA", lambda *_: open_url(PORTAL_URL)),
    ]:
        item = Gtk.MenuItem(label=label)
        item.connect("activate", callback)
        menu.append(item)
    menu.append(Gtk.SeparatorMenuItem())
    exit_item = Gtk.MenuItem(label="Salir…")
    exit_item.connect("activate", request_exit)
    menu.append(exit_item)
    menu.show_all()
    return menu


def setup_tray(menu):
    global tray_icon
    if AppIndicator is not None:
        try:
            indicator = AppIndicator.Indicator.new(
                "flamexsign", "security-high", AppIndicator.IndicatorCategory.APPLICATION_STATUS
            )
            indicator.set_status(AppIndicator.IndicatorStatus.ACTIVE)
            indicator.set_menu(menu)
            indicator.set_title(APP_NAME)
            try:
                indicator.set_icon_full("security-high", APP_NAME)
            except Exception:
                pass
            tray_icon = indicator
            return "indicator"
        except Exception:
            tray_icon = None
    try:
        icon = Gtk.StatusIcon.new_from_icon_name("security-high")
        icon.set_title(APP_NAME)
        icon.set_tooltip_text(f"{APP_NAME}: comprobando servicio…")
        icon.set_visible(True)
        icon.connect("activate", show_window)

        def popup(_icon, button, timestamp):
            menu.popup(None, None, Gtk.StatusIcon.position_menu, icon, button, timestamp)

        icon.connect("popup-menu", popup)
        tray_icon = icon
        return "statusicon"
    except Exception:
        tray_icon = None
        return "none"


def create_window():
    global window, status_label
    window = Gtk.Window(title=f"{APP_NAME} — SCBA ePass Bridge")
    window.set_default_size(440, 260)
    window.set_border_width(18)
    window.set_icon_name("security-high")
    window.set_skip_taskbar_hint(False)
    window.set_skip_pager_hint(False)
    try:
        window.set_wmclass("flamexsign", "FlameXSign")
    except Exception:
        pass
    window.connect("delete-event", on_delete)

    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    brand = Gtk.Label()
    brand.set_markup(
        "<span size='x-large' weight='bold'>FlameXSign</span>\n"
        "<span size='small'>Puente local de firma · AkFlame Studios</span>"
    )
    brand.set_xalign(0)
    box.pack_start(brand, False, False, 0)

    status_label = Gtk.Label(label="Comprobando servicio…")
    status_label.set_xalign(0)
    box.pack_start(status_label, False, False, 0)

    hint = Gtk.Label(
        label="Cerrar esta ventana solo la oculta: FlameXSign sigue activo en el área de notificaciones. "
              "Para salir, usá Salir en el icono del área de notificaciones."
    )
    hint.set_xalign(0)
    hint.set_line_wrap(True)
    hint.set_max_width_chars(54)
    box.pack_start(hint, False, False, 0)

    actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    for label, callback in [
        ("Abrir panel", lambda *_: open_url(URL + "/dashboard")),
        ("Abrir SCBA", lambda *_: open_url(PORTAL_URL)),
        ("Ocultar", hide_window),
    ]:
        button = Gtk.Button(label=label)
        button.connect("clicked", callback)
        actions.pack_start(button, True, True, 0)
    box.pack_end(actions, False, False, 0)
    window.add(box)


def main():
    global LOCK_HANDLE
    LOCK_HANDLE = acquire_single_instance()
    if LOCK_HANDLE is None:
        return 0
    if not Gtk.init_check()[0]:
        print("FlameXSign: no hay entorno gráfico (DISPLAY) para mostrar el icono.", file=sys.stderr)
        return 1
    menu = build_menu()
    setup_tray(menu)
    create_window()
    show_window()
    refresh_status()
    GLib.timeout_add_seconds(10, refresh_status)
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
