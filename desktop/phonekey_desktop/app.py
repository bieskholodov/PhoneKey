"""GTK 4 desktop UI for PhoneKey device pairing (development stage)."""
from __future__ import annotations

import base64
import getpass
import hashlib
import io
import json
import os
import socket
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import gi
gi.require_version("Gtk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk
import qrcode
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from .auth_test import AuthTestSession


REGISTRY = Path.home() / ".local/share/phonekey/devices.json"


def local_lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        return sock.getsockname()[0]
    finally:
        sock.close()


def server_certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PhoneKey temporary pairing")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(__import__("datetime").datetime.now(__import__("datetime").timezone.utc))
            .not_valid_after(__import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                             + __import__("datetime").timedelta(minutes=10))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                             x509.IPAddress(__import__("ipaddress").ip_address(local_lan_ip()))]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    return cert_pem, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()), cert_der


class PairingSession:
    def __init__(self, on_device):
        self.token = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
        self.on_device = on_device
        self.cert_pem, self.key_pem, cert_der = server_certificate()
        self.cert_b64 = base64.b64encode(cert_der).decode()
        self.cert_fingerprint = hashlib.sha256(cert_der).hexdigest().upper()
        self.used = False
        self._enroll_lock = threading.Lock()
        self._temp_paths = []
        self.expires_at = int(time.time()) + 300
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_POST(self):
                if self.path != "/v1/enroll":
                    self.send_error(404)
                    return
                if int(time.time()) > outer.expires_at or self.headers.get("X-PhoneKey-Token", "") != outer.token:
                    self.send_error(403)
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    if size < 2 or size > 16384:
                        raise ValueError("invalid body size")
                    payload = json.loads(self.rfile.read(size))
                    if payload.get("type") != "phonekey-enroll-v1":
                        raise ValueError("unsupported payload")
                    with outer._enroll_lock:
                        if outer.used or int(time.time()) > outer.expires_at:
                            self.send_error(403)
                            return
                        outer.on_device(payload)
                        outer.used = True
                    body = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except Exception:
                    self.send_error(400, "enrollment rejected")

        self.server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert_path = self._write_temp(self.cert_pem)
        key_path = self._write_temp(self.key_pem)
        context.load_cert_chain(certfile=cert_path, keyfile=key_path)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _write_temp(self, content):
        import tempfile
        fd, path = tempfile.mkstemp(prefix="phonekey-", suffix=".pem")
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
        self._temp_paths.append(path)
        return path

    def payload(self):
        return json.dumps({
            "type": "phonekey-pair-v1",
            "host": local_lan_ip(),
            "port": self.port,
            "token": self.token,
            "server_certificate_der_base64": self.cert_b64,
            "server_certificate_sha256": self.cert_fingerprint,
            "linux_user": getpass.getuser(),
            "expires_at": self.expires_at,
        }, separators=(",", ":"))

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        for path in self._temp_paths:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
        self._temp_paths.clear()


class PhoneKeyWindow(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="PhoneKey")
        self.set_default_size(560, 700)
        self.set_size_request(320, 360)
        self.session = None
        self.auth_session = None
        self.qr_image = Gtk.Picture()
        self.qr_image.set_can_shrink(True)
        self.qr_image.set_size_request(220, 220)
        self.qr_image.set_halign(Gtk.Align.CENTER)
        self.qr_image.set_valign(Gtk.Align.CENTER)
        self.status = Gtk.Label(label="Создайте QR-код и отсканируйте его в приложении PhoneKey на телефоне.")
        self.status.set_wrap(True)
        self.status.set_selectable(True)
        self.start_button = Gtk.Button(label="Показать QR для подключения телефона")
        self.start_button.connect("clicked", self.start_pairing)
        self.device_dropdown = Gtk.DropDown.new_from_strings(["Выберите телефон"])
        self.auth_button = Gtk.Button(label="Проверить подпись телефона")
        self.auth_button.connect("clicked", self.start_auth_test)
        self.keyring_button = Gtk.Button(label="Разблокировать GNOME Keyring телефоном")
        self.keyring_button.connect("clicked", self.start_keyring_unlock)
        self.cancel_button = Gtk.Button(label="Отменить")
        self.cancel_button.connect("clicked", self.cancel_pairing)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_margin_top(12); box.set_margin_bottom(12); box.set_margin_start(12); box.set_margin_end(12)
        title = Gtk.Label(label="PhoneKey — привязка телефона")
        title.add_css_class("title-1")
        box.append(title)
        box.append(Gtk.Label(label=f"Пользователь Debian: {getpass.getuser()}"))
        box.append(self.qr_image)
        box.append(self.status)
        box.append(self.start_button)
        box.append(Gtk.Label(label="Телефон для проверки подписи:"))
        box.append(self.device_dropdown)
        box.append(self.auth_button)
        box.append(self.keyring_button)
        box.append(self.cancel_button)
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_child(box)
        scroll.set_vexpand(True)
        self.set_child(scroll)

    def start_pairing(self, *_args):
        self.cancel_pairing()
        try:
            self.session = PairingSession(self.on_device)
            qr = qrcode.QRCode(box_size=8, border=4)
            qr.add_data(self.session.payload())
            qr.make(fit=True)
            image = qr.make_image(fill_color="black", back_color="white").convert("RGB")
            output = io.BytesIO()
            image.save(output, format="PNG")
            texture = Gdk.Texture.new_from_bytes(GLib.Bytes.new(output.getvalue()))
            self.qr_image.set_paintable(texture)
            self.status.set_text(
                "QR действует 5 минут и принимает только одну регистрацию. "
                "Телефон и Debian должны быть в одной локальной сети. "
                "Проверьте отпечаток сертификата в приложении перед подтверждением.")
        except Exception as exc:
            self.status.set_text(f"Не удалось создать QR: {exc}")

    def on_device(self, payload):
        # Validate public key and fingerprint before writing anything.
        try:
            if payload.get("algorithm") != "ECDSA-P256-SHA256":
                raise ValueError("unsupported key algorithm")
            device_id = payload["device_id"]
            encoded = payload["public_key_der_base64"]
            raw = base64.b64decode(encoded, validate=True)
            key = serialization.load_der_public_key(raw)
            if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
                raise ValueError("not an ECDSA P-256 key")
            fingerprint = ":".join(f"{b:02X}" for b in hashlib.sha256(raw).digest())
            if fingerprint != payload.get("fingerprint_sha256"):
                raise ValueError("key fingerprint mismatch")
            REGISTRY.parent.mkdir(parents=True, exist_ok=True)
            try:
                registry = json.loads(REGISTRY.read_text())
            except FileNotFoundError:
                registry = {"schema": 1, "users": {}}
            devices = registry.setdefault("users", {}).setdefault(getpass.getuser(), {})
            if device_id in devices:
                raise ValueError("device is already enrolled")
            devices[device_id] = {"public_key": encoded, "enabled": True}
            tmp = REGISTRY.with_suffix(".tmp")
            with tmp.open("w") as stream:
                os.chmod(tmp, 0o600)
                json.dump(registry, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, REGISTRY)
            GLib.idle_add(self.status.set_text, f"Телефон зарегистрирован: {device_id}\nSHA-256: {fingerprint}")
        except Exception as exc:
            GLib.idle_add(self.status.set_text, f"Регистрация отклонена: {exc}")
            raise

    def start_auth_test(self, *_args):
        self._start_auth_test("signature-test")

    def start_keyring_unlock(self, *_args):
        self._start_auth_test("keyring-unlock")

    def _start_auth_test(self, purpose):
        self.cancel_pairing()
        try:
            registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
            devices = registry.get("users", {}).get(getpass.getuser(), {})
            enabled_ids = sorted(device_id for device_id, item in devices.items()
                                 if item.get("enabled") is True)
            if not enabled_ids:
                raise RuntimeError("Сначала зарегистрируйте телефон и повторите попытку")
            model = Gtk.StringList.new(enabled_ids)
            self.device_dropdown.set_model(model)
            selected_index = self.device_dropdown.get_selected()
            if selected_index >= len(enabled_ids):
                self.device_dropdown.set_selected(0)
                selected_index = 0
            selected_device = model.get_string(selected_index)
            self.auth_session = AuthTestSession(
                REGISTRY, getpass.getuser(),
                lambda device_id: self.on_auth_success(device_id, purpose),
                selected_device, purpose=purpose)
            qr = qrcode.QRCode(box_size=8, border=4)
            qr.add_data(self.auth_session.payload())
            qr.make(fit=True)
            image = qr.make_image(fill_color="black", back_color="white").convert("RGB")
            output = io.BytesIO()
            image.save(output, format="PNG")
            texture = Gdk.Texture.new_from_bytes(GLib.Bytes.new(output.getvalue()))
            self.qr_image.set_paintable(texture)
            if purpose == "keyring-unlock":
                self.status.set_text("Запрос разблокировки Login Keyring действует 30 секунд. На телефоне заранее сохраните пароль keyring в защищённом хранилище, затем отсканируйте QR и подтвердите действие.")
            else:
                self.status.set_text("Одноразовый запрос подписи создан на 30 секунд. Отсканируйте QR приложением PhoneKey и подтвердите действие на телефоне. Это проверка в пользовательском сеансе, не вход в GNOME.")
        except Exception as exc:
            self.status.set_text(f"Не удалось начать проверку: {exc}")

    def on_auth_success(self, device_id, purpose="signature-test"):
        if purpose == "keyring-unlock":
            message = f"GNOME Keyring разблокирован телефоном {device_id}."
        else:
            message = f"Подпись проверена для устройства {device_id}. Вход в GNOME и разблокировка GNOME Keyring не выполнялись."
        GLib.idle_add(self.status.set_text, message)

    def cancel_pairing(self, *_args):
        if self.auth_session:
            self.auth_session.close()
            self.auth_session = None
        if self.session:
            self.session.close()
            self.session = None
        self.qr_image.set_paintable(None)
        self.status.set_text("Сопряжение отменено. Парольный вход не затронут.")


class PhoneKeyApplication(Gtk.Application):
    def __init__(self, auto_unlock_on_start=False):
        super().__init__(application_id="com.bies.phonekey", flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.auto_unlock_on_start = auto_unlock_on_start

    def do_activate(self):
        window = PhoneKeyWindow(self)
        window.present()
        if self.auto_unlock_on_start:
            GLib.idle_add(window.start_keyring_unlock)


def main():
    auto_unlock_on_start = "--keyring-unlock-on-start" in sys.argv[1:]
    app = PhoneKeyApplication(auto_unlock_on_start=auto_unlock_on_start)
    return app.run([sys.argv[0]])
