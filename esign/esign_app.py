#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
esign_app.py — оконное приложение: подписание документов без консоли.

Запуск:
    python esign_app.py          (Windows: двойной клик по esign_app.bat)

Вкладки:
    Подписание  — подписать PDF/папку/любой файл, проверить, предпросмотр
    Настройки   — ваши данные и внешний вид штампа (сохраняется в config.json)
    Сертификат  — сведения о ключе, создание/пересоздание, срок действия
    Журнал      — хроника всех подписаний и проверок (audit.db, append-only)

Пароль приватного ключа спрашивается один раз за сессию и держится
только в памяти (15 минут). В файлах паролей нет.
"""
import base64
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

import esign_common as common  # noqa: E402

DATA_DIR = common.DATA_DIR
FROZEN = bool(getattr(sys, "frozen", False))

if FROZEN:
    # Видимые для PyInstaller импорты наших модулей (job-runner дёргает их
    # через importlib по строке — статический анализ этого не видит).
    import generate_cert  # noqa: F401,E402
    import make_demo_pdf  # noqa: F401,E402
    import sign_batch  # noqa: F401,E402
    import sign_file  # noqa: F401,E402
    import sign_pdf  # noqa: F401,E402
    import verify_pdf  # noqa: F401,E402

COLOR_PRESETS = {
    "Тёмно-синий": "#21305F",
    "Чёрный": "#111111",
    "Тёмно-красный": "#7A1F1F",
    "Тёмно-зелёный": "#1F4D2A",
    "Серый": "#444444",
}
PASSWORD_TTL = 15 * 60  # секунд

# --- опциональный drag-and-drop (pip install tkinterdnd2) ---
try:
    from tkinterdnd2 import TkinterDnD, DND_FILES
    _DND = True
except Exception:  # noqa: BLE001
    _DND = False


def open_in_file_manager(path: Path) -> None:
    if sys.platform.startswith("win"):
        os.startfile(str(path))  # noqa: S606
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


def get_cert_info(cfg: dict) -> dict | None:
    path = common.cert_path(cfg)
    if not path.exists():
        return None
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(path.read_bytes())
    from cryptography.hazmat.primitives import hashes
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    org = cert.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
    return {
        "cn": cn[0].value if cn else "—",
        "org": org[0].value if org else "—",
        "serial": "%X" % cert.serial_number,
        "from": str(cert.not_valid_before_utc),
        "to": str(cert.not_valid_after_utc),
        "fingerprint": common.fp_grouped(fp),
        "days_left": common.days_until_expiry(cfg),
    }


def main() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk

    Base = TkinterDnD.Tk if _DND else tk.Tk

    class ESignApp(Base):
        def __init__(self):
            super().__init__()
            self.title("Личная электронная подпись")
            self.geometry("920x680")
            self.minsize(780, 600)
            self.q = queue.Queue()
            self.busy = False
            self.last_signed: Path | None = None
            self._preview_img = None
            self._pw = common.SecretHolder()  # пароль в Rust-сейфе, если собран
            self._pw_until = 0.0
            self._pw_fails = 0
            self._pw_locked_until = 0.0
            self._sign_ops = 0  # перезапрос пароля каждые 20 подписей

            self.cfg = common.load_config()
            self._build_ui()
            self.after(100, self._poll_queue)
            self.refresh_cert_tab()
            self.refresh_journal()
            self._startup_status()

        # --------------------- построение интерфейса -----------------------
        def _build_ui(self):
            self.nb = ttk.Notebook(self)
            self.nb.pack(fill="both", expand=True, padx=8, pady=8)
            self.tab_sign = ttk.Frame(self.nb)
            self.tab_settings = ttk.Frame(self.nb)
            self.tab_cert = ttk.Frame(self.nb)
            self.tab_journal = ttk.Frame(self.nb)
            self.nb.add(self.tab_sign, text=" Подписание ")
            self.nb.add(self.tab_settings, text=" Настройки подписи ")
            self.nb.add(self.tab_cert, text=" Сертификат ")
            self.nb.add(self.tab_journal, text=" Журнал ")

            self._build_sign_tab()
            self._build_settings_tab()
            self._build_cert_tab()
            self._build_journal_tab()

            self.status_var = tk.StringVar(value="")
            ttk.Label(self, textvariable=self.status_var, anchor="w",
                      relief="sunken", padding=(6, 3)).pack(fill="x", side="bottom")

        # ------------------------- вкладка «Подписание» --------------------
        def _build_sign_tab(self):
            tk = sys.modules["tkinter"]
            left = ttk.Frame(self.tab_sign, padding=8)
            left.pack(side="left", fill="both", expand=True)
            right = ttk.Frame(self.tab_sign, padding=8)
            right.pack(side="right", fill="both")

            ttk.Button(left, text="Подписать PDF…", width=32,
                       command=self.sign_pdf_dialog).pack(anchor="w", pady=2)
            ttk.Button(left, text="Подписать папку с PDF…", width=32,
                       command=self.sign_batch_dialog).pack(anchor="w", pady=2)
            ttk.Button(left, text="Подписать любой файл…", width=32,
                       command=self.sign_file_dialog).pack(anchor="w", pady=2)
            ttk.Button(left, text="Проверить PDF…", width=32,
                       command=self.verify_pdf_dialog).pack(anchor="w", pady=2)

            self.invisible_var = tk.BooleanVar(
                value=bool(self.cfg.get("invisible_signature")))
            ttk.Checkbutton(left, text="невидимая подпись (без штампа)",
                            variable=self.invisible_var).pack(anchor="w", pady=4)

            ttk.Separator(left).pack(fill="x", pady=6)
            ttk.Button(left, text="Создать / пересоздать сертификат", width=32,
                       command=self.generate_cert_clicked).pack(anchor="w", pady=2)
            ttk.Button(left, text="Забыть пароль ключа", width=32,
                       command=self.forget_password).pack(anchor="w", pady=2)
            if not FROZEN:
                ttk.Button(left, text="Установить зависимости (pip)", width=32,
                           command=self.install_deps).pack(anchor="w", pady=2)
            ttk.Button(left, text="Открыть папку данных", width=32,
                       command=lambda: open_in_file_manager(DATA_DIR)).pack(anchor="w", pady=2)

            if _DND:
                drop = ttk.Label(left, text="⬇ Перетащите файлы сюда для подписания",
                                 relief="ridge", anchor="center", padding=4)
                drop.pack(fill="x", pady=6)
                drop.drop_target_register(DND_FILES)
                drop.dnd_bind("<<Drop>>", self._on_drop)

            ttk.Label(left, text="Журнал операций:").pack(anchor="w", pady=(8, 2))
            self.log = scrolledtext.ScrolledText(left, height=14, width=64,
                                                 state="disabled", font=("Consolas", 9))
            self.log.pack(fill="both", expand=True)

            ttk.Label(right, text="Предпросмотр штампа:").pack(anchor="n")
            self.preview = ttk.Label(right, text="(ещё нет)", relief="groove",
                                     padding=6, anchor="center")
            self.preview.pack(anchor="n", pady=4)
            ttk.Button(right, text="Обновить предпросмотр",
                       command=self.preview_stamp).pack(anchor="n", pady=4)

        # ------------------------- вкладка «Настройки» ---------------------
        def _build_settings_tab(self):
            tk = sys.modules["tkinter"]
            frm = ttk.Frame(self.tab_settings, padding=10)
            frm.pack(fill="both", expand=True)
            frm.columnconfigure(1, weight=1)

            self.vars = {}
            fields = [
                ("ФИО (как в подписи)", "common_name"),
                ("Должность", "title"),
                ("Организация", "organization"),
                ("Подразделение", "unit"),
                ("Регион", "region"),
                ("Город", "city"),
                ("Страна (2 буквы)", "country"),
                ("Email (не обязательно)", "email"),
                ("Срок действия сертификата, дней", "valid_days"),
            ]
            row = 0
            for label, key in fields:
                ttk.Label(frm, text=label).grid(row=row, column=0, sticky="w", pady=2)
                v = tk.StringVar(value=str(self.cfg.get(key, "")))
                ttk.Entry(frm, textvariable=v).grid(row=row, column=1, sticky="ew", padx=6, pady=2)
                self.vars[key] = v
                row += 1

            ttk.Label(frm, text="Пароль ключа в файле НЕ хранится —\n"
                                "спрашивается при подписании.",
                      foreground="#555").grid(row=row, column=0, columnspan=2, sticky="w")
            row += 1

            ttk.Separator(frm).grid(row=row, column=0, columnspan=2, sticky="ew", pady=6)
            row += 1
            ttk.Label(frm, text="— Проверка и долговечность подписи —",
                      font=("TkDefaultFont", 9, "bold")).grid(row=row, column=0, columnspan=2, sticky="w")
            row += 1

            ttk.Label(frm, text="Сервер меток времени (TSA)").grid(row=row, column=0, sticky="w", pady=2)
            v = tk.StringVar(value=self.cfg.get("tsa_url", ""))
            ttk.Entry(frm, textvariable=v).grid(row=row, column=1, sticky="ew", padx=6, pady=2)
            self.vars["tsa_url"] = v
            row += 1

            ttk.Label(frm, text="Страница проверки (QR в штампе)").grid(row=row, column=0, sticky="w", pady=2)
            v = tk.StringVar(value=self.cfg.get("verify_url", ""))
            ttk.Entry(frm, textvariable=v).grid(row=row, column=1, sticky="ew", padx=6, pady=2)
            self.vars["verify_url"] = v
            row += 1

            self.vars_bool = {}
            for text, key in [
                ("Встраивать данные для долгосрочной проверки (LTV)", "embed_validation_info"),
                ("Документарная метка времени (PAdES-LTA)", "pades_lta"),
                ("Всегда невидимая подпись", "invisible_signature"),
                ("Запретить изменения документа после моей подписи (DocMDP)", "docmdp_no_changes"),
                ("Не предупреждать об активном содержимом PDF", "allow_active_content"),
            ]:
                bv = tk.BooleanVar(value=bool(self.cfg.get(key)))
                ttk.Checkbutton(frm, text=text, variable=bv).grid(
                    row=row, column=0, columnspan=2, sticky="w")
                self.vars_bool[key] = bv
                row += 1

            ttk.Separator(frm).grid(row=row, column=0, columnspan=2, sticky="ew", pady=6)
            row += 1
            ttk.Label(frm, text="— Внешний вид штампа —",
                      font=("TkDefaultFont", 9, "bold")).grid(row=row, column=0, columnspan=2, sticky="w")
            row += 1

            ttk.Label(frm, text="Заголовок штампа").grid(row=row, column=0, sticky="w", pady=2)
            v = tk.StringVar(value=self.cfg.get("stamp_header", "Документ подписан электронной подписью"))
            ttk.Entry(frm, textvariable=v).grid(row=row, column=1, sticky="ew", padx=6, pady=2)
            self.vars["stamp_header"] = v
            row += 1

            ttk.Label(frm, text="Цвет (текст и рамка)").grid(row=row, column=0, sticky="w", pady=2)
            colorbar = ttk.Frame(frm)
            colorbar.grid(row=row, column=1, sticky="w", padx=6)
            self.vars["stamp_color"] = tk.StringVar(value=self.cfg.get("stamp_color", "#21305F"))
            self.color_combo = ttk.Combobox(colorbar, values=list(COLOR_PRESETS), width=14, state="readonly")
            cur = self.vars["stamp_color"].get()
            for name, code in COLOR_PRESETS.items():
                if code.lower() == cur.lower():
                    self.color_combo.set(name)
            self.color_combo.pack(side="left")
            self.color_combo.bind("<<ComboboxSelected>>", self._preset_picked)
            ttk.Entry(colorbar, textvariable=self.vars["stamp_color"], width=10).pack(side="left", padx=6)
            row += 1

            ttk.Label(frm, text="Размер шрифта / интерлиньяж").grid(row=row, column=0, sticky="w", pady=2)
            fontbar = ttk.Frame(frm)
            fontbar.grid(row=row, column=1, sticky="w", padx=6)
            self.vars["stamp_font_size"] = tk.StringVar(value=str(self.cfg.get("stamp_font_size", 8)))
            self.vars["stamp_leading"] = tk.StringVar(value=str(self.cfg.get("stamp_leading", 10)))
            ttk.Spinbox(fontbar, from_=6, to=12, width=4,
                        textvariable=self.vars["stamp_font_size"]).pack(side="left", padx=2)
            ttk.Spinbox(fontbar, from_=8, to=16, width=4,
                        textvariable=self.vars["stamp_leading"]).pack(side="left", padx=2)
            row += 1

            box = self.cfg.get("stamp_box", [36, 36, 240, 120])
            ttk.Label(frm, text="Позиция X/Y, размер Ш×В (пт)").grid(row=row, column=0, sticky="w", pady=2)
            boxbar = ttk.Frame(frm)
            boxbar.grid(row=row, column=1, sticky="w", padx=6)
            for var, val in (("box_x", box[0]), ("box_y", box[1]),
                             ("box_w", box[2] - box[0]), ("box_h", box[3] - box[1])):
                self.vars[var] = tk.StringVar(value=str(val))
                ttk.Spinbox(boxbar, from_=0, to=842, width=5,
                            textvariable=self.vars[var]).pack(side="left", padx=2)
            row += 1

            btns = ttk.Frame(frm)
            btns.grid(row=row, column=0, columnspan=2, sticky="w", pady=10)
            ttk.Button(btns, text="Сохранить настройки", command=self.save_settings).pack(side="left")
            ttk.Label(btns, text="Изменили ФИО/организацию? Пересоздайте сертификат.",
                      foreground="#7A1F1F").pack(side="left", padx=10)

        # ------------------------- вкладка «Сертификат» --------------------
        def _build_cert_tab(self):
            frm = ttk.Frame(self.tab_cert, padding=10)
            frm.pack(fill="both", expand=True)
            self.cert_labels = {}
            rows = [("cn", "Владелец"), ("org", "Организация"),
                    ("serial", "Серийный номер"), ("from", "Действует с (UTC)"),
                    ("to", "Действует до (UTC)"), ("days_left", "Осталось дней"),
                    ("fingerprint", "Отпечаток SHA-256")]
            for i, (key, title) in enumerate(rows):
                ttk.Label(frm, text=title + ":", font=("TkDefaultFont", 9, "bold")).grid(
                    row=i, column=0, sticky="nw", pady=2)
                lbl = ttk.Label(frm, text="—", wraplength=620, font=("Consolas", 9))
                lbl.grid(row=i, column=1, sticky="w", padx=8, pady=2)
                self.cert_labels[key] = lbl

            btns = ttk.Frame(frm)
            btns.grid(row=7, column=0, columnspan=2, sticky="w", pady=12)
            ttk.Button(btns, text="Создать сертификат",
                       command=self.generate_cert_clicked).pack(side="left", padx=2)
            ttk.Button(btns, text="Открыть папку cert",
                       command=lambda: open_in_file_manager(common.cert_path(self.cfg).parent)).pack(side="left", padx=2)
            ttk.Button(btns, text="Открыть папку trust",
                       command=lambda: open_in_file_manager(common.trust_dir(self.cfg))).pack(side="left", padx=2)
            self.cert_hint = ttk.Label(frm, text="", foreground="#7A1F1F", wraplength=720)
            self.cert_hint.grid(row=8, column=0, columnspan=2, sticky="w")
            ttk.Label(frm, text="Папка trust/: сюда кладите PEM-сертификаты контрагентов — "
                                "их подписи тоже будут проверяться как доверенные.",
                      wraplength=720, foreground="#555").grid(row=9, column=0, columnspan=2, sticky="w", pady=4)

        # ------------------------- вкладка «Журнал» ------------------------
        def _build_journal_tab(self):
            frm = ttk.Frame(self.tab_journal, padding=8)
            frm.pack(fill="both", expand=True)
            cols = ("id", "ts", "action", "actor", "input", "result")
            self.tree = ttk.Treeview(frm, columns=cols, show="headings", height=18)
            heads = {"id": ("#", 40), "ts": ("Время (UTC)", 150),
                     "action": ("Действие", 110), "actor": ("Пользователь", 100),
                     "input": ("Файл", 420), "result": ("Итог", 70)}
            for c, (t, w) in heads.items():
                self.tree.heading(c, text=t)
                self.tree.column(c, width=w, anchor="w")
            sb = ttk.Scrollbar(frm, orient="vertical", command=self.tree.yview)
            self.tree.configure(yscrollcommand=sb.set)
            self.tree.pack(side="left", fill="both", expand=True)
            sb.pack(side="left", fill="y")

            right = ttk.Frame(frm, padding=6)
            right.pack(side="right", fill="y")
            self.chain_var = tk.StringVar(value="Цепочка: —")
            ttk.Label(right, textvariable=self.chain_var, wraplength=160,
                      font=("TkDefaultFont", 9, "bold")).pack(anchor="n", pady=4)
            ttk.Button(right, text="Обновить", command=self.refresh_journal).pack(anchor="n", pady=2)
            ttk.Button(right, text="Экспорт в CSV…", command=self.export_journal).pack(anchor="n", pady=2)
            ttk.Label(right, text="Каждая запись содержит хэш\nпредыдущей: подчистить\nисторию незаметно нельзя.",
                      foreground="#555", wraplength=150).pack(anchor="n", pady=10)

        # ----------------------------- служебное ---------------------------
        def _startup_status(self):
            days = common.days_until_expiry(self.cfg)
            if days is None:
                self.status_var.set("Сертификат не создан — вкладка «Сертификат»")
            elif days <= 30:
                self.status_var.set("⚠ Сертификат истекает через %d дн.!" % days)
            else:
                self.status_var.set("Готово. Сертификат действует ещё %d дн." % days)

        def _preset_picked(self, _evt=None):
            self.vars["stamp_color"].set(COLOR_PRESETS[self.color_combo.get()])

        def append_log(self, text: str):
            self.log.configure(state="normal")
            self.log.insert("end", text)
            self.log.see("end")
            self.log.configure(state="disabled")

        def set_busy(self, busy: bool):
            self.busy = busy

        def run_job(self, module_name: str, argv: list, on_done=None, needs_password=False):
            """Выполняет задачу нашего модуля В ЭТОМ ЖЕ процессе (дружит с .exe),
            вывод перенаправляется в журнал, SystemExit → код возврата."""
            if self.busy:
                messagebox.showinfo("Подождите", "Идёт другая операция.")
                return
            pw = None
            if needs_password:
                pw = self.ensure_password()
                if pw is None:  # отмена / локаут
                    return
            self.set_busy(True)
            self.append_log("\n")

            def work():
                import importlib
                import traceback

                class QueueWriter:
                    def write(_, s):
                        if s:
                            self.q.put(("log", s))

                    def flush(_):
                        pass

                code = 0
                old_out, old_err = sys.stdout, sys.stderr
                old_argv = list(sys.argv)
                old_cwd = os.getcwd()
                old_env = os.environ.get("ESIGN_KEY_PASSWORD")
                writer = QueueWriter()
                try:
                    sys.stdout = sys.stderr = writer
                    if pw is not None:
                        os.environ["ESIGN_KEY_PASSWORD"] = pw  # тот же процесс — безопасно
                    sys.argv = [module_name, *argv]
                    os.chdir(DATA_DIR)  # относительные пути (demo.pdf и т.п.) — в профиль
                    mod = importlib.import_module(module_name)
                    try:
                        mod.main()
                    except SystemExit as e:
                        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
                except Exception:
                    code = 1
                    sys.stdout = writer
                    traceback.print_exc()
                finally:
                    sys.stdout, sys.stderr = old_out, old_err
                    sys.argv = old_argv
                    os.chdir(old_cwd)
                    if old_env is None:
                        os.environ.pop("ESIGN_KEY_PASSWORD", None)
                    else:
                        os.environ["ESIGN_KEY_PASSWORD"] = old_env
                self.q.put(("done", (code, on_done)))

            threading.Thread(target=work, daemon=True).start()

        def _poll_queue(self):
            try:
                while True:
                    kind, payload = self.q.get_nowait()
                    if kind == "log":
                        self.append_log(payload)
                    elif kind == "done":
                        code, on_done = payload
                        self.set_busy(False)
                        self.append_log("— завершено, код %d —\n" % code)
                        self.refresh_journal()
                        if on_done:
                            on_done(code)
            except queue.Empty:
                pass
            self.after(100, self._poll_queue)

        # ----------------------- пароль в памяти ---------------------------
        def ensure_password(self, force_prompt=False) -> str | None:
            # локаут после серии неверных попыток (экспоненциальная пауза)
            if time.time() < self._pw_locked_until:
                left = int(self._pw_locked_until - time.time())
                messagebox.showwarning(
                    "Локаут", "Слишком много неверных попыток.\n"
                    "Повторите через %d сек." % left)
                return None
            if not force_prompt and self._pw.is_set() and time.time() < self._pw_until:
                self._pw_until = time.time() + PASSWORD_TTL
                return self._pw.get()
            p = simpledialog.askstring(
                "Пароль ключа",
                "Пароль приватного ключа.\n"
                "Хранится только в памяти приложения, %d минут.\n"
                "(пусто — если ключ создавался без пароля)" % (PASSWORD_TTL // 60),
                show="*", parent=self)
            if p is None:
                return None
            # быстрая проверка, что пароль подходит (ключ живёт в cert.pfx)
            try:
                from cryptography.hazmat.primitives.serialization import pkcs12
                pp = common.pfx_path(self.cfg)
                if pp.exists():
                    key, _cert, _cas = pkcs12.load_key_and_certificates(
                        pp.read_bytes(), password=p.encode() or None)
                    if key is None:
                        raise ValueError("no key")
            except Exception:  # noqa: BLE001
                self._pw_fails += 1
                if self._pw_fails >= 3:
                    pause = min(600, 30 * (2 ** (self._pw_fails - 3)))
                    self._pw_locked_until = time.time() + pause
                    messagebox.showerror(
                        "Локаут", "Неверный пароль (%d-я попытка).\n"
                        "Приложение заблокировано на %d сек." % (self._pw_fails, pause))
                else:
                    messagebox.showerror("Пароль", "Неверный пароль ключа.")
                return None
            self._pw_fails = 0
            self._pw.set(p)
            self._pw_until = time.time() + PASSWORD_TTL
            safe = " (Rust-сейф: заблокирован в ОЗУ, автозануление)" if self._pw.secure else ""
            self.status_var.set("Пароль принят; забудется через %d минут.%s"
                                % (PASSWORD_TTL // 60, safe))
            return p

        def forget_password(self):
            self._pw.clear()
            self._pw_until = 0
            self._sign_ops = 0
            self.status_var.set("Пароль забыт.")

        def _count_sign_op(self):
            """Анти-массовое злоупотребление: каждые 20 подписей — пароль заново."""
            self._sign_ops += 1
            if self._sign_ops >= 20:
                self._sign_ops = 0
                self._pw.clear()
                self.status_var.set("20 подписей подряд — пароль будет запрошен заново.")

        # ----------------------------- действия ----------------------------
        def _need_cert(self) -> bool:
            if not common.pfx_path(self.cfg).exists():
                messagebox.showwarning(
                    "Нет сертификата",
                    "Сначала создайте сертификат (вкладка «Сертификат»).")
                return True
            return False

        def _confirm_signing(self, src_p: Path) -> bool:
            """Диалог «вы подписываете именно это?»: файл, размер, страницы,
            SHA-256 и предупреждение об активном содержимом."""
            try:
                size_kb = src_p.stat().st_size / 1024
            except OSError:
                return False
            sha = common.sha256_file(src_p)
            pages = "?"
            try:
                import pymupdf
                with pymupdf.open(str(src_p)) as d:
                    pages = str(d.page_count)
            except Exception:  # noqa: BLE001
                pass
            flags = common.scan_pdf(src_p)
            text = ("Файл     : %s\n"
                    "Размер   : %.1f КБ\n"
                    "Страниц  : %s\n"
                    "SHA-256  : %s…\n" % (src_p.name, size_kb, pages, sha[:32]))
            if flags:
                text += ("\n⚠ ДОКУМЕНТ СОДЕРЖИТ АКТИВНЫЕ ЭЛЕМЕНТЫ: %s\n"
                         "Подписывая, вы подтверждаете и их поведение!\n" % ", ".join(flags))
            text += "\nПодписать этот документ?"
            ok = messagebox.askokcancel("Подтверждение подписания", text,
                                        icon="warning" if flags else "info")
            if ok and flags:
                self._allow_active_once = True
            return ok

        def _sign_pdf_path(self, src_p: Path, dst_p: Path):
            if not self._confirm_signing(src_p):
                self.append_log("(отменено пользователем)\n")
                return
            argv = [str(src_p), str(dst_p)]
            if self.invisible_var.get():
                argv.append("--invisible")
            if getattr(self, "_allow_active_once", False):
                argv.append("--allow-active")
                self._allow_active_once = False

            def done(code):
                if code == 0:
                    self._count_sign_op()
                    self.last_signed = dst_p
                    self.render_preview(dst_p)
                    self.status_var.set("Подписано: " + str(dst_p))
                elif code == 5:
                    messagebox.showwarning(
                        "Активное содержимое",
                        "Подписание отклонено: документ содержит активные элементы.")
                else:
                    messagebox.showerror("Ошибка", "Подписание не удалось — см. журнал.")
            self.run_job("sign_pdf", argv, done, needs_password=True)

        def sign_pdf_dialog(self):
            if self._need_cert():
                return
            src = filedialog.askopenfilename(title="Выберите PDF",
                                             filetypes=[("PDF", "*.pdf")])
            if not src:
                return
            src_p = Path(src)
            self.append_log("\n>>> Подписание %s\n" % src_p.name)
            self._sign_pdf_path(src_p, src_p.with_name(src_p.stem + "_signed.pdf"))

        def sign_batch_dialog(self):
            if self._need_cert():
                return
            folder = filedialog.askdirectory(title="Папка с PDF")
            if not folder:
                return
            self.append_log("\n>>> Пакетное подписание: %s\n" % folder)
            argv = [folder]
            if self.invisible_var.get():
                argv.append("--invisible")

            def done(code):
                if code == 0:
                    self._count_sign_op()
                    self.status_var.set("Пакет готов: " + folder + "/signed")
                else:
                    messagebox.showerror("Ошибка", "Есть неподписанные файлы — см. журнал.")
            self.run_job("sign_batch", argv, done, needs_password=True)

        def sign_file_dialog(self):
            if self._need_cert():
                return
            src = filedialog.askopenfilename(title="Выберите файл")
            if not src:
                return
            self.append_log("\n>>> Подписание файла %s\n" % Path(src).name)

            def done_file(code):
                if code == 0:
                    self._count_sign_op()
                    self.status_var.set("Подпись: " + src + ".sig")
                else:
                    self.status_var.set("Ошибка")
            self.run_job("sign_file", [src], done_file, needs_password=True)

        def verify_pdf_dialog(self):
            src = filedialog.askopenfilename(title="Выберите подписанный PDF",
                                             filetypes=[("PDF", "*.pdf")])
            if not src:
                return
            self.append_log("\n>>> Проверка %s\n" % Path(src).name)

            def done(code):
                if code == 0:
                    if messagebox.askyesno("Проверка пройдена",
                                           "Подпись верна, документ не изменялся.\n\n"
                                           "Сохранить PDF-отчёт о проверке?"):
                        dst = filedialog.asksaveasfilename(
                            defaultextension=".pdf", filetypes=[("PDF", "*.pdf")],
                            initialfile="отчёт_о_проверке.pdf")
                        if dst:
                            self.run_job("verify_pdf", [src, "--report", dst],
                                         lambda c: self.status_var.set(
                                             "Отчёт сохранён: " + dst if c == 0 else "Ошибка отчёта"))
                else:
                    messagebox.showwarning("Проверка не пройдена",
                                           "См. подробности в журнале.")
            self.run_job("verify_pdf", [src], done)

        def install_deps(self):
            self.append_log("\n>>> pip install -r requirements.txt\n")
            proc = subprocess.Popen(
                [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"],
                cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace")
            out, _ = proc.communicate()
            self.append_log(out)
            self.status_var.set("Зависимости установлены" if proc.returncode == 0
                                else "Ошибка установки")

        def generate_cert_clicked(self):
            if common.cert_path(self.cfg).exists():
                if not messagebox.askyesno(
                        "Пересоздать сертификат?",
                        "Существующий ключ будет заменён (старая папка сохранится "
                        "как cert_archive_…).\n\nПродолжить?"):
                    return
            pw = simpledialog.askstring(
                "Пароль нового ключа",
                "Придумайте пароль приватного ключа.\n"
                "Он НЕ сохраняется в файлах — запомните его!\n"
                "(пусто — ключ без пароля, не рекомендуется)",
                show="*", parent=self)
            if pw is None:
                return
            self._pw.set(pw)
            self._pw_until = time.time() + PASSWORD_TTL
            self.append_log("\n>>> Генерация ключа и сертификата\n")

            def done(code):
                self.cfg = common.load_config()
                self.refresh_cert_tab()
                self._startup_status()
                if code == 0:
                    self.nb.select(self.tab_cert)
                    self.status_var.set("Сертификат создан")
                else:
                    messagebox.showerror("Ошибка", "См. журнал.")
            self.run_job("generate_cert", [], done, needs_password=True)

        def _on_drop(self, event):
            if self._need_cert():
                return
            files = self.tk.splitlist(event.data)
            for f in files:
                p = Path(f)
                if not p.exists():
                    continue
                self.append_log("\n>>> (перетащено) %s\n" % p.name)
                if p.suffix.lower() == ".pdf":
                    self._sign_pdf_path(p, p.with_name(p.stem + "_signed.pdf"))
                else:
                    self.run_job("sign_file", [str(p)], None, needs_password=True)
                break  # по одному за раз — пароль не выкидывать стопку диалогов

        # --------------------------- настройки -----------------------------
        def save_settings(self):
            try:
                cfg = common.load_config()
                for key, var in self.vars.items():
                    if key.startswith("box_"):
                        continue
                    val = var.get().strip()
                    if key == "valid_days":
                        val = int(val or 730)
                    elif key in ("stamp_font_size", "stamp_leading"):
                        val = int(val)
                        if not (6 <= val <= 16):
                            raise ValueError("Размер шрифта/интервал: 6–16")
                    elif key == "stamp_color":
                        common.hex_rgb(val)  # проверка формата, вернёт исключение
                    elif key in ("tsa_url", "verify_url") and val and not re.match(r"^https?://", val):
                        raise ValueError("URL должен начинаться с http(s)://")
                    cfg[key] = val
                for key, bv in self.vars_bool.items():
                    cfg[key] = bool(bv.get())

                x, y = int(self.vars["box_x"].get()), int(self.vars["box_y"].get())
                w, h = int(self.vars["box_w"].get()), int(self.vars["box_h"].get())
                if w < 60 or h < 40:
                    raise ValueError("Рамка слишком маленькая (мин. 60×40 пт)")
                if x + w > 595 or y + h > 842:
                    if not messagebox.askokcancel(
                            "Рамка за краем страницы?",
                            "Рамка выходит за пределы A4 (595×842 пт).\nСохранить всё равно?"):
                        return
                cfg["stamp_box"] = [x, y, x + w, y + h]
                cfg["invisible_signature"] = self.invisible_var.get() or cfg["invisible_signature"]

                common.save_config(cfg)
                self.cfg = cfg
                self.append_log("\n>>> Настройки сохранены\n")
                self.status_var.set("Настройки сохранены")
            except (ValueError, json.JSONDecodeError) as e:
                messagebox.showerror("Ошибка настроек", str(e))

        # --------------------------- сертификат ----------------------------
        def refresh_cert_tab(self):
            info = get_cert_info(self.cfg)
            if info is None:
                for lbl in self.cert_labels.values():
                    lbl.configure(text="—")
                self.cert_hint.configure(
                    text="Сертификат ещё не создан — нажмите «Создать сертификат».")
                return
            for key, lbl in self.cert_labels.items():
                lbl.configure(text=str(info.get(key, "—")))
            days = info["days_left"]
            if days is not None and days <= 30:
                self.cert_labels["days_left"].configure(foreground="#B00000")
                self.cert_hint.configure(
                    text="⚠ Ключ истекает через %d дн. — обновите его "
                         "(см. KEY_LIFECYCLE.md, раздел «Обновление»)." % days)
            else:
                self.cert_hint.configure(text="PFX для импорта в Windows: " +
                                         str(common.pfx_path(self.cfg)))

        # --------------------------- журнал --------------------------------
        def refresh_journal(self):
            for item in self.tree.get_children():
                self.tree.delete(item)
            try:
                audit = common.Audit()
                rows = audit.rows(300)
                ok, total = audit.verify_chain()
                self.chain_var.set("Цепочка: ЦЕЛОСТНА (%d записей)" % total if ok
                                   else "ЦЕПОЧКА НАРУШЕНА! (%d записей)" % total)
            except Exception:  # noqa: BLE001
                return
            for (rid, ts, action, actor, inp, _out, _sig, result, _extra) in rows:
                self.tree.insert("", "end", values=(
                    rid, ts, action, actor, Path(inp).name if inp else "—", result))

        def export_journal(self):
            dst = filedialog.asksaveasfilename(defaultextension=".csv",
                                               filetypes=[("CSV", "*.csv")],
                                               initialfile="журнал_подписей.csv")
            if dst:
                common.Audit().export_csv(Path(dst))
                self.status_var.set("Журнал экспортирован: " + dst)

        # ------------------------- предпросмотр ----------------------------
        def preview_stamp(self):
            if self._need_cert():
                return
            demo = DATA_DIR / "demo.pdf"
            signed = DATA_DIR / "demo_signed.pdf"
            self.append_log("\n>>> Обновление предпросмотра\n")

            def after_sign(code):
                if code == 0:
                    self.render_preview(signed)

            argv = [str(demo), str(signed)]
            if self.invisible_var.get():
                self.append_log("! Включена невидимая подпись — штампа в превью не будет.\n")

            if demo.exists():
                self.run_job("sign_pdf", argv, after_sign, needs_password=True)
            else:
                def after_demo(code):
                    if code == 0:
                        self.run_job("sign_pdf", argv, after_sign, needs_password=True)
                self.run_job("make_demo_pdf", [], after_demo)

        def render_preview(self, pdf_path: Path):
            try:
                import pymupdf
            except ImportError:
                self.append_log("! Для предпросмотра нужен pymupdf: pip install pymupdf\n")
                return
            try:
                doc = pymupdf.open(str(pdf_path))
                page = doc[0]
                x0, y0, x1, y1 = self.cfg.get("stamp_box", [36, 36, 240, 120])
                x1 = max(x1, x0 + 160)  # QR-штамп шире
                ph = page.rect.height
                clip = pymupdf.Rect(x0 - 8, ph - y1 - 8, min(x1 + 8, page.rect.width), ph - y0 + 8)
                pix = page.get_pixmap(matrix=pymupdf.Matrix(3, 3), clip=clip)
                img = tk.PhotoImage(data=base64.b64encode(pix.tobytes("png")))
                self._preview_img = img
                self.preview.configure(image=img, text="")
            except Exception as e:  # noqa: BLE001
                self.append_log("! Не удалось отрисовать предпросмотр: %s\n" % e)

    app = ESignApp()
    app.mainloop()


def smoke_test() -> int:
    """Безоконный автотест собранного приложения: профиль → ключ → подпись → проверка.
    Запуск: esign --smoke   (код 0 = всё работает)."""
    print("[smoke] DATA_DIR:", DATA_DIR)
    cfg = common.load_config()  # создаёт DATA_DIR и копии config при первом запуске
    print("[smoke] config ok, путей данных ok:", (DATA_DIR / "config.json").exists())

    os.environ["ESIGN_KEY_PASSWORD"] = ""  # тестовый ключ без пароля
    steps = [("make_demo_pdf", ["smoke_demo.pdf"])]
    if not common.cert_path(cfg).exists():
        steps.append(("generate_cert", []))
    steps += [
        ("sign_pdf", ["smoke_demo.pdf", "smoke_signed.pdf"]),
        ("verify_pdf", ["smoke_signed.pdf"]),
        ("sign_file", ["smoke_demo.pdf"]),
        ("sign_batch", ["."]),
    ]
    for module, argv in steps:
        import importlib
        old_argv = list(sys.argv)
        old_cwd = os.getcwd()
        try:
            sys.argv = [module, *argv]
            os.chdir(DATA_DIR)
            code = 0
            try:
                importlib.import_module(module).main()
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        finally:
            sys.argv = old_argv
            os.chdir(old_cwd)
        print("[smoke] %s -> код %d" % (module, code))
        if code != 0:
            print("[smoke] ПРОВАЛ на шаге", module)
            return 1
    ok, total = common.Audit().verify_chain()
    print("[smoke] цепочка журнала:", "OK" if ok else "НАРУШЕНА", total)
    print("[smoke] Rust-сейф для паролей:",
          "АКТИВЕН (mlock+zeroize)" if common.HAVE_SECURE_MEM else "нет (fallback)")
    if common.HAVE_SECURE_MEM:
        h = common.SecretHolder()
        h.set("smoke-pw")
        assert h.get() == "smoke-pw" and h.secure
        h.clear()
        assert h.get() is None
        print("[smoke] Rust-сейф: set/get/wipe — OK")
    print("[smoke] ГОТОВО — приложение работоспособно.")
    return 0 if ok else 1


if __name__ == "__main__":
    if "--smoke" in sys.argv[1:]:
        sys.exit(smoke_test())
    main()
