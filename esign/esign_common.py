#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
esign_common.py — общие функции проекта:
  * загрузка config.json
  * безопасное получение пароля ключа (stdin-канал / getpass; НЕ из файла)
  * append-only журнал подписей SQLite с хэш-цепочкой (tamper-evident)
  * сканер активного содержимого PDF перед подписанием
  * локальный список отзыва сертификатов
  * отпечатки сертификатов, доверенные корни (trust/)
  * SecretHolder — пароль в ОЗУ: Rust-сейф (mlock+zeroize), если собран
"""
import getpass
import hashlib
import json
import os
import re
import shutil
import socket
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

# --- опциональный Rust-модуль «сейф» для секретов в памяти (гибрид PyO3) ---
try:
    import esign_secrets as _rs
    HAVE_SECURE_MEM = True
except ImportError:
    _rs = None
    HAVE_SECURE_MEM = False


class SecretHolder:
    """Держатель пароля в памяти процесса.

    Если собран Rust-модуль ``esign_secrets`` (исходники в esign_secrets_rs/),
    секрет хранится в буфере, заблокированном в ОЗУ (mlock/VirtualLock —
    не попадёт в файл подкачки) и зануляемом при clear(). Иначе — обычная
    строка Python (уязвима к копиям в куче CPython — честно отмечаем тут).
    Интерфейс: set()/get()/clear()/is_set(), флаг .secure.
    """

    __slots__ = ("_blob", "_plain")

    def __init__(self) -> None:
        self._blob = None
        self._plain: str | None = None

    @property
    def secure(self) -> bool:
        """True, если секрет лежит в Rust-сейфе (locked + zeroize)."""
        return self._blob is not None

    def set(self, secret: str) -> None:
        self.clear()
        if _rs is not None:
            try:
                self._blob = _rs.SecureBlob(secret.encode("utf-8"))
                return
            except Exception:  # noqa: BLE001 — сбой сейфа не должен мешать
                self._blob = None
        self._plain = secret

    def get(self) -> str | None:
        if self._blob is not None:
            return self._blob.unlock().decode("utf-8")
        return self._plain

    def clear(self) -> None:
        if self._blob is not None:
            self._blob.wipe()
        self._blob = None
        self._plain = None

    def is_set(self) -> bool:
        return self._blob is not None or self._plain is not None


# Каталог упакованных ресурсов (внутри .exe — sys._MEIPASS, иначе папка проекта)
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", HERE)).resolve()


def _resolve_data_dir() -> Path:
    """Рабочие данные (ключ, конфиг, журнал). В обычном запуске — папка
    проекта; в .exe — профиль пользователя (Program Files не для записи)."""
    if getattr(sys, "frozen", False):
        if sys.platform.startswith("win"):
            base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
            return Path(base) / "ESign"
        return Path.home() / ".esign"
    return HERE


DATA_DIR = _resolve_data_dir()
CONFIG_PATH = DATA_DIR / "config.json"
AUDIT_DB = DATA_DIR / "audit.db"
REVOKED_FILE = DATA_DIR / "revoked_fingerprints.txt"


def ensure_data_dir() -> Path:
    """Создаёт DATA_DIR и при первом запуске копирует файлы по умолчанию
    из ресурсов пакета (config.json, документация)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for fname in ("config.json", "README.md", "KEY_LIFECYCLE.md"):
        target = DATA_DIR / fname
        if not target.exists():
            src = BUNDLE_DIR / fname
            if src.exists():
                shutil.copy2(src, target)
    (DATA_DIR / "trust").mkdir(exist_ok=True)
    return DATA_DIR

REVOKED_TEMPLATE = """# Локальный список отзыва сертификатов (revoked_fingerprints.txt)
# Одна строка = один отпечаток SHA-256 сертификата в ВЕРХНЕМ регистре,
# без пробелов (64 hex-символа). Строки с # — комментарии.
#
# Когда ключ скомпрометирован (см. KEY_LIFECYCLE.md):
#   1) впишите его отпечаток сюда одной строкой;
#   2) после этого verify_pdf.py будет помечать подписи этим ключом
#      как «ОТОЗВАН» и возвращать код 2.
#
# Пример:
# F3A1...B7  <- не, валидный формат: 64 символа подряд, без пробелов
"""


# ----------------------------- конфигурация ------------------------------
def load_config() -> dict:
    if not CONFIG_PATH.exists():
        ensure_data_dir()  # первый запуск .exe: кладём config по умолчанию
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def save_config(cfg: dict) -> None:
    CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")


def cert_path(cfg) -> Path:
    return DATA_DIR / cfg["output_dir"] / "cert.pem"


def pfx_path(cfg) -> Path:
    return DATA_DIR / cfg["output_dir"] / "cert.pfx"


def key_path(cfg) -> Path:  # совместимость: ключ живёт в cert.pfx
    return pfx_path(cfg)


def trust_dir(cfg) -> Path:
    d = DATA_DIR / "trust"
    d.mkdir(exist_ok=True)
    return d


# ------------------------------ утилиты ----------------------------------
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def fp_grouped(fp_hex: str) -> str:
    return " ".join(fp_hex[i:i + 4] for i in range(0, len(fp_hex), 4))


def hex_rgb(value: str) -> tuple:
    s = value.strip().lstrip("#")
    if not re.fullmatch(r"[0-9A-Fa-f]{6}", s):
        raise ValueError("Цвет должен быть #RRGGBB, а не %r" % value)
    return tuple(int(s[i:i + 2], 16) / 255 for i in (0, 2, 4))


def secure_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Запись файла с приватными правами (rwx только владельцу).
    На POSIX — chmod; на Windows chmod почти ни на что не влияет, но не мешает."""
    path.write_bytes(data)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def own_cert(cfg):
    if not cert_path(cfg).exists():
        return None
    from cryptography import x509
    return x509.load_pem_x509_certificate(cert_path(cfg).read_bytes())


def own_fingerprint(cfg) -> str | None:
    c = own_cert(cfg)
    if c is None:
        return None
    from cryptography.hazmat.primitives import hashes
    return c.fingerprint(hashes.SHA256()).hex().upper()


def days_until_expiry(cfg) -> int | None:
    c = own_cert(cfg)
    if c is None:
        return None
    return (c.not_valid_after_utc - datetime.now(timezone.utc)).days


# ----------------- сканер активного содержимого PDF -----------------------
PDF_ACTIVE_KEYS = ("/JavaScript", "/JS", "/Launch", "/AA", "/RichMedia",
                   "/EmbeddedFiles", "/OpenAction", "/URI")


def scan_pdf(path: Path) -> list[str]:
    """Ищет активные элементы в объектах PDF. Подписывать документ с
    JavaScript/автозапуском — риск: предупреждаем заранее."""
    import pymupdf
    found = set()
    doc = pymupdf.open(str(path))
    try:
        for x in range(1, doc.xref_length()):
            try:
                src = doc.xref_object(x, compressed=True)
            except Exception:  # noqa: BLE001
                continue
            for key in PDF_ACTIVE_KEYS:
                if key in src:
                    found.add(key)
    finally:
        doc.close()
    return sorted(found)


# ----------------- локальный список отзыва --------------------------------
def load_revoked() -> set[str]:
    """Множество отозванных отпечатков из revoked_fingerprints.txt."""
    revoked = set()
    if not REVOKED_FILE.exists():
        secure_write(REVOKED_FILE, REVOKED_TEMPLATE.encode("utf-8"), 0o644)
    for raw in REVOKED_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fp = line.replace(" ", "").upper()
        if re.fullmatch(r"[0-9A-F]{64}", fp):
            revoked.add(fp)
    return revoked


# ------------------------- пароль приватного ключа ------------------------
# Пароль НЕ хранится в config.json. Порядок получения:
#   1) переменная окружения ESIGN_KEY_PASSWORD (обратная совместимость)
#   2) одна строка из stdin — так приложение передаёт её по закрытому каналу
#      (переменные окружения процесса читаемы извне, stdin — нет)
#   3) интерактивный ввод (CLI)
# Пустой пароль = ключ без шифрования (не рекомендуется).
def key_password(confirm: bool = False, purpose: str = "подписание") -> bytes | None:
    env = os.environ.get("ESIGN_KEY_PASSWORD")
    if env is not None and env != "":
        return env.encode("utf-8")
    if env == "":
        return None
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if line == "":
            print(
                "ОШИБКА: передайте пароль через stdin (одной строкой)\n"
                "или запускайте скрипт из интерактивной консоли.",
                file=sys.stderr,
            )
            raise SystemExit(3)
        return line.rstrip("\r\n").encode("utf-8") or None
    p1 = getpass.getpass(
        "Пароль приватного ключа (%s; Enter — если ключ без пароля): " % purpose)
    if confirm and p1:
        p2 = getpass.getpass("Повторите пароль: ")
        if p1 != p2:
            print("ОШИБКА: пароли не совпадают.", file=sys.stderr)
            raise SystemExit(3)
    return p1.encode("utf-8") if p1 else None


def check_password_strength(pw: str) -> list[str]:
    """Мягкие предупреждения о слабом пароле."""
    warnings = []
    if len(pw) < 10:
        warnings.append("короче 10 символов")
    if pw.lower() in ("password", "12345678", "qwerty123", "пароль"):
        warnings.append("словарный пароль")
    if pw.isdigit():
        warnings.append("только цифры")
    classes = sum(bool(re.search(p, pw))
                  for p in (r"[a-zа-я]", r"[A-ZА-Я]", r"\d", r"[^0-9A-Za-zА-Яа-я]"))
    if classes < 3:
        warnings.append("мало разнообразия (буквы/регистр/цифры/символы)")
    return warnings


# -------------- append-only журнал с хэш-цепочкой (SQLite) -----------------
class Audit:
    """Каждая запись содержит row_hash = SHA-256(prev_hash + все поля записи).
    Подчистить или подменить середину истории невозможно незаметно:
    verify_chain() это обнаруживает. Кроссплатформенный аналог chattr +a."""

    GENESIS = "0" * 64

    def __init__(self, db_path: Path = AUDIT_DB):
        self.db_path = db_path
        with self._connect() as con:
            con.execute("""
                CREATE TABLE IF NOT EXISTS events(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT, host TEXT,
                    input_path TEXT, input_sha256 TEXT,
                    output_path TEXT, sig_sha256 TEXT,
                    cert_fingerprint TEXT,
                    result TEXT, extra TEXT,
                    prev_hash TEXT, row_hash TEXT
                )""")
            cols = {r[1] for r in con.execute("PRAGMA table_info(events)")}
            if "prev_hash" not in cols:
                con.execute("ALTER TABLE events ADD COLUMN prev_hash TEXT")
                con.execute("ALTER TABLE events ADD COLUMN row_hash TEXT")
                self._backfill(con)
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass

    def _connect(self):
        return sqlite3.connect(str(self.db_path))

    def _backfill(self, con) -> None:
        """Старые записи (без хэшей) пронумеруем цепочкой задним числом."""
        rows = list(con.execute(
            "SELECT id,ts,action,actor,host,input_path,input_sha256,output_path,"
            "sig_sha256,cert_fingerprint,result,extra FROM events ORDER BY id"))
        prev = self.GENESIS
        for r in rows:
            rh = self._hash_row(prev, r[1:])
            con.execute("UPDATE events SET prev_hash=?, row_hash=? WHERE id=?",
                        (prev, rh, r[0]))
            prev = rh

    @staticmethod
    def _hash_row(prev_hash: str, fields) -> str:
        payload = prev_hash + "|" + "|".join("" if f is None else str(f) for f in fields)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest().upper()

    def log(self, action: str, input_path: str = "", output_path: str = "",
            sig_sha256: str = "", result: str = "ok", extra: str = "",
            cfg: dict | None = None) -> None:
        try:
            actor = getpass.getuser()
        except Exception:  # noqa: BLE001
            actor = "?"
        in_hash = ""
        p = Path(input_path) if input_path else None
        if p and p.exists() and p.is_file():
            try:
                in_hash = sha256_file(p)
            except OSError:
                pass
        fp = own_fingerprint(cfg) if cfg else None
        fields = (datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  action, actor, socket.gethostname(), input_path, in_hash,
                  output_path, sig_sha256, fp or "", result,
                  # пароль сюда НИКОГДА не попадает — см. регресс-тест ниже
                  extra)
        with self._connect() as con:
            prev_row = con.execute(
                "SELECT row_hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            prev = prev_row[0] if prev_row and prev_row[0] else self.GENESIS
            rh = self._hash_row(prev, fields)
            con.execute(
                "INSERT INTO events(ts,action,actor,host,input_path,input_sha256,"
                "output_path,sig_sha256,cert_fingerprint,result,extra,prev_hash,row_hash)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", fields + (prev, rh))

    def verify_chain(self) -> tuple[bool, int]:
        """(целостна, число_записей). Возвращает False при первой битой записи."""
        with self._connect() as con:
            rows = list(con.execute(
                "SELECT ts,action,actor,host,input_path,input_sha256,output_path,"
                "sig_sha256,cert_fingerprint,result,extra,prev_hash,row_hash"
                " FROM events ORDER BY id"))
        prev = self.GENESIS
        for ts_a, *rest in rows:
            extras, prev_h, row_h = rest[:-2], rest[-2], rest[-1]
            if prev_h != prev or self._hash_row(prev, (ts_a, *extras)) != row_h:
                return False, len(rows)
            prev = row_h
        return True, len(rows)

    def rows(self, limit: int = 300):
        with self._connect() as con:
            cur = con.execute(
                "SELECT id, ts, action, actor, input_path, output_path,"
                " sig_sha256, result, extra FROM events ORDER BY id DESC LIMIT ?",
                (limit,))
            return cur.fetchall()

    def export_csv(self, path: Path) -> None:
        import csv
        with self._connect() as con, open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["id", "ts_utc", "action", "actor", "host", "input",
                        "input_sha256", "output", "sig_sha256", "cert_fp", "result",
                        "extra", "row_hash"])
            for row in con.execute(
                    "SELECT id,ts,action,actor,host,input_path,input_sha256,output_path,"
                    "sig_sha256,cert_fingerprint,result,extra,row_hash FROM events ORDER BY id"):
                w.writerow(row)


# -------------- регресс-страховка: секреты не в журнале --------------------
def assert_no_secrets_in_log(fields: dict, secrets: list[str]) -> None:
    """Перед записью в аудит убеждаемся, что ни одно значение не содержит
    пароля. Парanoia-код на случай будущих правок проекта."""
    joined = json.dumps(fields, default=str, ensure_ascii=False)
    for s in secrets:
        if s and s in joined:
            raise RuntimeError("попытка записать секрет в журнал — операция отменена")


# ------------------- доверенные корни для проверки ------------------------
def trust_roots(cfg):
    """[(label, fingerprint_hex, asn1crypto_certificate)] — ваш сертификат + trust/*.pem"""
    from pyhanko.keys import load_certs_from_pemder

    roots = []
    paths = []
    if cert_path(cfg).exists():
        paths.append(("ваш cert.pem", cert_path(cfg)))
    for p in sorted(trust_dir(cfg).glob("*.pem")):
        paths.append(("trust/" + p.name, p))
    for label, p in paths:
        try:
            for ac in load_certs_from_pemder([str(p)]):
                roots.append((label, ac.sha256_fingerprint.replace(" ", "").upper(), ac))
        except Exception as e:  # noqa: BLE001
            print("! Не удалось прочитать %s: %s" % (label, e), file=sys.stderr)
    return roots
