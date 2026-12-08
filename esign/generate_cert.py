#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
generate_cert.py — создаёт личную ключевую пару и самоподписанный сертификат.

Создаёт в папке cert/:
    cert.pfx             — приватный ключ + сертификат в одном зашифрованном
                           контейнере (PBKDF2-SHA256, 400 000 итераций,
                           AES-256-CBC; права файла 600). ХРАНИТЬ В ТАЙНЕ!
    cert.pem             — публичный сертификат (можно показывать всем)
    fingerprint_card.txt — «карточка отпечатка» для печати/публикации

Если сертификат уже существовал, старая папка сохраняется как
cert_archive_YYYYMMDD_HHMMSS (нужна для проверки старых подписей!).

Пароль спрашивается интерактивно (или поступает по stdin) и нигде
не сохраняется.

Запуск:  python generate_cert.py
"""
import datetime
import shutil
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

import esign_common as common

KDF_ROUNDS = 400_000  # усиленный PBKDF2 для контейнера ключа


def strong_pfx_encryption(pw: bytes):
    """PBKDF2-SHA256 с повышенным числом итераций + AES-256-CBC для PKCS#12."""
    if pw is None:
        return serialization.NoEncryption()
    try:
        return (serialization.PrivateFormat.PKCS12.encryption_builder()
                .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
                .kdf_rounds(KDF_ROUNDS)
                .build(pw))
    except (AttributeError, ValueError):  # старая версия cryptography
        return serialization.BestAvailableEncryption(pw)


def archive_existing(out_dir: Path) -> Path | None:
    """Существующую папку с ключом переименовываем в архив — не удаляем!"""
    if not (out_dir / "cert.pem").exists():
        return None
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    archive = out_dir.parent / ("%s_archive_%s" % (out_dir.name, stamp))
    shutil.move(str(out_dir), str(archive))
    return archive


def fingerprint_card(cfg, cert, fp_fmt: str, archive: Path | None) -> str:
    lines = [
        "=" * 72,
        "КАРТОЧКА ОТПЕЧАТКА СЕРТИФИКАТА КЛЮЧА ПОДПИСИ",
        "=" * 72,
        "",
        "Владелец       : %s" % cfg["common_name"],
        "Должность      : %s" % cfg.get("title", ""),
        "Организация    : %s" % cfg["organization"],
        "Серийный номер : %X" % cert.serial_number,
        "Действителен   : %s — %s (UTC)" % (cert.not_valid_before_utc, cert.not_valid_after_utc),
        "Создан         : %s (UTC)" % datetime.datetime.now(datetime.timezone.utc),
        "",
        "Отпечаток SHA-256 сертификата:",
        "  " + fp_fmt,
        "",
        "Ключ хранится в cert.pfx (зашифрован). Отдельного key.pem нет.",
        "",
        "Что с этим делать:",
        "  1. Распечатайте карточку и храните вместе с личными документами.",
        "  2. Опубликуйте отпечаток и cert.pem на официальной странице.",
        "  3. Отпечаток на бумаге позволяет подтвердить ключ лично/по телефону.",
        "",
        "Если ключ скомпрометирован — см. KEY_LIFECYCLE.md и впишите отпечаток",
        "в revoked_fingerprints.txt (порядок отзыва).",
    ]
    if archive:
        lines += [
            "",
            "Предыдущий ключ архивирован: %s" % archive.name,
            "Не удаляйте архив: по нему проверяются старые подписи.",
        ]
    return "\n".join(lines)


def main() -> None:
    cfg = common.load_config()
    out_dir = common.cert_path(cfg).parent

    print("Пароль задаётся один раз при создании ключа и НЕ сохраняется в файлах.")
    pw = common.key_password(confirm=True, purpose="создание ключа")
    if pw is None:
        print("! ВНИМАНИЕ: ключ будет создан БЕЗ пароля. Это небезопасно.")
    else:
        issues = common.check_password_strength(pw.decode("utf-8", errors="replace"))
        for w in issues:
            print("! Слабый пароль: %s" % w)

    archive = archive_existing(out_dir)
    if archive:
        print("Старый сертификат перемещён в: %s" % archive)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("Генерирую ключ RSA-%d ..." % cfg.get("key_size", 3072))
    key = rsa.generate_private_key(public_exponent=65537, key_size=cfg.get("key_size", 3072))

    subject_attrs = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, cfg["country"]),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, cfg["region"]),
        x509.NameAttribute(NameOID.LOCALITY_NAME, cfg["city"]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, cfg["organization"]),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, cfg["unit"]),
        x509.NameAttribute(NameOID.COMMON_NAME, cfg["common_name"]),
    ]
    if cfg.get("email") and "CHANGE-ME" not in cfg["email"]:
        subject_attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, cfg["email"]))
    name = x509.Name(subject_attrs)

    now = datetime.datetime.now(datetime.timezone.utc)
    serial = x509.random_serial_number()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=cfg.get("valid_days", 730)))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(private_key=key, algorithm=hashes.SHA256())
    )

    encryption = strong_pfx_encryption(pw)
    common.secure_write(out_dir / "cert.pfx", pkcs12.serialize_key_and_certificates(
        cfg["common_name"].encode("utf-8"), key, cert, cas=None,
        encryption_algorithm=encryption), 0o600)
    common.secure_write(out_dir / "cert.pem", cert.public_bytes(serialization.Encoding.PEM), 0o644)

    fp_fmt = common.fp_grouped(cert.fingerprint(hashes.SHA256()).hex().upper())
    card = fingerprint_card(cfg, cert, fp_fmt, archive)
    common.secure_write(out_dir / "fingerprint_card.txt", card.encode("utf-8"), 0o644)
    common.load_revoked()  # создаст шаблон revoked_fingerprints.txt при первом запуске

    common.Audit().log("generate_cert", input_path="",
                       output_path=str(out_dir / "cert.pem"),
                       result="ok",
                       extra="serial=%X archived=%s" % (serial, archive or "-"), cfg=cfg)

    print("\n=== Готово ===")
    print("Ключ+сертификат : %s  (шифрование: PBKDF2-SHA256 ×%d, AES-256)" % (
        out_dir / "cert.pfx", KDF_ROUNDS if pw else 0))
    print("Сертификат      : %s" % (out_dir / "cert.pem"))
    print("\nВладелец (CN)  : %s" % cfg["common_name"])
    print("Серийный номер : %X" % serial)
    print("Действителен   : %s — %s (UTC)" % (cert.not_valid_before_utc.date(), cert.not_valid_after_utc.date()))
    print("Отпечаток SHA-256:")
    print("  " + fp_fmt)
    print("\nКарточка отпечатка: %s" % (out_dir / "fingerprint_card.txt"))
    print("Резервная копия и отзыв: см. KEY_LIFECYCLE.md")
    print("\n! Никому не передавайте cert.pfx — это ваша подпись.")


if __name__ == "__main__":
    main()
