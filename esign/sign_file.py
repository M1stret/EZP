#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sign_file.py — подпись ЛЮБОГО файла отсоединённой подписью PKCS#7/CMS.

Подписать:
    python sign_file.py документ.docx          -> документ.docx.sig

Проверить:
    python sign_file.py --verify документ.docx документ.docx.sig
"""
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7

import esign_common as common


def load_key_and_cert(cfg):
    pw = common.key_password(purpose="подписание")
    from cryptography.hazmat.primitives.serialization import pkcs12
    key, cert, _cas = pkcs12.load_key_and_certificates(
        common.pfx_path(cfg).read_bytes(), password=pw)
    if key is None:
        print("ОШИБКА: не удалось прочитать ключ из cert.pfx — неверный пароль?")
        sys.exit(4)
    return key, cert


def sign(cfg, target: Path) -> None:
    key, cert = load_key_and_cert(cfg)
    data = target.read_bytes()
    signature = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(data)
        .add_signer(cert, key, hashes.SHA256())
        .sign(
            serialization.Encoding.DER,
            options=[
                pkcs7.PKCS7Options.DetachedSignature,
                pkcs7.PKCS7Options.Binary,
                pkcs7.PKCS7Options.NoAttributes,
            ],
        )
    )
    sig_path = target.with_name(target.name + ".sig")
    sig_path.write_bytes(signature)

    import hashlib
    unique = hashlib.sha256(signature).hexdigest().upper()
    common.Audit().log("sign_file", input_path=str(target), output_path=str(sig_path),
                       sig_sha256=unique, result="ok", cfg=cfg)

    print("Подпись сохранена:", sig_path)
    print("Уникальный номер подписи (SHA-256):")
    print("  " + " ".join(unique[i:i + 4] for i in range(0, len(unique), 4)))
    if getattr(sys, "frozen", False):
        print("Проверка: кнопка «Проверить…» в приложении")
    else:
        print("Проверка: python sign_file.py --verify \"%s\" \"%s\"" % (target, sig_path))


def verify(cfg, target: Path, sig_path: Path) -> None:
    """Чисто-Python проверка отсоединённой подписи (без внешнего openssl)."""
    from asn1crypto import cms as _cms
    from cryptography.hazmat.primitives.asymmetric import padding

    try:
        content = _cms.ContentInfo.load(sig_path.read_bytes())
        if content["content_type"].native != "signed_data":
            raise ValueError("это не подпись signed_data")
        signed = content["content"]
        certs = signed["certificates"]
        signer_infos = signed["signer_infos"]
        if not certs or not signer_infos:
            raise ValueError("в подписи нет сертификата/подписанта")
        cert_der = certs[0].chosen.dump()
        signature = signer_infos[0]["signature"].native
    except Exception as e:  # noqa: BLE001
        print("ПРОВЕРКА НЕ ПРОЙДЕНА: не удалось прочитать PKCS#7:", e)
        sys.exit(2)

    cert = x509.load_der_x509_certificate(cert_der)

    # Математическая проверка подписи по содержимому файла
    try:
        cert.public_key().verify(
            signature, target.read_bytes(), padding.PKCS1v15(), hashes.SHA256())
        ok = True
    except Exception:  # noqa: BLE001
        ok = False

    # Кто подписант: свой сертификат / из хранилища доверия / неизвестный
    import hashlib
    fp = hashlib.sha256(cert_der).hexdigest().upper()
    trustee = None
    own = common.cert_path(cfg)
    for pem in [own, *sorted(common.trust_dir(cfg).glob("*.pem"))]:
        try:
            other = x509.load_pem_x509_certificate(pem.read_bytes())
        except Exception:  # noqa: BLE001
            continue
        if other.fingerprint(hashes.SHA256()).hex().upper() == fp:
            trustee = "ваш сертификат" if pem == own else "доверенный: " + pem.name
            break

    common.Audit().log("verify_file", input_path=str(target),
                       result="ok" if ok else "fail", sig_sha256="", cfg=cfg)
    if ok:
        who = ("подписано вашим ключом" if trustee == "ваш сертификат"
               else ("подписант: " + trustee) if trustee
               else "⚠ подписант НЕ из вашего хранилища (cert.pem / trust/)")
        print("OK: подпись верна, файл не изменялся — %s." % who)
        if trustee is None:
            print("Отпечаток подписанта:", " ".join(fp[i:i + 4] for i in range(0, 64, 4)))
            sys.exit(2)
    else:
        print("ПРОВЕРКА НЕ ПРОЙДЕНА: подпись не соответствует файлу.")
        sys.exit(2)


def main() -> None:
    cfg = common.load_config()
    args = sys.argv[1:]
    if len(args) == 1:
        sign(cfg, Path(args[0]))
    elif len(args) == 3 and args[0] == "--verify":
        verify(cfg, Path(args[1]), Path(args[2]))
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
