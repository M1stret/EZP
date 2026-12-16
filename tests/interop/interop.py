#!/usr/bin/env python3
"""Интероперабельность Python ↔ Rust: подписывает и проверяет тем же стеком,
что и прежняя Python-версия программы (pyHanko + cryptography).

    python3 interop.py verify-pdf  <pdf> <data_dir>
    python3 interop.py verify-sig  <file> <file.sig> <data_dir>
    python3 interop.py sign-pdf    <in.pdf> <out.pdf> <data_dir> <password>
    python3 interop.py sign-file   <file> <data_dir> <password>
    python3 interop.py gen-ec      <data_dir> <password>   # EC P-256 приложение: cert/cert.pem + cert.pfx
    python3 interop.py verify-gost-pdf <pdf> <data_dir>    # ГОСТ-подпись PDF (gostcrypto, независимо)
    python3 interop.py verify-gost-sig <file> <sig> <data_dir>  # ГОСТ .sig (gostcrypto)
    python3 interop.py sign-gost-sig   <file> <data_dir>       # Python подписывает ГОСТ → .sig

`data_dir` — каталог с cert/cert.pem, cert/cert.pfx и trust/*.pem
(тот же формат, что у Python-версии и у Rust-версии).
"""
import binascii
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# Windows: консоль — cp1252, а печатаем кириллицу; принудительно UTF-8
try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import pkcs12, pkcs7


def cert_dir(data_dir: Path) -> Path:
    """Каталог ключа: data_dir/<output_dir из config.json> (по умолчанию 'cert')."""
    try:
        cfg = json.loads((data_dir / "config.json").read_text(encoding="utf-8"))
        return data_dir / (cfg.get("output_dir") or "cert")
    except Exception:  # noqa: BLE001
        return data_dir / "cert"


def trust_roots(data_dir: Path):
    roots = []
    for pem in [cert_dir(data_dir) / "cert.pem", *sorted((data_dir / "trust").glob("*.pem"))]:
        if pem.exists():
            roots.append(x509.load_pem_x509_certificate(pem.read_bytes()))
    return roots


def cmd_verify_pdf(pdf: Path, data_dir: Path) -> int:
    # Так же, как verify_pdf.py Python-версии: asn1crypto-сертификаты как trust roots,
    # KeyUsageConstraints, summary()/bottom_line.
    import logging
    logging.getLogger("pyhanko").setLevel(logging.CRITICAL)
    logging.getLogger("pyhanko_certvalidator").setLevel(logging.CRITICAL)
    from asn1crypto import x509 as ax509
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko.sign.validation.settings import KeyUsageConstraints
    from pyhanko_certvalidator import ValidationContext

    roots = []
    from asn1crypto import pem as apem
    for pemf in [cert_dir(data_dir) / "cert.pem", *sorted((data_dir / "trust").glob("*.pem"))]:
        if pemf.exists():
            _, _, der = apem.unarmor(pemf.read_bytes())
            roots.append(ax509.Certificate.load(der))
    if not roots:
        print("PYHANKO_FAIL: нет доверенных сертификатов")
        return 2
    vc = ValidationContext(trust_roots=roots, allow_fetching=False)
    ku = KeyUsageConstraints(key_usage={"digital_signature"}, explicit_extd_key_usage_required=False)

    ok_all = True
    with pdf.open("rb") as f:
        reader = PdfFileReader(f)
        sigs = list(reader.embedded_signatures)
        if not sigs:
            print("PYHANKO_FAIL: нет подписей")
            return 2
        for i, emb in enumerate(sigs, 1):
            st = validate_pdf_signature(emb, signer_validation_context=vc, key_usage_settings=ku)
            summary = st.summary()
            intact = "INTACT" in summary
            trusted = "TRUSTED" in summary
            valid = bool(st.bottom_line)
            cert = emb.signer_cert
            print(f"  подпись #{i} ({emb.field_name}): signer={cert.subject.human_friendly} "
                  f"intact={intact} trusted={trusted} bottom_line={valid}")
            print("    " + " | ".join(summary.splitlines()))
            if not (intact and trusted and valid):
                print("    " + str(summary).replace("\n", "\n    "))
            ok_all = ok_all and intact and trusted and valid
    print("PYHANKO_OK" if ok_all else "PYHANKO_FAIL")
    return 0 if ok_all else 2


def cmd_verify_sig(target: Path, sig_path: Path, data_dir: Path) -> int:
    certs = pkcs7.load_der_pkcs7_certificates(sig_path.read_bytes())
    if not certs:
        print("SIG_FAIL: нет сертификата")
        return 2
    cert = certs[0]
    from asn1crypto import cms as _cms  # есть в зависимостях Python-версии
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    content = _cms.ContentInfo.load(sig_path.read_bytes())
    signer_info = content["content"]["signer_infos"][0]
    signature = signer_info["signature"].native
    digest_name = signer_info["digest_algorithm"]["algorithm"].native
    hash_cls = {
        "sha1": hashes.SHA1,
        "sha256": hashes.SHA256,
        "sha384": hashes.SHA384,
        "sha512": hashes.SHA512,
    }.get(digest_name)
    pub = cert.public_key()
    try:
        if hash_cls is None:
            raise ValueError(f"неизвестный digestAlgorithm: {digest_name}")
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, target.read_bytes(), padding.PKCS1v15(), hash_cls())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, target.read_bytes(), ec.ECDSA(hash_cls()))
        else:
            raise ValueError(f"тип ключа не поддерживается: {type(pub).__name__}")
        ok = True
    except Exception as e:  # noqa: BLE001
        print("  ошибка криптографии:", e)
        ok = False
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    trusted = any(r.fingerprint(hashes.SHA256()).hex().upper() == fp for r in trust_roots(data_dir))
    print(f"  signer={cert.subject.rfc4514_string()} fp={fp[:16]}… verify={ok} trusted={trusted}")
    print("SIG_OK" if ok and trusted else "SIG_FAIL")
    return 0 if ok and trusted else 2


def cmd_gen_ec(data_dir: Path, password: str) -> int:
    """EC P-256 самоподписанный сертификат + cert.pfx (для интеропа ECDSA)."""
    import datetime
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives.asymmetric import ec

    cert_dir_ = data_dir / "cert"
    cert_dir_.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Тестов Тест Тестович (EC interop)"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ООО «Тест»"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    (cert_dir_ / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (cert_dir_ / "cert.pfx").write_bytes(
        serialization.pkcs12.serialize_key_and_certificates(
            name=b"interop-ec", key=key, cert=cert, cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode() or None),
        )
    )
    print("EC_APP_OK:", cert_dir_)
    return 0


# ---------------------------------------------------------------- ГОСТ
# pyHanko ГОСТ Р 34.10-2012 не умеет, поэтому независимую проверку делает
# gostcrypto — отдельная реализация ГОСТ 34.10-2012 и ГОСТ 34.11-2012 на Python.
# Это и есть «внешний арбитр»: ни одна строка криптографии не взята из Rust-кода.
GOST_SIG_OID = "1.2.643.7.1.1.3.2"     # id-tc26-signwithdigest-gost3410-12-256
GOST_DIGEST_OID = "1.2.643.7.1.1.2.2"  # id-tc26-gost3411-12-256


def _pdf_signature_blob(pdf_bytes: bytes):
    """(CMS DER, подписанные байты) первой подписи PDF: /ByteRange + /Contents."""
    m = re.search(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", pdf_bytes)
    if not m:
        raise ValueError("в PDF нет /ByteRange — подписи нет")
    a, b, c, d = (int(x) for x in m.groups())
    m2 = re.search(rb"/Contents\s*<([0-9A-Fa-f\s]+)>", pdf_bytes)
    if not m2:
        raise ValueError("в PDF нет /Contents")
    der = binascii.unhexlify(re.sub(rb"\s+", b"", m2.group(1)))
    return der, pdf_bytes[a:a + b] + pdf_bytes[c:c + d]


def _gost_scalar_be(data_dir: Path) -> bytes:
    """Скаляр ГОСТ-ключа в BE — из `gost_key.der` в любом из двух видов.

    Файл бывает открытым PKCS#8 (`OCTET STRING(32)` в конце) и зашифрованным
    `EncryptedPrivateKeyInfo` (PBES2: PBKDF2-HMAC-SHA256 + AES-256-CBC, как
    `cert.pfx` в RSA-пути). Второй вид расшифровываем здесь независимо от Rust —
    это и есть проверка, что контейнер стандартный и читается чужой
    реализацией (asn1crypto + cryptography, без участия нашего кода).
    Пароль берётся из `OPENESIGN_KEY_PASSWORD`, как у CLI.
    """
    der = (cert_dir(data_dir) / "gost_key.der").read_bytes()
    if der[-34:-32] != b"\x04\x20":
        password = os.environ.get("OPENESIGN_KEY_PASSWORD") or os.environ.get(
            "ESIGN_KEY_PASSWORD", ""
        )
        if not password:
            raise SystemExit(
                "GOST_SIGN_FAIL: gost_key.der зашифрован, а OPENESIGN_KEY_PASSWORD не задан"
            )
        der = _decrypt_pbes2(der, password)
        if der[-34:-32] != b"\x04\x20":
            raise SystemExit("GOST_SIGN_FAIL: после расшифровки не PKCS#8 с OCTET STRING(32)")
    return der[-32:][::-1]  # в файле LE, gostcrypto ждёт BE


def _decrypt_pbes2(der: bytes, password: str) -> bytes:
    """Расшифровать EncryptedPrivateKeyInfo (PBES2) на asn1crypto + cryptography."""
    from asn1crypto.keys import EncryptedPrivateKeyInfo
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    epki = EncryptedPrivateKeyInfo.load(der)
    params = epki["encryption_algorithm"]["parameters"]
    kdf_params = params["key_derivation_func"]["parameters"]
    salt = kdf_params["salt"].native
    iterations = kdf_params["iteration_count"].native
    iv = params["encryption_scheme"]["parameters"].native

    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, 32)
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = dec.update(epki["encrypted_data"].native) + dec.finalize()

    pad = plain[-1]  # PKCS#7
    if not 1 <= pad <= 16:
        raise SystemExit("GOST_SIGN_FAIL: неверный пароль или повреждённый ключ")
    return plain[:-pad]


def _gost_public_key(cert_der: bytes) -> bytes:
    """Открытый ключ из сертификата в порядке, который ждёт gostcrypto.

    RFC 9215 §4.3: в SPKI лежит OCTET STRING(64) = LE(x)‖LE(y).
    gostcrypto же принимает BE(x)‖BE(y) — поэтому каждый из двух по 32 байта
    разворачиваем отдельно (не «весь буфер целиком»: иначе x и y поменяются
    местами).
    """
    # BIT STRING(0x43): 0 неиспользуемых бит + OCTET STRING(0x40) = 64 байта
    i = cert_der.find(b"\x03\x43\x00\x04\x40")
    if i < 0:
        raise ValueError("в сертификате нет ГОСТ-ключа (OCTET STRING(64))")
    le = cert_der[i + 5:i + 5 + 64]
    if len(le) != 64:
        raise ValueError("обрезанный открытый ключ")
    return le[:32][::-1] + le[32:][::-1]


def _trust_fingerprints(data_dir: Path):
    """SHA-256 (hex, верхний регистр) доверенных сертификатов — как в verify-sig."""
    from asn1crypto import pem as apem

    out = []
    for pemf in [cert_dir(data_dir) / "cert.pem", *sorted((data_dir / "trust").glob("*.pem"))]:
        if not pemf.exists():
            continue
        try:
            blocks = list(apem.unarmor(pemf.read_bytes(), multiple=True))
        except ValueError:
            continue  # не PEM — пропускаем, как и verify-sig
        for _kind, _headers, der in blocks:
            out.append(hashlib.sha256(der).hexdigest().upper())
    return out


def _gost_cms_checks(cms_der: bytes, content: bytes, data_dir: Path) -> bool:
    """Проверить ГОСТ-CMS (PDF или .sig) независимой реализацией."""
    from gostcrypto import gosthash
    from gostcrypto.gostsignature import CURVES_R_1323565_1_024_2019, MODE_256, new
    from asn1crypto import cms as acms

    curve = CURVES_R_1323565_1_024_2019["id-tc26-gost-3410-2012-256-paramSetA"]
    ok = True

    def check(name, cond, extra=""):
        nonlocal ok
        ok = ok and bool(cond)
        print(f"  [{'ok' if cond else 'ПЛОХО'}] {name}{(': ' + extra) if extra else ''}")

    sd = acms.ContentInfo.load(cms_der)["content"]
    si = sd["signer_infos"][0]

    digest_alg = si["digest_algorithm"]
    sig_alg = si["signature_algorithm"]
    check("digestAlgorithm = Стрибог-256", digest_alg["algorithm"].native == GOST_DIGEST_OID)
    check("у digestAlgorithm нет parameters", digest_alg["parameters"].native is None)
    check("signatureAlgorithm = ГОСТ Р 34.10-2012-256", sig_alg["algorithm"].native == GOST_SIG_OID)
    check("у signatureAlgorithm нет parameters", sig_alg["parameters"].native is None)
    check("подпись 64 байта (RFC 9215 §2)", len(si["signature"].native) == 64)

    attrs = si["signed_attrs"]
    types = [a["type"].native for a in attrs]
    check("есть signedAttrs с messageDigest", "message_digest" in types, ", ".join(types))
    attrs_der = attrs.dump()
    if attrs_der[0] == 0xA0:  # [0] IMPLICIT → SET OF, по которому считалась подпись
        attrs_der = b"\x31" + attrs_der[1:]

    message_digest = [a for a in attrs if a["type"].native == "message_digest"][0]["values"][0].native
    real_digest = bytes(gosthash.new("streebog256", data=content).digest())
    check("Стрибог-256 подписанных байтов = messageDigest", real_digest == message_digest,
          binascii.hexlify(real_digest).decode())

    cert_der = sd["certificates"][0].chosen.dump()
    pub = _gost_public_key(cert_der)
    digest_attrs = bytes(gosthash.new("streebog256", data=attrs_der).digest())
    signature = si["signature"].native
    # RFC 9215 §2: первые 32 байта — BE(s), вторые — BE(r).
    # gostcrypto ждёт r‖s, поэтому половины меняются местами.
    sig_for_gostcrypto = signature[32:] + signature[:32]
    # α: gostcrypto читает дайджест как big-endian (`bytearray_to_int` =
    # int.from_bytes(..., 'big')), а RFC 7091 §5.3/§6.1 и gost-engine
    # (`BN_lebin2bn`) — как little-endian. Мы теперь следуем эталону, поэтому
    # для gostcrypto октеты дайджеста переворачиваются (см. §10 в
    # Конвенция gostcrypto отличается от нашей (см. check_gost512.py), это
    # расхождение реализации, а не наше).
    digest_for_gostcrypto = digest_attrs[::-1]
    try:
        verified = new(MODE_256, curve).verify(pub, bytearray(digest_for_gostcrypto),
                                               bytearray(sig_for_gostcrypto))
    except Exception as e:  # noqa: BLE001
        verified = False
        print(f"    (gostcrypto: {e})")
    check("подпись по signedAttrs верна (ГОСТ 34.10-2012)", verified)

    fp = hashlib.sha256(cert_der).hexdigest().upper()
    trusted = fp in _trust_fingerprints(data_dir)
    print(f"  подписант (SHA-256 сертификата): {fp[:32]}…")
    print(f"  доверие: {'да' if trusted else 'НЕТ'} (cert.pem + trust/*.pem)")
    return ok and trusted


def cmd_sign_gost_sig(target: Path, data_dir: Path) -> int:
    """Отсоединённая ГОСТ-подпись силами Python → `<файл>.sig`.

    Обратное направление интеропа: CMS собирает asn1crypto, подписывает
    gostcrypto, а проверяет потом Rust. Формат — строго RFC 9215:
    подпись `BE(s)‖BE(r)`, алгоритмы без parameters, signed-атрибуты
    (contentType + messageDigest), ключ в SPKI — LE(x)‖LE(y).
    """
    try:
        from gostcrypto import gosthash
        from gostcrypto.gostsignature import CURVES_R_1323565_1_024_2019, MODE_256, new
    except ImportError:
        print("GOST_SKIP: gostcrypto не установлен (pip install gostcrypto)")
        return 3
    from asn1crypto import cms as acms, x509 as ax509

    cert_path = cert_dir(data_dir) / "gost_cert.der"
    key_path = cert_dir(data_dir) / "gost_key.der"
    if not cert_path.exists() or not key_path.exists():
        print(f"GOST_SIGN_FAIL: нет {cert_path.name}/{key_path.name} в каталоге данных")
        return 4

    # Скаляр: из открытого или зашифрованного PKCS#8 (см. _gost_scalar_be).
    private_be = _gost_scalar_be(data_dir)

    cert = ax509.Certificate.load(cert_path.read_bytes())
    data = target.read_bytes()
    digest = bytes(gosthash.new("streebog256", data=data).digest())

    attrs = acms.CMSAttributes([
        acms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        acms.CMSAttribute({"type": "message_digest", "values": [digest]}),
    ])
    # Подпись считается по DER SET OF (0x31) — asn1crypto отдаёт именно его.
    digest_attrs = bytes(gosthash.new("streebog256", data=attrs.dump()).digest())
    curve = CURVES_R_1323565_1_024_2019["id-tc26-gost-3410-2012-256-paramSetA"]
    # α: gostcrypto читает дайджест как big-endian, эталон (RFC 7091, gost-engine)
    # — как little-endian. Переворачиваем октеты на входе, чтобы gostcrypto
    # посчитал α по RFC; на выходе подпись уже стандартная по смыслу.
    sig_rs = bytes(new(MODE_256, curve).sign(private_be, bytearray(digest_attrs[::-1])))
    # gostcrypto отдаёт r‖s, а RFC 9215 §2 требует BE(s)‖BE(r).
    sig_rfc = sig_rs[32:] + sig_rs[:32]

    signer_info = acms.SignerInfo({
        "version": "v1",
        "sid": acms.SignerIdentifier({
            "issuer_and_serial_number": acms.IssuerAndSerialNumber({
                "issuer": cert.issuer,
                "serial_number": cert.serial_number,
            }),
        }),
        "digest_algorithm": {"algorithm": GOST_DIGEST_OID},
        "signed_attrs": attrs,
        "signature_algorithm": {"algorithm": GOST_SIG_OID},
        "signature": sig_rfc,
    })
    signed_data = acms.SignedData({
        "version": "v1",
        "digest_algorithms": [{"algorithm": GOST_DIGEST_OID}],
        "encap_content_info": {"content_type": "data"},
        "certificates": [cert],
        "signer_infos": [signer_info],
    })
    der = acms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()

    sig_path = target.with_name(target.name + ".sig")
    sig_path.write_bytes(der)
    print(f"PY_GOST_SIG_OK: {sig_path} ({len(der)} байт)")
    return 0


def _with_gostcrypto(fn):
    """Общий каркас: нет gostcrypto — код 3 («пропущено»), иначе 0/2."""
    try:
        import gostcrypto  # noqa: F401
    except ImportError:
        print("GOST_SKIP: gostcrypto не установлен (pip install gostcrypto)")
        return 3
    try:
        ok = fn()
    except Exception as e:  # noqa: BLE001
        print(f"  ПЛОХО: {e}")
        ok = False
    print("✓ проверка пройдена" if ok else "✗ проверка не пройдена")
    return 0 if ok else 2


def cmd_verify_gost_pdf(pdf: Path, data_dir: Path) -> int:
    """Проверить ГОСТ-подпись PDF независимой реализацией (gostcrypto)."""

    def run():
        cms_der, signed = _pdf_signature_blob(pdf.read_bytes())
        return _gost_cms_checks(cms_der, signed, data_dir)

    return _with_gostcrypto(run)


def cmd_verify_gost_sig(target: Path, sig_path: Path, data_dir: Path) -> int:
    """Проверить отсоединённую ГОСТ-подпись (`.sig`) независимой реализацией."""

    def run():
        return _gost_cms_checks(sig_path.read_bytes(), target.read_bytes(), data_dir)

    return _with_gostcrypto(run)


def cmd_sign_pdf(src: Path, dst: Path, data_dir: Path, password: str) -> int:
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers

    signer = signers.SimpleSigner.load_pkcs12(
        pfx_file=cert_dir(data_dir) / "cert.pfx", passphrase=password.encode() or None)
    if signer is None:
        print("PY_SIGN_FAIL: не удалось открыть cert.pfx")
        return 4
    meta = signers.PdfSignatureMetadata(field_name="Signature_PyHanko", reason="interop test")
    with src.open("rb") as fin:
        w = IncrementalPdfFileWriter(fin)
        out = signers.sign_pdf(w, meta, signer=signer)
        with dst.open("wb") as fout:
            fout.write(out.getvalue())
    print(f"PY_SIGN_OK: {dst}")
    return 0


def cmd_sign_file(target: Path, data_dir: Path, password: str) -> int:
    key, cert, _ = pkcs12.load_key_and_certificates(
        (cert_dir(data_dir) / "cert.pfx").read_bytes(), password.encode() or None)
    signature = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(target.read_bytes())
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, options=[
            pkcs7.PKCS7Options.DetachedSignature,
            pkcs7.PKCS7Options.Binary,
            pkcs7.PKCS7Options.NoAttributes,
        ])
    )
    sig_path = target.with_name(target.name + ".sig")
    sig_path.write_bytes(signature)
    print(f"PY_SIGNFILE_OK: {sig_path}")
    return 0

def cmd_sign_pdf_variant(src: Path, dst: Path, data_dir: Path, password: str, variant: str) -> int:
    """pyHanko с sha1 (унаследованный вариант) или prefer_pss."""
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers

    prefer_pss = variant == "pss"
    md = "sha1" if variant == "sha1" else "sha256"
    signer = signers.SimpleSigner.load_pkcs12(
        pfx_file=cert_dir(data_dir) / "cert.pfx",
        passphrase=password.encode() or None,
        prefer_pss=prefer_pss)
    if signer is None:
        print("PY_SIGN_FAIL: не удалось открыть cert.pfx")
        return 4
    meta = signers.PdfSignatureMetadata(
        field_name="Signature_Variant", reason="interop variant", md_algorithm=md)
    with src.open("rb") as fin:
        w = IncrementalPdfFileWriter(fin)
        out = signers.sign_pdf(w, meta, signer=signer)
        with dst.open("wb") as fout:
            fout.write(out.getvalue())
    print(f"PY_SIGN_OK: {dst}")
    return 0


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 1
    cmd, args = argv[1], argv[2:]
    if cmd == "verify-pdf" and len(args) == 2:
        return cmd_verify_pdf(Path(args[0]), Path(args[1]))
    if cmd == "verify-sig" and len(args) == 3:
        return cmd_verify_sig(Path(args[0]), Path(args[1]), Path(args[2]))
    if cmd == "sign-pdf" and len(args) == 4:
        return cmd_sign_pdf(Path(args[0]), Path(args[1]), Path(args[2]), args[3])
    if cmd == "sign-pdf-variant" and len(args) == 5:
        return cmd_sign_pdf_variant(Path(args[0]), Path(args[1]), Path(args[2]), args[3], args[4])
    if cmd == "sign-file" and len(args) == 3:
        return cmd_sign_file(Path(args[0]), Path(args[1]), args[2])
    if cmd == "gen-ec" and len(args) == 2:
        return cmd_gen_ec(Path(args[0]), args[1])
    if cmd == "verify-gost-pdf" and len(args) == 2:
        return cmd_verify_gost_pdf(Path(args[0]), Path(args[1]))
    if cmd == "verify-gost-sig" and len(args) == 3:
        return cmd_verify_gost_sig(Path(args[0]), Path(args[1]), Path(args[2]))
    if cmd == "sign-gost-sig" and len(args) == 2:
        return cmd_sign_gost_sig(Path(args[0]), Path(args[1]))
    print("неверные аргументы\n" + __doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
