#!/usr/bin/env python3
"""Независимая проверка ГОСТ-512: сертификат и отсоединённая CMS (.sig).

Зачем отдельный скрипт: наш Rust-код и его проверка — один и тот же код. Здесь
подпись проверяет **другая реализация** (`gostcrypto`, Python) по байтам, которые
разбирает **третий** парсер (`asn1crypto`), без единой строки из OpenESign.

Что проверяется:

1. Сертификат: Стрибог-512(TBSCertificate) и подпись ГОСТ 2012-512 открытым
   ключом из SPKI сертификата (`LE(x)‖LE(y)`), подпись `BE(s)‖BE(r)`.
2. Отсоединённая CMS: `messageDigest` в signed-атрибутах равен Стрибог-512
   данных, а подпись по DER самих атрибутов сходится с ключом из встроенного
   сертификата.

Использование:

    python3 check_gost512.py <cert.der> [<data> <data.sig>]

Коды возврата: 0 — всё сошлось, 1 — не сошлось/ошибка, 77 — нет зависимостей
(тогда шаг пропускается вызывающей стороной).
"""

import hashlib
import sys

try:
    from asn1crypto import cms, x509
    from gostcrypto import gosthash, gostsignature
except ImportError as exc:  # pragma: no cover - зависит от окружения
    print(f"пропуск: нет модуля {exc.name} (нужны gostcrypto и asn1crypto)")
    sys.exit(77)

# id-tc26-gost-3410-2012-512-paramSetA (1.2.643.7.1.2.1.2.1) в gostcrypto
# называется по старому имени стандарта — это та же кривая.
CURVE_512 = gostsignature.CURVES_R_1323565_1_024_2019[
    "id-tc26-gost-3410-12-512-paramSetA"
]
MODE_512 = gostsignature.MODE_512


def streebog512(data: bytes) -> bytes:
    return gosthash.new("streebog512", data=data).digest()


def der_tlv(data: bytes, offset: int = 0):
    """Разбор одного DER-элемента: (tag, start_content, end)."""
    tag = data[offset]
    first = data[offset + 1]
    if first < 0x80:
        header = 2
        length = first
    else:
        n = first & 0x7F
        header = 2 + n
        length = int.from_bytes(data[offset + 2 : offset + 2 + n], "big")
    return tag, offset + header, offset + header + length


def spki_octets_and_alg(spki_der: bytes):
    """(октеты LE(x)‖LE(y), OID алгоритма) из DER SPKI — без словарей OID.

    asn1crypto не знает OID ГОСТ 2012-512 и падает на нём, поэтому SPKI
    разбираем сами: SEQUENCE { AlgorithmIdentifier, BIT STRING { OCTET STRING } }.
    """
    tag, start, end = der_tlv(spki_der, 0)
    assert tag == 0x30, "SPKI должен быть SEQUENCE"
    alg_tag, alg_start, alg_end = der_tlv(spki_der, start)
    assert alg_tag == 0x30, "AlgorithmIdentifier должен быть SEQUENCE"
    # Первый элемент AlgorithmIdentifier — OID.
    oid_tag, oid_start, oid_end = der_tlv(spki_der, alg_start)
    assert oid_tag == 0x06, "в AlgorithmIdentifier нет OID"
    oid = decode_oid(spki_der[oid_start:oid_end])

    bit_tag, bit_start, bit_end = der_tlv(spki_der, alg_end)
    assert bit_tag == 0x03, "subjectPublicKey должен быть BIT STRING"
    unused = spki_der[bit_start]
    assert unused == 0, "в BIT STRING ожидались нулевые неиспользуемые биты"
    inner = spki_der[bit_start + 1 : bit_end]
    oct_tag, oct_start, oct_end = der_tlv(inner, 0)
    assert oct_tag == 0x04, "в BIT STRING ожидался OCTET STRING"
    return inner[oct_start:oct_end], oid


def der_length(length: int) -> bytes:
    """DER-кодировка длины."""
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def decode_oid(raw: bytes) -> str:
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def verify_spki(spki_key_octets: bytes, digest: bytes, signature: bytes) -> bool:
    """Проверка по SPKI (октеты LE(x)‖LE(y)) и подписи s‖r."""
    if len(spki_key_octets) != 128:
        print(f"  ✗ в SPKI {len(spki_key_octets)} байт, ожидалось 128")
        return False
    if len(signature) != 128:
        print(f"  ✗ подпись {len(signature)} байт, ожидалось 128")
        return False
    pub = gostsignature.new(MODE_512, CURVE_512)
    # gostcrypto ждёт открытый ключ как BE(X)‖BE(Y), а SPKI (RFC 9215) хранит
    # LE(x)‖LE(y) — разворачиваем каждую половину.
    x_le, y_le = spki_key_octets[:64], spki_key_octets[64:]
    pub_key = x_le[::-1] + y_le[::-1]
    # Две конвенции, в которых мы расходимся с gostcrypto (обе проверены
    # третьим арбитром — gost-engine — на 256-битном профиле):
    #
    #  * α = int(hash, 'little') mod q (RFC 7091 §5.3; gost-engine: BN_lebin2bn),
    #    а gostcrypto читает дайджест как big-endian → разворачиваем байты;
    #  * подпись на проводе — BE(s)‖BE(r) (RFC 9215 §2), gostcrypto читает
    #    первое поле как r → меняем половины местами.
    digest_for_gostcrypto = digest[::-1]
    s_part, r_part = signature[:64], signature[64:]
    return pub.verify(pub_key, digest_for_gostcrypto, r_part + s_part)


def check_cert(path: str) -> bool:
    with open(path, "rb") as f:
        cert = x509.Certificate.load(f.read())

    sig_alg = cert["signature_algorithm"]["algorithm"].dotted
    spki_octets, key_alg = spki_octets_and_alg(
        cert["tbs_certificate"]["subject_public_key_info"].dump()
    )
    print(f"сертификат: подпись {sig_alg}, ключ {key_alg}")
    ok = True
    if sig_alg != "1.2.643.7.1.1.3.3":
        print(f"  ✗ ожидался OID подписи 1.2.643.7.1.1.3.3 (512)")
        ok = False
    if key_alg != "1.2.643.7.1.1.1.2":
        print(f"  ✗ ожидался OID ключа 1.2.643.7.1.1.1.2 (512)")
        ok = False

    tbs = cert["tbs_certificate"].dump()
    digest = streebog512(tbs)
    signature = cert["signature_value"].native
    ok = verify_spki(spki_octets, digest, signature) and ok
    print(f"  {'✓' if ok else '✗'} самоподпись Стрибог-512 по TBSCertificate")
    return ok


def check_cms(data: bytes, sig_path: str) -> bool:
    with open(sig_path, "rb") as f:
        info = cms.ContentInfo.load(f.read())
    signed_data = info["content"]
    signer = signed_data["signer_infos"][0]

    digest_alg = signer["digest_algorithm"]["algorithm"].dotted
    sig_alg = signer["signature_algorithm"]["algorithm"].dotted
    print(f"CMS: дайджест {digest_alg}, подпись {sig_alg}")
    ok = True
    if digest_alg != "1.2.643.7.1.1.2.3":
        print(f"  ✗ ожидался Стрибог-512 (1.2.643.7.1.1.2.3)")
        ok = False
    if sig_alg != "1.2.643.7.1.1.3.3":
        print(f"  ✗ ожидался OID подписи 512")
        ok = False

    expected = streebog512(data)
    md_ok = False
    for attr in signer["signed_attrs"]:
        if attr["type"].native == "message_digest":
            for value in attr["values"]:
                md_ok |= value.native == expected
    print(f"  {'✓' if md_ok else '✗'} messageDigest = Стрибог-512(данные)")
    ok = md_ok and ok

    # Подпись — по DER signed-атрибутов, как требует RFC 5652 §5.4:
    # asn1crypto отдаёт их с контекстным тегом [0], а подписывается SET OF (0x31).
    attrs_der = signer["signed_attrs"].dump()
    _, attrs_start, attrs_end = der_tlv(attrs_der, 0)
    set_der = b"\x31" + attrs_der[attrs_start - 1 - _len_len(attrs_der) : attrs_start] \
        if False else None
    # Пересобираем DER SET OF из содержимого вручную (тег 0x31).
    content = attrs_der[attrs_start:attrs_end]
    set_der = bytes([0x31]) + der_length(len(content)) + content
    attrs_digest = streebog512(set_der)

    cert = x509.Certificate.load(signed_data["certificates"][0].dump())
    spki_octets, _ = spki_octets_and_alg(
        cert["tbs_certificate"]["subject_public_key_info"].dump()
    )
    sig_ok = verify_spki(spki_octets, attrs_digest, signer["signature"].native)
    print(f"  {'✓' if sig_ok else '✗'} подпись по DER signed-атрибутов")
    return sig_ok and ok


def main() -> int:
    if len(sys.argv) not in (2, 4):
        print(__doc__)
        return 1
    ok = check_cert(sys.argv[1])
    if len(sys.argv) == 4:
        with open(sys.argv[2], "rb") as f:
            data = f.read()
        ok = check_cms(data, sys.argv[3]) and ok
    print("ИТОГ:", "OK" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
