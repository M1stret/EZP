# Подпись ключом на токене (PKCS#11)

С v0.4.0 EZP умеет подписывать **PDF (PAdES)** и **произвольные файлы (`.sig`)**
ключом, который хранится на криптографическом токене или HSM и **никогда не
покидает устройство**. Подписание выполняет сам токен (`C_Sign`); EZP и сторонние
библиотеки получают только публичный ключ и сертификат.

Проверено на
[SoftHSM2](https://www.opendnssec.org/softhsm/) (мягкий токен для разработки и CI):
см. «SoftHSM2 для тестов» ниже. Тот же механизм работает с любым стандартным
модулем PKCS#11 v2.x: Рутокен, JaCarta, eToken, SafeNet HSM и т.п. — при условии,
что модуль предоставляет один из поддерживаемых механизмов (см. ниже).

## Что поддерживается

| Алгоритм | Механизм токена | Дайджест | Примечание |
|---|---|---|---|
| RSA + PKCS#1 v1.5 | `CKM_SHA256_RSA_PKCS` | токен хеширует сам | сертификаты RSA |
| ECDSA P-256 | `CKM_ECDSA` | SHA-256 (вычисляет EZP) | `R \|\| S` → DER автоматически |
| ECDSA P-384 | `CKM_ECDSA` | SHA-384 (вычисляет EZP) | `R \|\| S` → DER автоматически |

**Не поддерживается**: ГОСТ-механизмы (`CKM_GOSTR341112_256_WITH_*` и т.п.),
Ed25519/EdDSA, ECDSA P-521, RSA-PSS на токене, DSA. Для ГОСТ нужен отдельный
стек (КриптоПро и т.п.).

Уровни PAdES: B-B / B-T / B-LT / B-LTA — как для обычного подписания (нужен
`tsa_url` в config.json для уровней выше B-B). DocMDP и видимый штамп работают
так же. Подписывать документ, в котором уже есть подписи, можно — своей
подписью токена будет добавлена следующая.

## Команды

```text
esign sign док.pdf [подпись.pdf] --token <модуль> --key-label <метка> [--slot N] [--cert <cert.pem>] [...]
esign batch папка --token <модуль> --key-label <метка> [--slot N] [--cert <cert.pem>] [--invisible] [--allow-active]
esign sign-file документ.docx --token <модуль> --key-label <метка> [--slot N] [--cert <cert.pem>]
esign batch-files папка --token <модуль> --key-label <метка> [--slot N]
esign token-info --token <модуль> [--slot N] [--login] [--json]
```

* `--token <путь>` — путь к модулю PKCS#11 (`libsofthsm2.so`, `eTPKCS11.dll`,
  `/usr/lib/librtpkcs11ecp.so` …). Если не задан — подпись идёт вашим обычным
  `cert.pfx`, поведение как раньше.
* `--key-label` — метка (`CKA_LABEL`) **закрытого ключа** на токене.
* `--slot` — числовой ID слота; по умолчанию берётся первый слот с вставленным
  токеном (`esign token-info` покажет, какой он).
* `--cert` — файл (PEM или DER) с сертификатом, если на токене сертификата нет.
  В PEM можно указать цепочку (лист первым, затем промежуточные).

Где взять PIN: переменная `ESIGN_TOKEN_PIN` или интерактивный ввод без эха.
PIN **никогда** не принимается аргументом командной строки (он попал бы в
историю шелла и `ps`), не сохраняется в `config.json` и не пишется в журнал.
Как и пароль ключа, PIN живёт только в памяти процесса (`mlock` + зануление).

> ⚠ У большинства токенов счётчик неверных попыток ограничен (типично 3–10):
> после исчерпания PIN блокируется и разблокируется только администратором.
> Не «угадывайте» PIN — проверьте его заранее (например, `esign token-info --login`).

## Откуда берётся сертификат

1. Если задан `--cert` — сертификат (и цепочка) читаются из файла; перед
   подписанием проверяется, что его открытый ключ **совпадает** с ключом на
   токене (модуль RSA / точка EC), иначе подпись была бы невалидной — ошибка
   с понятным текстом.
2. Иначе сертификат ищется **на токене** среди `CKO_CERTIFICATE` / X.509:
   * по совпадению `CKA_ID` сертификата и ключа (стандартный способ привязки);
   * затем по совпадению метки с `--key-label`;
   * затем, если на токене единственный сертификат — он и берётся.
   Остальные сертификаты на токене встраиваются в подпись как цепочка.
   Несовпадение ключа и сертификата — ошибка до подписания.
3. Если сертификата нет ни на токене, ни в файле — ошибка с подсказкой.

## Диагностика: `esign token-info`

```text
$ esign token-info --token /var/tmp/softhsm-inst/lib/softhsm/libsofthsm2.so
PKCS#11: /var/tmp/softhsm-inst/lib/softhsm/libsofthsm2.so

Слот 1632493765: EZP-TEST SoftHSM v2 (серийник ...)
  сертификаты:
   - CN=ezp-softhsm-e2e,O=EZP Test | метка ‘ezp-e2e-rsa’
     издатель: CN=ezp-softhsm-e2e,O=EZP Test
     действует до: Dec 7 10:33:00 2026 GMT
     отпечаток SHA-256: 1234 5678 …
  (с --login покажу метки закрытых ключей)

$ esign token-info --token … --login     # с входом по ESIGN_TOKEN_PIN
  закрытые ключи:
   - ezp-e2e-rsa (RSA)
   - ezp-e2e-ec (EC)
```

`--json` отдаёт то же самое машиночитаемо (для скриптов поддержки).

## SoftHSM2 для тестов (Linux)

```bash
# собрать и установить в /var/tmp/softhsm-inst (пример; версия 2.6.1)
tar xzf softhsm.tar.gz && cd SoftHSMv2-2.6.1
cmake -H. -Bbuild -DCMAKE_INSTALL_PREFIX=/var/tmp/softhsm-inst \
      -DCMAKE_INSTALL_SYSCONFDIR=/var/tmp/softhsm-inst/etc \
      -DCMAKE_INSTALL_LOCALSTATEDIR=/var/tmp/softhsm-inst/var \
      -DDEFAULT_TOKENDIR=/var/tmp/softhsm-inst/var/lib/softhsm/tokens/ \
      -DWITH_CRYPTO_BACKEND=openssl -DENABLE_GOST=OFF
make -C build -j2 && make -C build install

# настроить отдельное хранилище токенов и инициализировать один токен
mkdir -p /var/tmp/softhsm-tokens && chmod 1777 /var/tmp/softhsm-tokens
cat > /var/tmp/softhsm2.conf <<'EOF'
directories.tokendir = /var/tmp/softhsm-tokens
objectstore.backend = file
log.level = ERROR
EOF
export SOFTHSM2_CONF=/var/tmp/softhsm2.conf
/var/tmp/softhsm-inst/bin/softhsm2-util --module /var/tmp/softhsm-inst/lib/softhsm/libsofthsm2.so \
    --init-token --free --label ezp-test --so-pin 12345678 --pin 87654321
```

Ключи и самоподписанный сертификат сгенерирует интеграционный тест
(`crates/esign-core/tests/pkcs11_softhsm.rs`) — но **только на отдельном
тестовом токене**:

```bash
export ESIGN_TEST_PKCS11_MODULE=/var/tmp/softhsm-inst/lib/softhsm/libsofthsm2.so
export ESIGN_TEST_PKCS11_PIN=87654321
cargo test -p esign-core --test pkcs11_softhsm -- --nocapture
```

Без `ESIGN_TEST_PKCS11_MODULE` тест пропускается (так он ведёт себя на CI).
НИКОГДА не указывайте тест на боевой токен: ключевые пары и сертификаты
`ezp-e2e-*` будут созданы без спроса.

## Быстрая проверка окружения: `esign doctor`

`doctor` сможет подсказать проблему с модулем, если вы укажете его:

```bash
export ESIGN_TOKEN_MODULE=/путь/к/libsofthsm2.so   # только инвентаризация, без PIN
esign doctor          # покажет: PKCS#11: ✓ … — слотов с токеном: N, сертификатов: M
```

Без переменной секция показывается как «не задан» и на итоговый код возврата
не влияет; недоступный модуль — отдельная запись `✗` и `problems += 1`.

## Ограничения и честные оговорки

* ГОСТ-схемы не поддерживаются вообще (ни подписание, ни проверка).
* Поддерживаются RSA-2048+ и EC P-256/P-384; кривая P-521, RSA-PSS на токене — нет.
* Проверка подписи токена (PAdES-верификация) не отличается от обычной — сертификат
  токена обычно самоподписанный/корпоративный: добавьте его отпечаток в `trust/*.pem`.
* B-LT/B-LTA: материал для DSS (сертификаты/CRL/OCSP) собирается из самой подписи,
  как обычно; сам токен для этого не нужен.
* `batch` открывает одну сессию на всю папку (один ввод PIN на пакет).
* Закрытый ключ на токене не экспортируемый — резервное копирование решайте
  средствами самого токена/HSM (например, R-Utilities для Рутокена).
* Журнал (`esign journal`) отмечает токенные подписи (`token=<метка> slot=<id>`).
