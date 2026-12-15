//! Сквозной тест ГОСТ-пути PKCS#11 на мок-модуле `gost-token-mock`.
//!
//! Зачем: ГОСТ 2012 на реальном носителе проверить негде (нет ни Рутокена, ни
//! JaCarta), SoftHSM ГОСТ не умеет, а плумбинг проверить надо — иначе первая же
//! ошибка вылезет у пользователя с токеном. Мок-модуль (`crates/gost-token-mock`)
//! отдаёт настоящую ГОСТ-подпись настоящим ключом из `openesign-gost`, поэтому
//! здесь проверяется весь путь: `C_GetMechanismList` → выбор механизма ТК 26 →
//! `C_Sign` → самопроверка подписи по сертификату → сборка CMS → проверка CMS.
//!
//! Запуск (нужен собранный мок):
//!
//! ```text
//! cargo build -p gost-token-mock
//! OPENESIGN_MOCK_PKCS11=$PWD/target/debug/libgost_token_mock.so \
//!     cargo test -p openesign-core --test gost_token_mock
//! ```
//!
//! Без `OPENESIGN_MOCK_PKCS11` тесты **пропускаются** (как SoftHSM-тест без
//! модуля), поэтому `cargo test` в любом окружении остаётся зелёным.

use std::path::{Path, PathBuf};

use openesign_core::pkcs11::{self, TokenKeyKind, TokenSession, TokenSpec};
use openesign_core::{Config, SecretHolder};

fn module_path() -> Option<PathBuf> {
    std::env::var_os("OPENESIGN_MOCK_PKCS11").map(PathBuf::from)
}

/// Мок не задан — тест пропускается (как SoftHSM-тест без модуля).
fn ran_or_skip(ran: Option<()>) {
    if ran.is_none() {
        eprintln!("пропуск: OPENESIGN_MOCK_PKCS11 не задан (cargo build -p gost-token-mock)");
    }
}

/// Один и тот же мок-модуль живёт в процессе один раз (C_Initialize —
/// глобальная), а тесты идут параллельно в разных потоках. Поэтому всё, что
/// касается загрузки модуля и подмены переменных окружения, сериализуем.
fn with_mock<T>(mode: &str, swap_rs: bool, f: impl FnOnce(&Path) -> T) -> Option<T> {
    let module = module_path()?;
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Ключ и самоподписанный сертификат — настоящие, из ГОСТ-криптографии.
    let params = openesign_core::gost::SelfSignedParams::new("Мок-токен ГОСТ", 30);
    let identity = openesign_core::gost::generate_identity(&params).expect("идентичность ГОСТ");
    let dir = std::env::temp_dir().join(format!("openesign-mock-gost-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("key.le");
    let cert_path = dir.join("cert.der");
    std::fs::write(&key_path, identity.secret.to_le_vec()).unwrap();
    std::fs::write(&cert_path, &identity.cert_der).unwrap();

    std::env::set_var("MOCK_GOST_KEY_LE", &key_path);
    std::env::set_var("MOCK_GOST_CERT", &cert_path);
    std::env::set_var("MOCK_GOST_LABEL", "gost-mock-key");
    std::env::set_var("MOCK_GOST_MODE", mode);
    if swap_rs {
        std::env::set_var("MOCK_GOST_SWAP_RS", "1");
    } else {
        std::env::remove_var("MOCK_GOST_SWAP_RS");
    }

    let out = f(&module);
    let _ = std::fs::remove_dir_all(&dir);
    Some(out)
}

fn spec(module: &Path) -> TokenSpec {
    TokenSpec {
        module: module.to_path_buf(),
        slot: None,
        key_label: "gost-mock-key".to_string(),
        cert_path: None,
    }
}

fn open_token(module: &Path) -> TokenSession {
    let mut pin = SecretHolder::new();
    pin.set("12345678"); // PIN мока
    TokenSession::open(&spec(module), &pin).expect("TokenSession::open на мок-модуле")
}

#[test]
fn gost_token_full_path() {
    let ran = with_mock("combined", false, |module| {
        let token = open_token(module);

        // 1. Тип ключа определён по сертификату (CKA_KEY_TYPE вендорский).
        assert_eq!(token.key_kind(), TokenKeyKind::Gost256);

        // 2. Модуль рекламирует комбинированный механизм — выбран он.
        let mechs = token.gost_mechanisms();
        assert!(mechs.sign_256, "комбинированный 256-механизм не найден");
        assert!(
            openesign_core::pkcs11_gost::plan_for_256(&mechs).is_ok(),
            "план подписи 256 должен быть доступен"
        );

        // 3. Отсоединённая CMS-подпись и её проверка.
        let dir = std::env::temp_dir().join(format!("openesign-mock-cms-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("document.bin");
        std::fs::write(&target, b"gost pkcs11 mock payload\x00\x01\x02").unwrap();

        let prev = std::env::var_os("OPENESIGN_DATA_DIR");
        std::env::set_var("OPENESIGN_DATA_DIR", &dir);
        let cfg = Config::load().expect("config");

        let hash = openesign_core::cms::sign_detached_external(&cfg, &target, &token)
            .expect("ГОСТ-подпись на мок-токене");
        assert!(!hash.is_empty());

        let sig_path = target.with_file_name("document.bin.sig");
        assert!(sig_path.exists(), "файл .sig не создан");
        let verify = openesign_core::cms::verify_detached(&cfg, &target, &sig_path)
            .expect("verify_detached");
        assert!(verify.ok, "ГОСТ-подпись с токена не сошлась при проверке");

        // 4. Подмена данных ломает проверку — иначе тест ничего не стоит.
        std::fs::write(&target, b"forged payload").unwrap();
        let bad = openesign_core::cms::verify_detached(&cfg, &target, &sig_path)
            .expect("verify_detached forged");
        assert!(!bad.ok, "подпись сошлась на подменённых данных!");

        // 5. Инвентаризация видит ГОСТ-возможности слота.
        let inv = pkcs11::inventory(&spec(module), None).expect("inventory");
        let slot = inv.slots.first().expect("слот");
        assert!(slot.gost.sign_256, "token-info не покажет ГОСТ-подпись");

        match prev {
            Some(d) => std::env::set_var("OPENESIGN_DATA_DIR", d),
            None => std::env::remove_var("OPENESIGN_DATA_DIR"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    });
    ran_or_skip(ran);
}

/// Модуль отдаёт `r‖s` вместо `s‖r`. Подпись должна быть исправлена
/// (перестановкой половин), а не молча положена в документ как есть.
#[test]
fn gost_token_swapped_halves_are_fixed() {
    let ran = with_mock("combined", true, |module| {
        let token = open_token(module);
        let data = b"payload for swapped signature test";
        let raw = token
            .sign_data(data)
            .expect("подпись с переставленными половинами");

        // Проверяем напрямую: то, что вернул OpenESign, обязано сходиться.
        let cert = &token.certificate_ders()[0];
        let digest = openesign_gost::streebog256(data);
        let pk = openesign_core::gost::cert_public_key(cert).expect("публичный ключ");
        assert!(
            openesign_gost::verify_slice(&digest, &pk, &raw, &openesign_gost::GOST_256_PARAM_SET_A),
            "перестановка половин не спасла подпись"
        );
    });
    ran_or_skip(ran);
}

/// Модуль умеет только «сырой» `CKM_GOSTR3410` (подпись готового хэша).
/// Открытие сессии такому модулю не мешает, но подписывать им нельзя — и
/// сообщение об этом должно называть механизм, которого не хватает.
#[test]
fn gost_token_raw_only_module_is_rejected() {
    let ran = with_mock("raw", false, |module| {
        let token = open_token(module);
        let err = token
            .sign_data(b"data for raw-only module")
            .expect_err("модуль только с CKM_GOSTR3410 подписывать не должен");
        assert!(
            err.contains("CKM_GOSTR3410_WITH_GOSTR3411_2012_256"),
            "ошибка не подсказывает, какой механизм нужен: {err}"
        );
    });
    ran_or_skip(ran);
}

/// Модуль без ГОСТ-механизмов вовсе: ГОСТ-ключ требует ГОСТ-механизм, и это
/// должно быть видно из сообщения.
#[test]
fn gost_token_without_mechanisms_is_rejected() {
    let ran = with_mock("none", false, |module| {
        let mut pin = SecretHolder::new();
        pin.set("12345678");
        let err = match TokenSession::open(&spec(module), &pin) {
            Ok(_) => {
                // Открытие может пройти (тип ключа берётся из сертификата),
                // но подпись обязана отказать.
                let token = TokenSession::open(&spec(module), &pin).unwrap();
                token
                    .sign_data(b"data")
                    .expect_err("подпись без ГОСТ-механизма невозможна")
            }
            Err(e) => e.to_string(),
        };
        assert!(!err.is_empty());
    });
    ran_or_skip(ran);
}
