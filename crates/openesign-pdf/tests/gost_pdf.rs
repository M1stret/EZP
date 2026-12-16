//! E2E: подпись PDF ГОСТ-ключом (ГОСТ Р 34.10-2012-256 + Стрибог-256) и
//! последующая проверка тем же инструментом.
//!
//! Проверяется весь путь целиком: `openesign generate --algo gost2012-256` (файлы
//! ключа/сертификата) → `openesign_pdf::sign_one_gost` → CMS со signed-атрибутами
//! (RFC 9215) → `openesign_pdf::check_pdf` → ветка ГОСТ в `pdf_signer`.
//!
//! Доверие: `save_identity` кладёт сертификат и в `cert/cert.pem`, а проверка
//! считает этот файл корнем доверия для собственных подписей (так же устроен
//! путь RSA). Поэтому `trusted` ожидается **true** — сертификат находит сам себя
//! по отпечатку. Криптографию (`intact`) проверяем отдельно: именно её ломала бы
//! отсутствующая ГОСТ-ветка.

use std::path::Path;

/// Оба теста пишут в `OPENESIGN_DATA_DIR` — переменная окружения процесса, а libtest
/// по умолчанию запускает тесты в потоках. Поэтому тесты идут строго по очереди:
/// иначе один перезапишет `cert/cert.pem` другого, и «доверие» станет плавающим.
static DATA_DIR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Изолированный каталог данных; блокировка живёт, пока живёт guard.
fn data_dir(name: &str) -> (std::sync::MutexGuard<'static, ()>, std::path::PathBuf) {
    let guard = DATA_DIR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir =
        std::env::temp_dir().join(format!("openesign-gost-pdf-{}-{name}", std::process::id()));
    std::env::set_var("OPENESIGN_DATA_DIR", &dir);
    std::fs::create_dir_all(dir.join("cert")).expect("каталог данных");
    (guard, dir)
}

#[test]
#[allow(clippy::field_reassign_with_default)] // настройки читаются по шагам, литерал был бы нечитаем
fn sign_and_verify_pdf_with_gost_key() {
    let (_lock, dir) = data_dir("sign");

    // 1. Ключ и самоподписанный сертификат — ровно как их пишет CLI.
    let identity = openesign_core::gost::generate_identity(
        &openesign_core::gost::SelfSignedParams::new("Тест ГОСТ PDF", 30),
    )
    .expect("ГОСТ-идентичность");
    let (key_path, cert_path) =
        openesign_core::gost::save_identity(&dir.join("cert"), &identity).expect("файлы ключа");
    assert!(key_path.exists() && cert_path.exists());

    // 2. Настройки: без TSA (уровень B-B), без штампа.
    let mut cfg = openesign_core::Config::default();
    cfg.common_name = "Тест ГОСТ PDF".to_string();
    cfg.tsa_url = String::new();
    cfg.pades_lta = false;
    cfg.invisible_signature = false;
    cfg.docmdp_no_changes = false;

    // 3. Демо-документ из репозитория.
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/interop/demo.pdf");
    assert!(src.exists(), "нет тестового PDF: {}", src.display());
    let dst = dir.join("demo_signed_gost.pdf");

    let result = openesign_pdf::sign_one_gost(&src, &dst, &cfg, None, true, false)
        .expect("подпись PDF ГОСТ-ключом");
    assert!(dst.exists(), "подписанный файл не создан");
    assert_eq!(result.pades, "B-B");
    assert!(result.invisible, "ожидалась невидимая подпись");

    // 4. Проверка: подпись обязана быть криптографически целой.
    let check = openesign_pdf::check_pdf(&dst, &cfg).expect("проверка подписанного PDF");
    assert_eq!(
        check.signatures.len(),
        1,
        "ожидалась ровно одна подпись, найдено {}",
        check.signatures.len()
    );
    let sig = &check.signatures[0];
    assert!(
        sig.intact,
        "ГОСТ-подпись не прошла криптографическую проверку (intact=false): {}",
        sig.signer
    );
    // Свой сертификат лежит в cert/cert.pem — он и есть корень доверия.
    assert!(
        sig.trusted,
        "свой ГОСТ-сертификат из cert/cert.pem должен считаться доверенным"
    );
    assert_eq!(sig.matched_by.as_deref(), Some("ваш cert.pem"));
    assert!(
        check.ok,
        "подписанный своим ключом PDF должен проверяться как ok"
    );
}

#[test]
#[allow(clippy::field_reassign_with_default)] // см. выше
fn tampered_gost_pdf_is_reported_broken() {
    let (_lock, dir) = data_dir("tamper");

    let identity = openesign_core::gost::generate_identity(
        &openesign_core::gost::SelfSignedParams::new("Тест порчи", 30),
    )
    .expect("ГОСТ-идентичность");
    openesign_core::gost::save_identity(&dir.join("cert"), &identity).expect("файлы ключа");

    let mut cfg = openesign_core::Config::default();
    cfg.common_name = "Тест порчи".to_string();
    cfg.tsa_url = String::new();
    cfg.pades_lta = false;
    cfg.docmdp_no_changes = false;

    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/interop/demo.pdf");
    let dst = dir.join("tampered_gost.pdf");
    openesign_pdf::sign_one_gost(&src, &dst, &cfg, None, true, false).expect("подпись");

    // Портим байт в середине файла (вне зоны подписи — подпись покрывает
    // байтовый диапазон, поэтому изменение содержимого ломает проверку).
    let mut bytes = std::fs::read(&dst).expect("чтение");
    let pos = bytes.len() / 3;
    bytes[pos] ^= 0xff;
    std::fs::write(&dst, &bytes).expect("запись");

    // Испорченный файл может либо разобраться (тогда подпись обязана быть
    // признана нецелой), либо не разобраться вовсе — это тоже «сломан».
    match openesign_pdf::check_pdf(&dst, &cfg) {
        Err(_) => {}
        Ok(check) => {
            assert!(!check.ok, "испорченный документ признан корректным");
            if let Some(sig) = check.signatures.first() {
                assert!(!sig.intact, "нарушенный байтовый диапазон признан целым");
            }
        }
    }
}
