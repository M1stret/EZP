//! OpenESign GUI — Tauri 2. Фронтенд (ui/) вызывает эти команды через
//! `window.__TAURI__.core.invoke(...)`. Вся криптография — в `openesign-core`
//! и `openesign-pdf`, здесь только состояние (пароль с TTL, блокировка) и IPC.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;

use openesign_core::audit::Audit;
use openesign_core::config::Config;
use openesign_core::secret::SecretHolder;
use openesign_pdf::{check_pdf, sign_one, PdfCheckResult, SignResult};
use serde::{Deserialize, Serialize};
use tauri::{Emitter, State};

/// Пароль живёт в памяти 15 минут (как в Python-версии).
const PASSWORD_TTL: Duration = Duration::from_secs(15 * 60);

pub struct AppState {
    cfg: Mutex<Config>,
    holder: Mutex<SecretHolder>,
    pw: Mutex<PwState>,
}

#[derive(Default)]
struct PwState {
    fails: u32,
    locked_until: Option<Instant>,
    expires_at: Option<Instant>,
}

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// --------------------------------------------------------------------------
// Пароль
// --------------------------------------------------------------------------

#[derive(Serialize, Clone)]
pub struct SecretState {
    pub set: bool,
    pub ttl_left: u64,
    pub locked_for: u64,
    pub fails: u32,
    pub page_locked: bool,
}

/// Проверяет пароль по cert.pfx и запоминает его на 15 минут.
/// При 3+ ошибках — блокировка 30 с, 60 с, … до 10 мин (как в Python).
#[tauri::command]
async fn unlock(state: State<'_, AppState>, password: Option<String>) -> Result<(), String> {
    let now = Instant::now();
    {
        let pw = state.pw.lock().unwrap();
        if let Some(until) = pw.locked_until {
            if until > now {
                return Err(format!(
                    "Слишком много попыток. Приложение заблокировано на {} с.",
                    (until - now).as_secs()
                ));
            }
        }
    }
    let pfx = state.cfg.lock().unwrap().pfx_path();
    let pw_for_task = password.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        openesign_core::certgen::load_pfx(&pfx, pw_for_task.as_deref())
    })
    .await
    .map_err(|e| err(e))?
    .map(|_| ())
    .map_err(|e| err(e));

    let mut pw = state.pw.lock().unwrap();
    match result {
        Ok(()) => {
            pw.fails = 0;
            pw.locked_until = None;
            pw.expires_at = Some(now + PASSWORD_TTL);
            let mut holder = state.holder.lock().unwrap();
            if let Some(p) = password {
                holder.set(&p);
            } else {
                holder.clear(); // ключ без пароля
                holder.set("");
            }
            Ok(())
        }
        Err(e) => {
            pw.fails += 1;
            if pw.fails >= 3 {
                let pause = (30u64 * 2u64.pow(pw.fails - 3)).min(600);
                pw.locked_until = Some(now + Duration::from_secs(pause));
                return Err(format!(
                    "{e}\nПриложение заблокировано на {pause} с. (попыток: {})",
                    pw.fails
                ));
            }
            Err(format!("{e} (попыток: {})", pw.fails))
        }
    }
}

/// Получить действующий пароль или ошибку (истёк TTL / не вводился).
fn current_password(state: &AppState) -> Result<Option<String>, String> {
    let mut pw = state.pw.lock().unwrap();
    if let Some(exp) = pw.expires_at {
        if Instant::now() > exp {
            pw.expires_at = None;
            state.holder.lock().unwrap().clear();
        }
    }
    let holder = state.holder.lock().unwrap();
    if !holder.is_set() {
        return Err("Сначала введите пароль ключа (кнопка «Разблокировать» вверху).".into());
    }
    let pw = holder.unlock().unwrap_or_default();
    Ok(if pw.is_empty() { None } else { Some(pw) })
}

#[tauri::command]
fn lock(state: State<'_, AppState>) {
    state.holder.lock().unwrap().clear();
    state.pw.lock().unwrap().expires_at = None;
}

#[tauri::command]
fn secret_state(state: State<'_, AppState>) -> SecretState {
    let mut pw = state.pw.lock().unwrap();
    let now = Instant::now();
    if let Some(exp) = pw.expires_at {
        if now > exp {
            pw.expires_at = None;
            state.holder.lock().unwrap().clear();
        }
    }
    SecretState {
        set: pw.expires_at.is_some(),
        ttl_left: pw.expires_at.map(|e| (e - now).as_secs()).unwrap_or(0),
        locked_for: pw.locked_until.map(|e| (e - now).as_secs()).unwrap_or(0),
        fails: pw.fails,
        page_locked: state.holder.lock().unwrap().is_page_locked(),
    }
}

// --------------------------------------------------------------------------
// Конфиг и сертификат
// --------------------------------------------------------------------------

#[tauri::command]
fn load_config(state: State<'_, AppState>) -> Config {
    state.cfg.lock().unwrap().clone()
}

#[tauri::command]
fn save_config(state: State<'_, AppState>, cfg: Config) -> Result<(), String> {
    validate_config(&cfg)?;
    cfg.save().map_err(err)?;
    *state.cfg.lock().unwrap() = cfg;
    Ok(())
}

/// Мягкая валидация (как в Python: значения проверяются при сохранении).
fn validate_config(cfg: &Config) -> Result<(), String> {
    if cfg.common_name.trim().is_empty() {
        return Err("Не заполнено «ФИО владельца» (common_name).".into());
    }
    if cfg.key_size < 2048 || cfg.key_size > 8192 || cfg.key_size % 256 != 0 {
        return Err("key_size должен быть 2048–8192 и кратен 256.".into());
    }
    if cfg.valid_days == 0 || cfg.valid_days > 3650 {
        return Err("valid_days должен быть от 1 до 3650.".into());
    }
    if cfg.stamp_box[0] < 0 || cfg.stamp_box[1] < 0 {
        return Err("stamp_box: X и Y не могут быть отрицательными.".into());
    }
    if cfg.stamp_box[2] <= 0 || cfg.stamp_box[3] <= 0 {
        return Err("stamp_box: ширина и высота должны быть больше 0.".into());
    }
    if cfg.stamp_font_size == 0 || cfg.stamp_font_size > 48 {
        return Err("stamp_font_size должен быть 1–48.".into());
    }
    if !cfg.tsa_url.is_empty()
        && !(cfg.tsa_url.starts_with("http://") || cfg.tsa_url.starts_with("https://"))
    {
        return Err("tsa_url должен начинаться с http:// или https://".into());
    }
    if !cfg.verify_url.is_empty()
        && !(cfg.verify_url.starts_with("http://") || cfg.verify_url.starts_with("https://"))
    {
        return Err("verify_url должен начинаться с http:// или https://".into());
    }
    if !cfg.email.is_empty() && !cfg.email.contains('@') {
        return Err("email должен содержать @.".into());
    }
    if cfg.token.enabled {
        if cfg.token.module.trim().is_empty() {
            return Err("Токен: укажите путь к модулю PKCS#11.".into());
        }
        if cfg.token.key_label.trim().is_empty() {
            return Err("Токен: укажите метку закрытого ключа.".into());
        }
        let slot = cfg.token.slot.trim();
        if !slot.is_empty() && slot.parse::<u64>().is_err() {
            return Err(format!(
                "Токен: слот «{slot}» — не число (пусто — первый со вставленным токеном)."
            ));
        }
        let cert = cfg.token.cert_path.trim();
        if !cert.is_empty() && !std::path::Path::new(cert).is_file() {
            return Err(format!("Токен: сертификат не найден: {cert}"));
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub struct CertStatus {
    pub exists: bool,
    pub info: Option<openesign_core::trust::OwnCertInfo>,
    pub page_locked: bool,
}

#[tauri::command]
fn cert_status(state: State<'_, AppState>) -> CertStatus {
    let cfg = state.cfg.lock().unwrap().clone();
    let exists = cfg.cert_path().exists();
    CertStatus {
        exists,
        info: openesign_core::trust::own_cert_info(&cfg),
        page_locked: state.holder.lock().unwrap().is_page_locked(),
    }
}

#[tauri::command]
async fn generate_cert(
    state: State<'_, AppState>,
    password: Option<String>,
) -> Result<openesign_core::certgen::CertInfo, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let pw_for_task = password.clone();
    let info = tauri::async_runtime::spawn_blocking(move || {
        openesign_core::certgen::generate_certificate(&cfg, pw_for_task.as_deref())
    })
    .await
    .map_err(err)?
    .map_err(err)?;
    // Новый ключ — сразу разблокировать, чтобы не вводить пароль повторно.
    {
        let mut pw = state.pw.lock().unwrap();
        pw.fails = 0;
        pw.locked_until = None;
        pw.expires_at = Some(Instant::now() + PASSWORD_TTL);
        let mut holder = state.holder.lock().unwrap();
        match password {
            Some(p) => holder.set(&p),
            None => holder.set(""),
        }
    }
    Ok(info)
}

// --------------------------------------------------------------------------
// Подписание и проверка
// --------------------------------------------------------------------------

#[tauri::command]
async fn sign_pdf(
    state: State<'_, AppState>,
    path: String,
    out_path: Option<String>,
    invisible: bool,
    allow_active: bool,
) -> Result<SignResult, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let password = current_password(&state)?;
    let src = std::path::PathBuf::from(&path);
    let dst = match out_path {
        Some(p) if !p.is_empty() => std::path::PathBuf::from(p),
        _ => src.with_file_name(format!(
            "{}_signed.pdf",
            src.file_stem().unwrap_or_default().to_string_lossy()
        )),
    };
    tauri::async_runtime::spawn_blocking(move || {
        sign_one(
            &src,
            &dst,
            &cfg,
            password.as_deref(),
            invisible,
            allow_active,
        )
    })
    .await
    .map_err(err)?
    .map_err(err)
}

#[derive(Serialize)]
pub struct BatchItem {
    pub name: String,
    pub status: String, // ok | active | error
    pub message: String,
    pub output: String,
}

#[derive(Serialize)]
pub struct BatchReport {
    pub done: usize,
    pub skipped: usize,
    pub failed: usize,
    pub out_dir: String,
    pub report_path: String,
    pub items: Vec<BatchItem>,
}

/// Общий цикл пакетного подписания: папка → signed/<имя>_signed.pdf + _batch_report.txt.
/// `sign(src, dst)` — подписыватель (pfx или токен).
fn run_batch(
    app: &tauri::AppHandle,
    folder: &std::path::Path,
    mut sign: impl FnMut(&std::path::Path, &std::path::Path) -> openesign_pdf::Result<SignResult>,
) -> Result<BatchReport, String> {
    if !folder.is_dir() {
        return Err("Это не папка.".into());
    }
    let out_dir = folder.join("signed");
    std::fs::create_dir_all(&out_dir).map_err(err)?;
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&folder)
        .map_err(err)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().map(|e| e == "pdf").unwrap_or(false))
        .filter(|p| {
            !p.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .ends_with("_signed")
        })
        .collect();
    files.sort();
    let mut report = BatchReport {
        done: 0,
        skipped: 0,
        failed: 0,
        out_dir: out_dir.to_string_lossy().into_owned(),
        report_path: String::new(),
        items: Vec::new(),
    };
    let total = files.len();
    let mut txt = format!(
        "ОТЧЁТ О ПАКЕТНОМ ПОДПИСАНИИ\nПапка   : {}\nНачато  : {} (UTC)\n\n",
        folder.display(),
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ")
    );
    for (i, src) in files.iter().enumerate() {
        let name = src
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let dst = out_dir.join(format!(
            "{}_signed.pdf",
            src.file_stem().unwrap_or_default().to_string_lossy()
        ));
        let item = match sign(src, &dst) {
            Ok(_) => {
                report.done += 1;
                txt.push_str(&format!("{name} | OK\n"));
                BatchItem {
                    name: name.clone(),
                    status: "ok".into(),
                    message: format!("PAdES, {}", dst.display()),
                    output: dst.to_string_lossy().into_owned(),
                }
            }
            Err(openesign_pdf::PdfError::ActiveContent(f)) => {
                report.skipped += 1;
                txt.push_str(&format!("{name} | АКТИВНОЕ СОДЕРЖИМОЕ\n"));
                BatchItem {
                    name: name.clone(),
                    status: "active".into(),
                    message: format!("активное содержимое: {f}"),
                    output: String::new(),
                }
            }
            Err(e) => {
                report.failed += 1;
                txt.push_str(&format!("{name} | ОШИБКА: {e}\n"));
                BatchItem {
                    name: name.clone(),
                    status: "error".into(),
                    message: e.to_string(),
                    output: String::new(),
                }
            }
        };
        report.items.push(item);
        let _ = app.emit(
            "batch-progress",
            serde_json::json!({ "done": i + 1, "total": total }),
        );
    }
    txt.push_str(&format!(
        "\nИтого: подписано {}, пропущено {}, ошибок {}\n",
        report.done, report.skipped, report.failed
    ));
    let report_path = out_dir.join("_batch_report.txt");
    let _ = std::fs::write(&report_path, &txt);
    report.report_path = report_path.to_string_lossy().into_owned();
    Ok(report)
}

#[tauri::command]
async fn sign_batch(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    folder: String,
    invisible: bool,
    allow_active: bool,
) -> Result<BatchReport, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let password = current_password(&state)?;
    let folder = std::path::PathBuf::from(folder);
    tauri::async_runtime::spawn_blocking(move || {
        run_batch(&app, &folder, |src, dst| {
            sign_one(src, dst, &cfg, password.as_deref(), invisible, allow_active)
        })
    })
    .await
    .map_err(err)?
}

#[tauri::command]
async fn sign_batch_token(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    folder: String,
    invisible: bool,
    allow_active: bool,
    pin: Option<String>,
) -> Result<BatchReport, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let folder = std::path::PathBuf::from(folder);
    tauri::async_runtime::spawn_blocking(move || {
        let token = open_token_session(&cfg, pin)?;
        run_batch(&app, &folder, |src, dst| {
            openesign_pdf::sign_one_external(src, dst, &cfg, &token, invisible, allow_active)
        })
    })
    .await
    .map_err(err)?
}

// --------------------------------------------------------------------------
// Токен (PKCS#11): C_Sign внутри устройства, PIN нигде не хранится
// --------------------------------------------------------------------------

/// Собрать TokenSpec из сохранённых настроек; понятные ошибки вместо паники.
fn token_spec_from_cfg(cfg: &Config) -> Result<openesign_core::pkcs11::TokenSpec, String> {
    let module = cfg.token.module.trim();
    if module.is_empty() {
        return Err(
            "В настройках не указан путь к модулю PKCS#11 (раздел «Токен (PKCS#11)»).".into(),
        );
    }
    let key_label = cfg.token.key_label.trim();
    if key_label.is_empty() {
        return Err(
            "В настройках не указана метка закрытого ключа (раздел «Токен (PKCS#11)»).".into(),
        );
    }
    let slot = match cfg.token.slot.trim() {
        "" => None,
        s => Some(s.parse::<u64>().map_err(|_| {
            format!("Слот «{s}» — не число. Оставьте пустым для первого слота с токеном.")
        })?),
    };
    let cert_path = match cfg.token.cert_path.trim() {
        "" => None,
        p => Some(std::path::PathBuf::from(p)),
    };
    Ok(openesign_core::pkcs11::TokenSpec {
        module: std::path::PathBuf::from(module),
        slot,
        key_label: key_label.to_string(),
        cert_path,
    })
}

/// Открыть сессию токена: PIN нужен один раз на операцию (пакет — один вход).
/// PIN не сохраняется — живёт только в lock-памяти SecretHolder и зануляется при выходе.
fn open_token_session(
    cfg: &Config,
    pin: Option<String>,
) -> Result<openesign_core::pkcs11::TokenSession, String> {
    let spec = token_spec_from_cfg(cfg)?;
    let pin = pin
        .map(|p| p.trim_end_matches(['\r', '\n']).to_string())
        .filter(|p| !p.is_empty())
        .ok_or_else(|| "Нужен PIN токена.".to_string())?;
    let mut holder = SecretHolder::new();
    holder.set(&pin);
    openesign_core::pkcs11::TokenSession::open(&spec, &holder).map_err(err)
}

/// Инвентаризация модуля для кнопки «Проверить модуль» в настройках.
/// Без PIN — слоты и сертификаты; с PIN — дополнительно метки закрытых ключей.
#[tauri::command]
async fn token_inventory(
    module: String,
    slot: Option<u64>,
    pin: Option<String>,
) -> Result<openesign_core::pkcs11::TokenInventory, String> {
    let module = module.trim().to_string();
    if module.is_empty() {
        return Err("Укажите путь к модулю PKCS#11.".into());
    }
    if !std::path::Path::new(&module).exists() {
        return Err(format!("Модуль PKCS#11 не найден: {module}"));
    }
    let spec = openesign_core::pkcs11::TokenSpec {
        module: std::path::PathBuf::from(module),
        slot,
        key_label: String::new(),
        cert_path: None,
    };
    let holder = pin
        .map(|p| p.trim_end_matches(['\r', '\n']).to_string())
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut h = SecretHolder::new();
            h.set(&p);
            h
        });
    tauri::async_runtime::spawn_blocking(move || {
        openesign_core::pkcs11::inventory(&spec, holder.as_ref())
    })
    .await
    .map_err(err)?
    .map_err(err)
}

#[tauri::command]
async fn sign_pdf_token(
    state: State<'_, AppState>,
    path: String,
    out_path: Option<String>,
    invisible: bool,
    allow_active: bool,
    pin: Option<String>,
) -> Result<SignResult, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let src = std::path::PathBuf::from(&path);
    let dst = match out_path {
        Some(p) if !p.is_empty() => std::path::PathBuf::from(p),
        _ => src.with_file_name(format!(
            "{}_signed.pdf",
            src.file_stem().unwrap_or_default().to_string_lossy()
        )),
    };
    tauri::async_runtime::spawn_blocking(move || {
        let token = open_token_session(&cfg, pin)?;
        openesign_pdf::sign_one_external(&src, &dst, &cfg, &token, invisible, allow_active)
            .map_err(err)
    })
    .await
    .map_err(err)?
}

#[tauri::command]
async fn sign_file_token(
    state: State<'_, AppState>,
    path: String,
    pin: Option<String>,
) -> Result<SignFileResult, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let target = std::path::PathBuf::from(&path);
    let (sig_path, hash) = tauri::async_runtime::spawn_blocking(move || {
        let token = open_token_session(&cfg, pin)?;
        let hash =
            openesign_core::cms::sign_detached_external(&cfg, &target, &token).map_err(err)?;
        let sig = target.with_file_name(format!(
            "{}.sig",
            target.file_name().unwrap_or_default().to_string_lossy()
        ));
        Ok::<_, String>((sig, hash))
    })
    .await
    .map_err(err)??;
    Ok(SignFileResult {
        sig_path: sig_path.to_string_lossy().into_owned(),
        hash: openesign_core::config::fp_grouped(&hash),
    })
}

#[derive(Serialize)]
pub struct SignFileResult {
    pub sig_path: String,
    pub hash: String,
}

#[tauri::command]
async fn sign_file(state: State<'_, AppState>, path: String) -> Result<SignFileResult, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let password = current_password(&state)?;
    let target = std::path::PathBuf::from(&path);
    let (sig_path, hash) = tauri::async_runtime::spawn_blocking(move || {
        let hash = openesign_core::cms::sign_detached(&cfg, &target, password.as_deref())?;
        let sig = target.with_file_name(format!(
            "{}.sig",
            target.file_name().unwrap_or_default().to_string_lossy()
        ));
        Ok::<_, openesign_core::CoreError>((sig, hash))
    })
    .await
    .map_err(err)?
    .map_err(err)?;
    Ok(SignFileResult {
        sig_path: sig_path.to_string_lossy().into_owned(),
        hash: openesign_core::config::fp_grouped(&hash),
    })
}

#[tauri::command]
async fn verify_pdf(path: String, state: State<'_, AppState>) -> Result<PdfCheckResult, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let p = std::path::PathBuf::from(path);
    tauri::async_runtime::spawn_blocking(move || check_pdf(&p, &cfg))
        .await
        .map_err(err)?
        .map_err(err)
}

#[tauri::command]
async fn verify_file(
    path: String,
    sig_path: String,
    state: State<'_, AppState>,
) -> Result<openesign_core::cms::DetachedVerifyResult, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let p = std::path::PathBuf::from(path);
    let s = std::path::PathBuf::from(sig_path);
    tauri::async_runtime::spawn_blocking(move || openesign_core::cms::verify_detached(&cfg, &p, &s))
        .await
        .map_err(err)?
        .map_err(err)
}

// --------------------------------------------------------------------------
// Штамп: предпросмотр, страница, сертификат для доверия
// --------------------------------------------------------------------------

#[derive(Serialize)]
pub struct StampPreview {
    /// data:image/png;base64,…
    pub png: String,
    pub width_pt: f32,
    pub height_pt: f32,
    pub lines: Vec<String>,
}

/// Штамп именно так, как он будет вставлен в PDF: PNG + размер в пунктах.
/// `cfg` — если передан, предпросмотр по этим (возможно, несохранённым)
/// настройкам; иначе — по сохранённым в config.json.
#[tauri::command]
fn stamp_preview(state: State<'_, AppState>, cfg: Option<Config>) -> Result<StampPreview, String> {
    let cfg = match cfg {
        Some(c) => c,
        None => state.cfg.lock().unwrap().clone(),
    };
    let fp = openesign_core::trust::own_fingerprint(&cfg).unwrap_or_default();
    let grouped = openesign_core::config::fp_grouped(&fp);
    let lines = openesign_pdf::stamp::compose_lines(&cfg, &grouped);
    let (png, w, h) = openesign_pdf::stamp::render_for_config(&cfg)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
    Ok(StampPreview {
        png: format!("data:image/png;base64,{b64}"),
        width_pt: w,
        height_pt: h,
        lines,
    })
}

#[derive(Serialize)]
pub struct PageInfo {
    pub width: f64,
    pub height: f64,
    pub total_pages: usize,
    pub page: usize,
}

/// Размер страницы в пунктах — для визуального редактора расположения штампа.
/// `page`: 0 — первая, -1 — последняя, N — страница N (как `stamp_page`).
#[tauri::command]
fn pdf_page_info(path: String, page: i32) -> Result<PageInfo, String> {
    let p = std::path::PathBuf::from(&path);
    // Сначала узнаём число страниц (page_info тоже читает файл, так что
    // лишнего парсинга почти нет).
    let (w0, h0, total) = openesign_pdf::page_info(&p, 1)?;
    let _ = (w0, h0);
    let resolved = openesign_pdf::stamp::page_number(
        &{
            let mut c = Config::default();
            c.stamp_page = page;
            c
        },
        total,
    )?;
    let (w, h, _) = openesign_pdf::page_info(&p, resolved)?;
    Ok(PageInfo {
        width: w,
        height: h,
        total_pages: total,
        page: resolved,
    })
}

/// Скопировать публичный сертификат (cert.pem) — для установки в хранилище
/// доверия на других машинах или в просмотрщиках.
#[tauri::command]
fn export_cert(state: State<'_, AppState>, dest: String) -> Result<String, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let src = cfg.cert_path();
    if !src.exists() {
        return Err("сертификат не найден — сначала создайте ключ (раздел «Сертификат»)".into());
    }
    let dst = std::path::PathBuf::from(&dest);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(err)?;
    }
    std::fs::copy(&src, &dst).map_err(err)?;
    Ok(dst.to_string_lossy().into_owned())
}

/// Добавить сертификат в хранилище доверенных корневых центров Windows,
/// чтобы просмотрщики (FineReader, Acrobat, браузеры) не ругались
/// «подпись недействительна» / «неизвестный издатель» для самоподписанного
/// ключа. На остальных ОС возвращается инструкция.
#[tauri::command]
fn install_root_cert(state: State<'_, AppState>) -> Result<String, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let cert = cfg.cert_path();
    if !cert.exists() {
        return Err("сертификат не найден — сначала создайте ключ (раздел «Сертификат»)".into());
    }
    #[cfg(target_os = "windows")]
    {
        let quoted = cert.display().to_string().replace('\'', "''");
        let script = format!(
            "$p = Start-Process -FilePath certutil.exe -ArgumentList @('-addstore','-f','Root','{quoted}') -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
        );
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .status()
            .map_err(|e| format!("не удалось запустить certutil: {e}"))?;
        if status.success() {
            Ok("Сертификат установлен в доверенные корневые центры Windows. Просмотрщики перестанут ругаться на «неизвестного издателя» (может понадобиться перезапуск программы).".into())
        } else {
            Err("Windows не разрешила установку (отменено в UAC?) либо нет прав администратора.\n\nВручную: дважды щёлкните cert.pem → «Установить сертификат…» → «Локальный компьютер» → «Доверенные корневые центры сертификации» → Готово.".into())
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        #[cfg(target_os = "macos")]
        {
            Ok(format!(
                "Вручную (нужен пароль администратора):\nsudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"{}\"",
                cert.display()
            ))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(format!(
                "Вручную:\n  sudo cp \"{}\" /usr/local/share/ca-certificates/ezp.crt\n  sudo update-ca-certificates\n\nВажно: просмотрщики PDF (LibreOffice, Okular, Acrobat) часто используют собственное хранилище — в них сертификат нужно добавить в настройках доверия подписей. Acrobat: Правка → Установки → Подписи → Удостоверения → Импорт.",
                cert.display()
            ))
        }
    }
}

/// Одно нажатие — тестовый ключ без пароля (самоподписанный сертификат,
/// CN «Тестовый ключ», если ФИО не заполнено). Ключ сразу разблокируется.
/// Годится для пробы; для реальных документов задайте свои данные в «Сертификате».
#[tauri::command]
async fn generate_test_cert(
    state: State<'_, AppState>,
) -> Result<openesign_core::certgen::CertInfo, String> {
    let mut cfg = state.cfg.lock().unwrap().clone();
    if cfg.common_name.trim().is_empty() {
        cfg.common_name = "Тестовый ключ".to_string();
    }
    let info = tauri::async_runtime::spawn_blocking(move || {
        openesign_core::certgen::generate_certificate(&cfg, None)
    })
    .await
    .map_err(err)?
    .map_err(err)?;
    {
        let mut pw = state.pw.lock().unwrap();
        pw.fails = 0;
        pw.locked_until = None;
        pw.expires_at = Some(Instant::now() + PASSWORD_TTL);
        state.holder.lock().unwrap().set("");
    }
    Ok(info)
}

// --------------------------------------------------------------------------
// Журнал
// --------------------------------------------------------------------------

#[derive(Serialize)]
pub struct ChainStatus {
    pub intact: bool,
    pub count: usize,
}

#[tauri::command]
fn journal(limit: Option<i64>) -> Result<Vec<openesign_core::audit::AuditRow>, String> {
    let audit = Audit::open().map_err(err)?;
    audit.rows(limit.unwrap_or(300)).map_err(err)
}

#[tauri::command]
fn journal_chain() -> Result<ChainStatus, String> {
    let audit = Audit::open().map_err(err)?;
    let (intact, count) = audit.verify_chain().map_err(err)?;
    Ok(ChainStatus { intact, count })
}

#[tauri::command]
fn export_csv(path: String) -> Result<String, String> {
    let audit = Audit::open().map_err(err)?;
    audit.export_csv(std::path::Path::new(&path)).map_err(err)?;
    Ok(path)
}

/// Удалить все записи журнала (кнопка «Очистить» в журнале). Возвращает число удалённых.
#[tauri::command]
fn journal_clear() -> Result<u64, String> {
    let audit = Audit::open().map_err(err)?;
    audit.clear().map_err(err)
}

/// Байты PDF в base64 — растеризация страницы в редакторе расположения штампа
/// (pdf.js в webview, без выхода в сеть). Только .pdf, не больше 48 МБ.
#[tauri::command]
fn read_pdf_bytes(path: String) -> Result<String, String> {
    const MAX_BYTES: u64 = 48 * 1024 * 1024;
    let p = std::path::PathBuf::from(&path);
    let is_pdf = p
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("pdf"))
        .unwrap_or(false);
    if !is_pdf {
        return Err("ожидается PDF-файл".to_string());
    }
    let meta = std::fs::metadata(&p).map_err(err)?;
    if meta.len() > MAX_BYTES {
        return Err(format!(
            "PDF больше {} МБ — предпросмотр недоступен",
            MAX_BYTES / 1024 / 1024
        ));
    }
    let bytes = std::fs::read(&p).map_err(err)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

// --------------------------------------------------------------------------
// Разное
// --------------------------------------------------------------------------

#[derive(Serialize)]
pub struct AppInfo {
    pub version: String,
    pub os: String,
    pub data_dir: String,
    pub config_path: String,
    pub cert_path: String,
    pub pfx_path: String,
    pub audit_path: String,
    pub trust_dir: String,
    pub page_locked: bool,
}

#[tauri::command]
fn app_info(state: State<'_, AppState>) -> AppInfo {
    let cfg = state.cfg.lock().unwrap().clone();
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        data_dir: Config::data_dir().to_string_lossy().into_owned(),
        config_path: Config::config_path().to_string_lossy().into_owned(),
        cert_path: cfg.cert_path().to_string_lossy().into_owned(),
        pfx_path: cfg.pfx_path().to_string_lossy().into_owned(),
        audit_path: Config::audit_path().to_string_lossy().into_owned(),
        trust_dir: Config::trust_dir().to_string_lossy().into_owned(),
        page_locked: state.holder.lock().unwrap().is_page_locked(),
    }
}

/// Открыть папку в проводнике (explorer / xdg-open / open).
#[tauri::command]
fn open_folder(path: String) -> Result<(), String> {
    let p = std::path::PathBuf::from(&path);
    let dir = if p.is_file() {
        p.parent().map(|d| d.to_path_buf()).unwrap_or(p)
    } else {
        p
    };
    #[cfg(target_os = "windows")]
    let cmd = std::process::Command::new("explorer").arg(&dir).spawn();
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("open").arg(&dir).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let cmd = std::process::Command::new("xdg-open").arg(&dir).spawn();
    cmd.map(|_| ())
        .map_err(|e| format!("не удалось открыть папку: {e}"))
}

#[derive(Serialize)]
pub struct FileMeta {
    pub size: u64,
    pub modified: String,
    pub is_dir: bool,
}

/// Размер и дата изменения файла — для карточек в интерфейсе.
#[tauri::command]
fn file_meta(path: String) -> Result<FileMeta, String> {
    let p = std::path::PathBuf::from(&path);
    let md = std::fs::metadata(&p).map_err(|e| e.to_string())?;
    let modified = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| chrono::DateTime::from_timestamp(d.as_secs() as i64, 0))
        .map(|dt| {
            dt.with_timezone(&chrono::Local)
                .format("%d.%m.%Y %H:%M")
                .to_string()
        })
        .unwrap_or_default();
    Ok(FileMeta {
        size: md.len(),
        modified,
        is_dir: md.is_dir(),
    })
}

#[derive(Serialize)]
pub struct CountResult {
    pub count: usize,
}

/// Сколько PDF в папке будет подписано (без уже подписанных *_signed).
#[tauri::command]
fn count_pdfs(folder: String) -> Result<CountResult, String> {
    let count = std::fs::read_dir(&folder)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| p.extension().map(|x| x == "pdf").unwrap_or(false))
        .filter(|p| {
            !p.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .ends_with("_signed")
        })
        .count();
    Ok(CountResult { count })
}

// --------------------------------------------------------------------------
// Профили настроек (profiles.json в каталоге данных)
// --------------------------------------------------------------------------

fn profiles_path() -> std::path::PathBuf {
    Config::data_dir().join("profiles.json")
}

fn read_profiles() -> std::collections::BTreeMap<String, Config> {
    std::fs::read(profiles_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_profiles(map: &std::collections::BTreeMap<String, Config>) -> Result<(), String> {
    let path = profiles_path();
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(map).map_err(err)?;
    std::fs::write(&tmp, bytes).map_err(err)?;
    std::fs::rename(&tmp, &path).map_err(err)?;
    Ok(())
}

fn valid_profile_name(name: &str) -> Result<String, String> {
    let n = name.trim();
    if n.is_empty() {
        return Err("имя профиля не может быть пустым".into());
    }
    if n.chars().count() > 64 {
        return Err("имя профиля — не длиннее 64 символов".into());
    }
    if n.chars()
        .any(|c| matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err("в имени профиля недопустимые символы (/ \\ : * ? \" < > |)".into());
    }
    Ok(n.to_string())
}

/// Список профилей (отсортирован по имени).
#[tauri::command]
fn profiles_list() -> Result<Vec<String>, String> {
    Ok(read_profiles().into_keys().collect())
}

/// Сохранить текущие настройки под именем профиля; возвращает список имён.
#[tauri::command]
fn profile_save(name: String, cfg: Config) -> Result<Vec<String>, String> {
    let name = valid_profile_name(&name)?;
    let mut map = read_profiles();
    map.insert(name, cfg);
    write_profiles(&map)?;
    Ok(map.into_keys().collect())
}

/// Применить профиль: вернуть сохранённый Config (фронтенд заполнит форму).
#[tauri::command]
fn profile_apply(name: String) -> Result<Config, String> {
    read_profiles()
        .remove(name.trim())
        .ok_or_else(|| format!("профиль «{name}» не найден"))
}

/// Удалить профиль; возвращает список имён.
#[tauri::command]
fn profile_delete(name: String) -> Result<Vec<String>, String> {
    let mut map = read_profiles();
    map.remove(name.trim());
    write_profiles(&map)?;
    Ok(map.into_keys().collect())
}

// --------------------------------------------------------------------------
// Недавние файлы (history.json) — меню «Недавние» в боковой панели
// --------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone)]
pub struct HistoryEntry {
    /// sign | verify | sign-file | batch
    pub action: String,
    pub path: String,
    pub ts: String,
}

fn history_path() -> std::path::PathBuf {
    Config::data_dir().join("history.json")
}

fn read_history() -> Vec<HistoryEntry> {
    std::fs::read(history_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_history(list: &[HistoryEntry]) -> Result<(), String> {
    let path = history_path();
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec(list).map_err(err)?;
    std::fs::write(&tmp, bytes).map_err(err)?;
    std::fs::rename(&tmp, &path).map_err(err)?;
    Ok(())
}

/// Недавние файлы, новые первыми.
#[tauri::command]
fn history_list(limit: Option<usize>) -> Result<Vec<HistoryEntry>, String> {
    let list = read_history();
    Ok(list.into_iter().take(limit.unwrap_or(12)).collect())
}

/// Запомнить файл в истории (дубликаты action+path схлопываются).
#[tauri::command]
fn history_add(action: String, path: String) -> Result<Vec<HistoryEntry>, String> {
    let action = action.trim().to_string();
    let path = path.trim().to_string();
    if action.is_empty() || path.is_empty() {
        return Err("пустые action/path".into());
    }
    let mut list = read_history();
    list.retain(|e| !(e.action == action && e.path == path));
    list.insert(
        0,
        HistoryEntry {
            action,
            path,
            ts: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        },
    );
    list.truncate(50);
    write_history(&list)?;
    Ok(list.into_iter().take(12).collect())
}

// --------------------------------------------------------------------------
// Разное: подписи в PDF, проверка обновлений, открытие ссылки
// --------------------------------------------------------------------------

/// Сколько подписей уже есть в PDF (бейдж «будет добавлена N+1-я»).
#[tauri::command]
fn pdf_signature_count(path: String) -> Result<usize, String> {
    openesign_pdf::count_signatures(std::path::Path::new(&path)).map_err(err)
}

/// Проверка обновлений на GitHub Releases. Ошибка сети — не фатальная:
/// фронтенд показывает баннер только при update_available = true.
#[tauri::command]
async fn update_check() -> openesign_core::update::UpdateInfo {
    let fallback = |notes: String| openesign_core::update::UpdateInfo {
        current: env!("CARGO_PKG_VERSION").to_string(),
        latest: String::new(),
        update_available: false,
        url: "https://github.com/M1stret/OpenESign/releases".to_string(),
        notes,
    };
    match tauri::async_runtime::spawn_blocking(openesign_core::update::check_for_update).await {
        Ok(Ok(info)) => info,
        Ok(Err(e)) => fallback(e.to_string()),
        Err(e) => fallback(format!("проверка прервалась: {e}")),
    }
}

/// Открыть ссылку в браузере. Разрешены только страницы релизов OpenESign.
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://github.com/M1stret/OpenESign") {
        return Err("разрешено открывать только страницы релизов OpenESign".into());
    }
    #[cfg(target_os = "windows")]
    let cmd = std::process::Command::new("cmd")
        .args(["/c", "start", "", &url])
        .spawn();
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("open").arg(&url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let cmd = std::process::Command::new("xdg-open").arg(&url).spawn();
    cmd.map(|_| ())
        .map_err(|e| format!("не удалось открыть ссылку: {e}"))
}

/// Запустить внешнюю команду не нужно: всё внутри. Точка входа — `run()`.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let cfg = Config::load().unwrap_or_default();
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            cfg: Mutex::new(cfg),
            holder: Mutex::new(SecretHolder::new()),
            pw: Mutex::new(PwState::default()),
        })
        .invoke_handler(tauri::generate_handler![
            unlock,
            lock,
            secret_state,
            load_config,
            save_config,
            cert_status,
            generate_cert,
            generate_test_cert,
            stamp_preview,
            pdf_page_info,
            export_cert,
            install_root_cert,
            sign_pdf,
            sign_batch,
            sign_batch_token,
            sign_file,
            sign_pdf_token,
            sign_file_token,
            token_inventory,
            verify_pdf,
            verify_file,
            journal,
            journal_chain,
            export_csv,
            journal_clear,
            read_pdf_bytes,
            app_info,
            open_folder,
            file_meta,
            count_pdfs,
            profiles_list,
            profile_save,
            profile_apply,
            profile_delete,
            history_list,
            history_add,
            pdf_signature_count,
            update_check,
            open_url
        ])
        // Заголовок окна берётся из tauri.conf.json и <title> страницы.
        // Раньше здесь стоял set_title("EZP — …") — он перебивал конфиг и
        // пережил переименование проекта, поэтому убран: одно место — один
        // источник правды.
        .run(tauri::generate_context!())
        .expect("ошибка запуска Tauri");
}
