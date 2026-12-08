//! EZP GUI — Tauri 2. Фронтенд (ui/) вызывает эти команды через
//! `window.__TAURI__.core.invoke(...)`. Вся криптография — в `esign-core`
//! и `esign-pdf`, здесь только состояние (пароль с TTL, блокировка) и IPC.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use esign_core::audit::Audit;
use esign_core::config::Config;
use esign_core::secret::SecretHolder;
use esign_pdf::{check_pdf, sign_one, PdfCheckResult, SignResult};
use serde::Serialize;
use tauri::{Emitter, Manager, State};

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
        esign_core::certgen::load_pfx(&pfx, pw_for_task.as_deref())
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
    if ![4, 5, 6, 7, 8].contains(&cfg.stamp_box.len()) && cfg.stamp_box.len() != 4 {
        return Err("stamp_box — четыре числа [x, y, w, h].".into());
    }
    if cfg.stamp_box.iter().any(|v| *v <= 0) {
        return Err("stamp_box: все значения должны быть > 0.".into());
    }
    if cfg.stamp_font_size == 0 || cfg.stamp_font_size > 48 {
        return Err("stamp_font_size должен быть 1–48.".into());
    }
    if !cfg.tsa_url.is_empty() && !(cfg.tsa_url.starts_with("http://") || cfg.tsa_url.starts_with("https://")) {
        return Err("tsa_url должен начинаться с http:// или https://".into());
    }
    if !cfg.verify_url.is_empty() && !(cfg.verify_url.starts_with("http://") || cfg.verify_url.starts_with("https://")) {
        return Err("verify_url должен начинаться с http:// или https://".into());
    }
    if !cfg.email.is_empty() && !cfg.email.contains('@') {
        return Err("email должен содержать @.".into());
    }
    Ok(())
}

#[derive(Serialize)]
pub struct CertStatus {
    pub exists: bool,
    pub info: Option<esign_core::trust::OwnCertInfo>,
    pub page_locked: bool,
}

#[tauri::command]
fn cert_status(state: State<'_, AppState>) -> CertStatus {
    let cfg = state.cfg.lock().unwrap().clone();
    let exists = cfg.cert_path().exists();
    CertStatus {
        exists,
        info: esign_core::trust::own_cert_info(&cfg),
        page_locked: state.holder.lock().unwrap().is_page_locked(),
    }
}

#[tauri::command]
async fn generate_cert(state: State<'_, AppState>, password: Option<String>) -> Result<esign_core::certgen::CertInfo, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let pw_for_task = password.clone();
    let info = tauri::async_runtime::spawn_blocking(move || {
        esign_core::certgen::generate_certificate(&cfg, pw_for_task.as_deref())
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
        sign_one(&src, &dst, &cfg, password.as_deref(), invisible, allow_active)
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
    if !folder.is_dir() {
        return Err("Это не папка.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let out_dir = folder.join("signed");
        std::fs::create_dir_all(&out_dir).map_err(err)?;
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&folder)
            .map_err(err)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().map(|e| e == "pdf").unwrap_or(false))
            .filter(|p| !p.file_stem().unwrap_or_default().to_string_lossy().ends_with("_signed"))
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
            let name = src.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let dst = out_dir.join(format!(
                "{}_signed.pdf",
                src.file_stem().unwrap_or_default().to_string_lossy()
            ));
            let item = match sign_one(src, &dst, &cfg, password.as_deref(), invisible, allow_active) {
                Ok(_) => {
                    report.done += 1;
                    txt.push_str(&format!("{name} | OK\n"));
                    BatchItem { name: name.clone(), status: "ok".into(), message: format!("PAdES, {}", dst.display()), output: dst.to_string_lossy().into_owned() }
                }
                Err(esign_pdf::PdfError::ActiveContent(f)) => {
                    report.skipped += 1;
                    txt.push_str(&format!("{name} | АКТИВНОЕ СОДЕРЖИМОЕ\n"));
                    BatchItem { name: name.clone(), status: "active".into(), message: format!("активное содержимое: {f}"), output: String::new() }
                }
                Err(e) => {
                    report.failed += 1;
                    txt.push_str(&format!("{name} | ОШИБКА: {e}\n"));
                    BatchItem { name: name.clone(), status: "error".into(), message: e.to_string(), output: String::new() }
                }
            };
            report.items.push(item);
            let _ = app.emit("batch-progress", serde_json::json!({ "done": i + 1, "total": total }));
        }
        txt.push_str(&format!(
            "\nИтого: подписано {}, пропущено {}, ошибок {}\n",
            report.done, report.skipped, report.failed
        ));
        let report_path = out_dir.join("_batch_report.txt");
        let _ = std::fs::write(&report_path, &txt);
        report.report_path = report_path.to_string_lossy().into_owned();
        Ok(report)
    })
    .await
    .map_err(err)?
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
        let hash = esign_core::cms::sign_detached(&cfg, &target, password.as_deref())?;
        let sig = target.with_file_name(format!(
            "{}.sig",
            target.file_name().unwrap_or_default().to_string_lossy()
        ));
        Ok::<_, esign_core::CoreError>((sig, hash))
    })
    .await
    .map_err(err)?
    .map_err(err)?;
    Ok(SignFileResult {
        sig_path: sig_path.to_string_lossy().into_owned(),
        hash: esign_core::config::fp_grouped(&hash),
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
async fn verify_file(path: String, sig_path: String, state: State<'_, AppState>) -> Result<esign_core::cms::DetachedVerifyResult, String> {
    let cfg = state.cfg.lock().unwrap().clone();
    let p = std::path::PathBuf::from(path);
    let s = std::path::PathBuf::from(sig_path);
    tauri::async_runtime::spawn_blocking(move || esign_core::cms::verify_detached(&cfg, &p, &s))
        .await
        .map_err(err)?
        .map_err(err)
}

#[tauri::command]
fn scan_pdf(path: String) -> Result<Vec<String>, String> {
    esign_pdf::scan_pdf_active(std::path::Path::new(&path)).map_err(err)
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
fn journal(limit: Option<i64>) -> Result<Vec<esign_core::audit::AuditRow>, String> {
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

// --------------------------------------------------------------------------
// Разное
// --------------------------------------------------------------------------

#[derive(Serialize)]
pub struct AppInfo {
    pub version: String,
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
    let dir = if p.is_file() { p.parent().map(|d| d.to_path_buf()).unwrap_or(p) } else { p };
    #[cfg(target_os = "windows")]
    let cmd = std::process::Command::new("explorer").arg(&dir).spawn();
    #[cfg(target_os = "macos")]
    let cmd = std::process::Command::new("open").arg(&dir).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let cmd = std::process::Command::new("xdg-open").arg(&dir).spawn();
    cmd.map(|_| ()).map_err(|e| format!("не удалось открыть папку: {e}"))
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
        .map(|dt| dt.with_timezone(&chrono::Local).format("%d.%m.%Y %H:%M").to_string())
        .unwrap_or_default();
    Ok(FileMeta { size: md.len(), modified, is_dir: md.is_dir() })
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
        .filter(|p| !p.file_stem().unwrap_or_default().to_string_lossy().ends_with("_signed"))
        .count();
    Ok(CountResult { count })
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
            sign_pdf,
            sign_batch,
            sign_file,
            verify_pdf,
            verify_file,
            scan_pdf,
            journal,
            journal_chain,
            export_csv,
            app_info,
            open_folder,
            file_meta,
            count_pdfs
        ])
        .setup(|app| {
            let win = app.get_webview_window("main").ok_or("нет окна")?;
            let _ = win.set_title("EZP — личная электронная подпись");
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("ошибка запуска Tauri");
}
