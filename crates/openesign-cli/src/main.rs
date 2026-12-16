//! CLI OpenESign — замена Python-скриптов 1-в-1.
//!
//! ```text
//! openesign generate                          # создать ключ и сертификат
//! openesign sign <pdf> [out.pdf] [--invisible] [--allow-active] [--token <module.so> --key-label <метка> [--slot N] [--cert <cert.pem>]]
//! openesign batch <папка> [--invisible] [--allow-active] [--token <module.so> --key-label <метка> [--slot N] [--cert <cert.pem>]]
//! openesign batch-files <папка> [--token <module.so> --key-label <метка>]   # произвольные файлы → signed/<имя>.sig
//! openesign sign-file <файл> [--token <module.so> --key-label <метка>]      # → <файл>.sig
//! openesign token-info --token <module.so> [--slot N] [--login]             # слоты/сертификаты/ключи токена (PIN из OPENESIGN_TOKEN_PIN)
//! openesign verify <pdf> [--report <отчёт.pdf>]
//! openesign verify-file <файл> <файл.sig>
//! openesign journal [--csv <файл>]            # журнал + проверка цепочки
//! openesign cert-info                         # сведения о сертификате
//! openesign doctor [--json]                   # диагностика (или JSON)
//! openesign update-check [--json]             # проверить обновления на GitHub
//! ```
//!
//! Коды возврата как в Python: 0 ok, 2 проверка не пройдена,
//! 3 нет пароля, 4 неверный пароль/нет ключа, 5 активное содержимое.
//!
//! Пароль: переменная `OPENESIGN_KEY_PASSWORD` или интерактивный ввод
//! (rpassword-стиль: без эха). В файлах паролей нет.
//!
//! Токен (PKCS#11): `--token <модуль> --key-label <метка>`; PIN — переменная
//! `OPENESIGN_TOKEN_PIN` или интерактивный ввод без эха. PIN никогда не сохраняется
//! и не передаётся аргументами командной строки. Сертификат берётся с токена
//! (CKA_ID/метка/единственный), иначе — из `--cert <файл.pem|der>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use openesign_core::config::Config;

#[derive(Parser)]
#[command(
    name = "openesign",
    version,
    about = "OpenESign — личная электронная подпись (Rust)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Машинно-читаемый вывод: результат — один JSON-объект в stdout,
    /// человекочитаемый текст — в stderr. Для скриптов и CI.
    #[arg(long, global = true)]
    json: bool,

    /// Подробности (пути, профиль, размеры) — в stderr. Не влияет на результат.
    #[arg(long, short = 'v', global = true)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Создать ключ и сертификат (старый архивируется)
    Generate {
        /// Алгоритм ключа: rsa, gost2012-256 или gost2012-512 (ГОСТ Р 34.10-2012 + Стрибог, УНЭП)
        #[arg(long, default_value = "rsa")]
        algo: String,
    },
    /// Подписать PDF
    Sign {
        input: PathBuf,
        #[arg(default_value = "")]
        output: String,
        #[arg(long)]
        invisible: bool,
        #[arg(long)]
        allow_active: bool,
        /// Алгоритм ключа: auto (как раньше: PKCS#12/токен), gost2012-256 или gost2012-512
        #[arg(long, default_value = "auto")]
        algo: String,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Пакетное подписание папки с PDF
    Batch {
        folder: PathBuf,
        #[arg(long)]
        invisible: bool,
        #[arg(long)]
        allow_active: bool,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Пакетная отсоединённая подпись произвольных файлов → <папка>/signed/<имя>.sig
    BatchFiles {
        folder: PathBuf,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Отсоединённая подпись любого файла → <файл>.sig
    SignFile {
        input: PathBuf,
        /// Алгоритм ключа: auto (как раньше: PKCS#12/токен), gost2012-256 или gost2012-512
        #[arg(long, default_value = "auto")]
        algo: String,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Показать слоты и токен(ы) модуля PKCS#11: сертификаты, метки ключей
    TokenInfo {
        /// Путь к модулю PKCS#11
        #[arg(long)]
        token: PathBuf,
        /// Показать только этот слот
        #[arg(long)]
        slot: Option<u64>,
        /// Войти по PIN (из OPENESIGN_TOKEN_PIN) и показать метки закрытых ключей
        #[arg(long)]
        login: bool,
        /// Вывести JSON вместо человекочитаемого текста
        #[arg(long)]
        json: bool,
    },
    /// Проверить PDF (+ опционально PDF-отчёт)
    Verify {
        input: PathBuf,
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Проверить отсоединённую подпись
    VerifyFile { input: PathBuf, sig: PathBuf },
    /// Журнал: показать + проверить цепочку (+ CSV-экспорт)
    Journal {
        #[arg(long)]
        csv: Option<PathBuf>,
    },
    /// Сведения о сертификате
    CertInfo,
    /// Диагностика: каталог данных, сертификат, доверие, шрифт, журнал, TSA, PKCS#11 (OPENESIGN_TOKEN_MODULE)
    Doctor {
        /// Вывести JSON вместо человекочитаемого текста
        #[arg(long)]
        json: bool,
    },
    /// Проверить наличие обновления на GitHub Releases
    UpdateCheck {
        /// Вывести JSON вместо человекочитаемого текста
        #[arg(long)]
        json: bool,
    },
}

/// Аргументы доступа к токену PKCS#11 (общие для команд подписи).
#[derive(clap::Args, Debug, Clone)]
struct TokenArgs {
    /// Путь к модулю PKCS#11 (libsofthsm2.so / eTPKCS11.dll / …).
    /// Если задан — подпись выполняется ключом на токене, cert.pfx не используется.
    #[arg(long)]
    token: Option<PathBuf>,
    /// Метка (CKA_LABEL) закрытого ключа на токене.
    #[arg(long, requires = "token")]
    key_label: Option<String>,
    /// Числовой ID слота (по умолчанию — первый слот со вставленным токеном).
    #[arg(long, requires = "token")]
    slot: Option<u64>,
    /// Файл сертификата (PEM или DER), если на токене его нет.
    /// Можно указать цепочку в PEM (лист первым).
    #[arg(long, requires = "token")]
    cert: Option<PathBuf>,
}

impl TokenArgs {
    /// Задан ли токен вообще (даже если путь/метка ошибочны).
    ///
    /// Нужно для команд, где токен не поддерживается: ошибочный `--token` не
    /// должен молча подменяться программным ключом — это выглядело бы как
    /// «подписал аппаратным ключом», хотя подпись сделана файловым.
    fn is_requested(&self) -> bool {
        self.token.is_some()
    }

    fn spec(&self) -> Result<Option<openesign_core::pkcs11::TokenSpec>, String> {
        match &self.token {
            None => Ok(None),
            Some(module) => {
                if !module.exists() {
                    return Err(format!("модуль PKCS#11 не найден: {}", module.display()));
                }
                let key_label = self.key_label.clone().ok_or_else(|| {
                    "с --token укажите --key-label <метка закрытого ключа>".to_string()
                })?;
                Ok(Some(openesign_core::pkcs11::TokenSpec {
                    module: module.clone(),
                    slot: self.slot,
                    key_label,
                    cert_path: self.cert.clone(),
                }))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Вывод: человекочитаемый текст и машинный JSON
// ---------------------------------------------------------------------------
//
// Зачем глобальные `--json`/`--verbose`, а не флаги у каждой команды: скрипт
// вызывает `openesign sign-file x.pdf --json` и разбирает один объект, не
// завися от того, какую команду он выбрал. Человекочитаемые строки в режиме
// `--json` не теряются — они уходят в stderr, поэтому подсказки остаются
// видимыми, а stdout остаётся чистым.
//
// Коды возврата стабильны и от режима вывода не зависят (docs/CLI.md).

static JSON_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static VERBOSE_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Печатался ли уже JSON-результат: чтобы при ошибке не было двух объектов.
static JSON_PRINTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn json_mode() -> bool {
    JSON_MODE.load(std::sync::atomic::Ordering::Relaxed)
}

fn verbose_mode() -> bool {
    VERBOSE_MODE.load(std::sync::atomic::Ordering::Relaxed)
}

/// Обычный вывод программы. В режиме `--json` уходит в stderr.
macro_rules! say {
    ($($arg:tt)*) => {{
        if crate::json_mode() {
            eprintln!($($arg)*);
        } else {
            println!($($arg)*);
        }
    }};
}

/// Подробности: печатаются только с `--verbose`, всегда в stderr.
macro_rules! vsay {
    ($($arg:tt)*) => {{
        if crate::verbose_mode() {
            eprintln!($($arg)*);
        }
    }};
}

/// Результат в stdout — один JSON-объект (только в режиме `--json`).
fn json_out(value: serde_json::Value) {
    if json_mode() {
        match serde_json::to_string(&value) {
            Ok(text) => {
                println!("{text}");
                JSON_PRINTED.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            Err(e) => eprintln!("ОШИБКА: не удалось собрать JSON: {e}"),
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    JSON_MODE.store(cli.json, std::sync::atomic::Ordering::Relaxed);
    VERBOSE_MODE.store(cli.verbose, std::sync::atomic::Ordering::Relaxed);
    let code = match run(cli.command) {
        Ok(code) => code,
        Err(code) => code,
    };
    // В режиме `--json` скрипт должен видеть исход и при ошибке: текст ошибки
    // ушёл в stderr, здесь — машиночитаемый факт.
    if json_mode() && code != 0 && !JSON_PRINTED.load(std::sync::atomic::Ordering::Relaxed) {
        json_out(serde_json::json!({"ok": false, "exit_code": code}));
    }
    ExitCode::from(code)
}

fn run(cmd: Commands) -> Result<u8, u8> {
    let cfg = Config::load().map_err(|e| {
        eprintln!("ОШИБКА конфига: {e}");
        1u8
    })?;

    match cmd {
        Commands::Generate { algo } => cmd_generate(&cfg, &algo),
        Commands::Sign {
            input,
            output,
            invisible,
            allow_active,
            algo,
            token,
        } => cmd_sign(
            &cfg,
            &input,
            &output,
            invisible,
            allow_active,
            &algo,
            &token,
        ),
        Commands::Batch {
            folder,
            invisible,
            allow_active,
            token,
        } => cmd_batch(&cfg, &folder, invisible, allow_active, &token),
        Commands::SignFile { input, algo, token } => cmd_sign_file(&cfg, &input, &algo, &token),
        Commands::TokenInfo {
            token,
            slot,
            login,
            json,
        } => cmd_token_info(&token, slot, login, json),
        Commands::Verify { input, report } => cmd_verify(&cfg, &input, report.as_deref()),
        Commands::VerifyFile { input, sig } => cmd_verify_file(&cfg, &input, &sig),
        Commands::Journal { csv } => cmd_journal(csv.as_deref()),
        Commands::CertInfo => cmd_cert_info(&cfg),
        Commands::BatchFiles { folder, token } => cmd_batch_files(&cfg, &folder, &token),
        Commands::Doctor { json } => cmd_doctor(&cfg, json),
        Commands::UpdateCheck { json } => cmd_update_check(json),
    }
}

/// Структурированный результат диагностики (для --json и для человека).
fn doctor_report(cfg: &Config) -> serde_json::Value {
    let mut problems = 0u8;

    let cp = Config::config_path();
    let config_exists = cp.exists();

    let certificate = match openesign_core::trust::own_cert_info(cfg) {
        Some(i) => {
            let mut state = "ok";
            match i.days_left {
                Some(d) if d < 0 => {
                    state = "expired";
                    problems += 1;
                }
                Some(d) if d <= 30 => {
                    state = "expiring";
                    problems += 1;
                }
                _ => {}
            }
            serde_json::json!({
                "present": true,
                "state": state,
                "common_name": i.common_name,
                "organization": i.organization,
                "days_left": i.days_left,
                "not_before": i.not_before,
                "not_after": i.not_after,
                "fingerprint_sha256": i.fingerprint_grouped,
            })
        }
        None => {
            problems += 1;
            serde_json::json!({ "present": false, "state": "missing" })
        }
    };

    let pfx = match openesign_core::certgen::load_pfx(&cfg.pfx_path(), None) {
        Ok(_) => serde_json::json!({ "state": "readable_without_password" }),
        Err(openesign_core::CoreError::NotFound(_)) => serde_json::json!({ "state": "missing" }),
        Err(openesign_core::CoreError::BadPassword) => {
            serde_json::json!({ "state": "password_protected" })
        }
        Err(e) => {
            problems += 1;
            serde_json::json!({ "state": "error", "error": e.to_string() })
        }
    };

    let trusted = openesign_core::trust::trusted_certificates(cfg);
    let revoked = openesign_core::trust::load_revoked();

    let audit = match openesign_core::audit::Audit::open().and_then(|a| a.verify_chain()) {
        Ok((true, n)) => serde_json::json!({ "ok": true, "records": n }),
        Ok((false, n)) => {
            problems += 1;
            serde_json::json!({ "ok": false, "records": n })
        }
        Err(e) => serde_json::json!({ "ok": null, "error": e.to_string() }),
    };

    let font = match openesign_pdf::stamp::find_font(cfg) {
        Ok(_) => serde_json::json!({ "ok": true }),
        Err(e) => {
            problems += 1;
            serde_json::json!({ "ok": false, "error": e })
        }
    };

    // PKCS#11 (необязательно): модуль из OPENESIGN_TOKEN_MODULE — только публичная инвентаризация,
    // без PIN и без входа. Не задан — секция { configured: false }, проблемой не считается.
    let pkcs11 = match esign_env("OPENESIGN_TOKEN_MODULE", "ESIGN_TOKEN_MODULE")
        .map(|m| m.to_string_lossy().into_owned())
        .filter(|m| !m.trim().is_empty())
    {
        Some(module) => {
            let spec = openesign_core::pkcs11::TokenSpec {
                module: PathBuf::from(module.trim()),
                slot: std::env::var("OPENESIGN_TOKEN_SLOT")
                    .or_else(|_| std::env::var("ESIGN_TOKEN_SLOT"))
                    .ok()
                    .and_then(|v| v.trim().parse::<u64>().ok()),
                key_label: String::new(),
                cert_path: None,
            };
            match openesign_core::pkcs11::inventory(&spec, None) {
                Ok(inv) => serde_json::json!({
                    "configured": true,
                    "module": module,
                    "reachable": true,
                    "slots_with_token": inv.slots.len(),
                    "certificates": inv.slots.iter().map(|sl| sl.certs.len()).sum::<usize>(),
                    "gost_256_slots": inv.slots.iter().filter(|sl| sl.gost.sign_256).count(),
                    "gost_512_slots": inv.slots.iter().filter(|sl| sl.gost.sign_512).count(),
                }),
                Err(e) => {
                    problems += 1;
                    serde_json::json!({ "configured": true, "module": module, "reachable": false, "error": e.to_string() })
                }
            }
        }
        None => serde_json::json!({ "configured": false }),
    };

    let tsa_url = cfg.tsa_url.trim().to_string();
    let tsa = if tsa_url.is_empty() {
        serde_json::json!({ "configured": false })
    } else {
        match tcp_reachable(&tsa_url) {
            Ok(true) => {
                serde_json::json!({ "configured": true, "url": tsa_url, "reachable": true })
            }
            Ok(false) => {
                problems += 1;
                serde_json::json!({ "configured": true, "url": tsa_url, "reachable": false })
            }
            Err(e) => {
                problems += 1;
                serde_json::json!({ "configured": true, "url": tsa_url, "reachable": false, "error": e })
            }
        }
    };

    serde_json::json!({
        "tool": "esign-doctor",
        "version": env!("CARGO_PKG_VERSION"),
        "data_dir": Config::data_dir().display().to_string(),
        "config_path": cp.display().to_string(),
        "config_exists": config_exists,
        "certificate": certificate,
        "pfx": pfx,
        "trusted_certificates": trusted.len(),
        "revoked_fingerprints": revoked.len(),
        "audit": audit,
        "font": font,
        "tsa": tsa,
        "pkcs11": pkcs11,
        "problems": problems,
        "ok": problems == 0,
    })
}

fn cmd_doctor(cfg: &Config, json: bool) -> Result<u8, u8> {
    let report = doctor_report(cfg);
    let problems = report["problems"].as_u64().unwrap_or(1) as u8;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| {
                eprintln!("ОШИБКА: {e}");
                1u8
            })?
        );
        return if problems == 0 { Ok(0) } else { Err(1) };
    }

    say!("OpenESign — диагностика\n");
    say!(
        "Каталог данных : {}",
        report["data_dir"].as_str().unwrap_or("")
    );
    say!(
        "config.json    : {}{}",
        report["config_path"].as_str().unwrap_or(""),
        if report["config_exists"].as_bool().unwrap_or(false) {
            ""
        } else {
            "  (нет — значения по умолчанию)"
        }
    );

    let cert = &report["certificate"];
    if cert["present"].as_bool().unwrap_or(false) {
        say!(
            "Сертификат     : {}, {}",
            cert["common_name"].as_str().unwrap_or("?"),
            cert["organization"].as_str().unwrap_or("")
        );
        match cert["state"].as_str().unwrap_or("ok") {
            "expired" => say!(
                "  ✗ СРОК ДЕЙСТВИЯ ИСТЁК ({} дн.)",
                cert["days_left"].as_i64().unwrap_or(0)
            ),
            "expiring" => say!(
                "  ⚠ истекает через {} дн. — запланируйте продление",
                cert["days_left"].as_i64().unwrap_or(0)
            ),
            _ => say!(
                "  ✓ действует ещё {} дн.",
                cert["days_left"].as_i64().unwrap_or(0)
            ),
        }
    } else {
        say!("Сертификат     : не создан → openesign generate");
    }

    match report["pfx"]["state"].as_str().unwrap_or("") {
        "readable_without_password" => say!("cert.pfx       : читается без пароля"),
        "missing" => say!("cert.pfx       : нет"),
        "password_protected" => say!("cert.pfx       : есть (защищён паролем — это нормально)"),
        _ => say!(
            "cert.pfx       : ✗ ошибка чтения: {}",
            report["pfx"]["error"].as_str().unwrap_or("")
        ),
    }

    say!(
        "Доверенные     : {} сертификат(ов) (cert.pem + trust/*.pem)",
        report["trusted_certificates"].as_u64().unwrap_or(0)
    );
    say!(
        "Отозванные     : {} отпечатк(ов) в revoked_fingerprints.txt",
        report["revoked_fingerprints"].as_u64().unwrap_or(0)
    );

    let audit = &report["audit"];
    match audit["ok"].as_bool() {
        Some(true) => say!(
            "Журнал        : ✓ цепочка целостна, {} записей",
            audit["records"].as_u64().unwrap_or(0)
        ),
        Some(false) => say!(
            "Журнал        : ✗ ЦЕПОЧКА НАРУШЕНА ({} записей)",
            audit["records"].as_u64().unwrap_or(0)
        ),
        None => say!(
            "Журнал        : ? {}",
            audit["error"].as_str().unwrap_or("недоступен")
        ),
    }

    if report["font"]["ok"].as_bool().unwrap_or(false) {
        say!("Шрифт штампа  : ✓ найден (кириллица)");
    } else {
        say!(
            "Шрифт штампа  : ✗ {}",
            report["font"]["error"].as_str().unwrap_or("")
        );
    }

    let tsa = &report["tsa"];
    if !tsa["configured"].as_bool().unwrap_or(false) {
        say!("TSA            : не задан — подписи без метки времени (B-B)");
    } else if tsa["reachable"].as_bool().unwrap_or(false) {
        say!(
            "TSA            : ✓ {} доступен",
            tsa["url"].as_str().unwrap_or("")
        );
    } else {
        say!(
            "TSA            : ✗ {} недоступен{}",
            tsa["url"].as_str().unwrap_or(""),
            tsa["error"]
                .as_str()
                .map(|e| format!(": {e}"))
                .unwrap_or_default()
        );
    }

    let pkcs11 = &report["pkcs11"];
    if !pkcs11["configured"].as_bool().unwrap_or(false) {
        say!("PKCS#11        : не задан (OPENESIGN_TOKEN_MODULE) — проверка пропущена");
    } else if pkcs11["reachable"].as_bool().unwrap_or(false) {
        say!(
            "PKCS#11        : ✓ {} — слотов с токеном: {}, сертификатов: {}",
            pkcs11["module"].as_str().unwrap_or(""),
            pkcs11["slots_with_token"].as_u64().unwrap_or(0),
            pkcs11["certificates"].as_u64().unwrap_or(0)
        );
        let g256 = pkcs11["gost_256_slots"].as_u64().unwrap_or(0);
        let g512 = pkcs11["gost_512_slots"].as_u64().unwrap_or(0);
        if g256 > 0 || g512 > 0 {
            say!("  ГОСТ 2012      : слотов с подписью 256 — {g256}, 512 — {g512}");
        } else {
            say!("  ГОСТ 2012      : ни один слот не рекламирует ГОСТ-механизмы подписи");
        }
    } else {
        say!(
            "PKCS#11        : ✗ {} недоступен{}",
            pkcs11["module"].as_str().unwrap_or(""),
            pkcs11["error"]
                .as_str()
                .map(|e| format!(": {e}"))
                .unwrap_or_default()
        );
    }

    say!();
    if problems == 0 {
        say!("ИТОГ: проблем не найдено.");
        Ok(0)
    } else {
        say!("ИТОГ: замечаний — {problems}.");
        Err(1)
    }
}

fn cmd_update_check(json: bool) -> Result<u8, u8> {
    match openesign_core::update::check_for_update() {
        Ok(info) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info).unwrap_or_else(|_| "{}".to_string())
                );
            } else if info.update_available {
                say!(
                    "Доступна новая версия OpenESign: {} (у вас {}).\nСкачать: {}",
                    info.latest,
                    info.current,
                    info.url
                );
            } else {
                say!("У вас актуальная версия OpenESign ({}).", info.current);
            }
            Ok(0)
        }
        Err(e) => {
            if json {
                say!(
                    "{}",
                    serde_json::json!({
                        "tool": "esign-update-check",
                        "ok": false,
                        "error": e.to_string(),
                    })
                );
            } else {
                eprintln!("Не удалось проверить обновления: {e}");
            }
            Err(1)
        }
    }
}

/// Проверяет, что host:port из URL принимает TCP-соединение (таймаут 5 с).
fn tcp_reachable(url: &str) -> Result<bool, String> {
    let (default_port, rest) = if let Some(r) = url.trim().strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = url.trim().strip_prefix("http://") {
        (80u16, r)
    } else {
        (80u16, url.trim())
    };
    let hostport = rest.split(['/', '?', '#']).next().ok_or("пустой URL")?;
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse::<u16>().unwrap_or(default_port))
        }
        _ => (hostport.to_string(), default_port),
    };
    use std::net::TcpStream;
    use std::time::Duration;
    let addr = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("адрес не разрешён")?;
    match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Ok(_) => Ok(true),
        Err(e) => Err(e.to_string()),
    }
}

/// Пароль ключа: env → stdin (не tty) → интерактивный ввод без эха.
/// Переменная окружения с поддержкой прежнего имени (`ESIGN_*`).
fn esign_env(new: &str, old: &str) -> Option<std::ffi::OsString> {
    openesign_core::config::env_compat(new, old)
}

/// Пароль ГОСТ-ключа: спрашиваем, только если файл действительно зашифрован.
///
/// Ключи, созданные до появления шифрования (открытый PKCS#8), читаются без
/// пароля — иначе подпись просила бы пароль, которого нет.
fn gost_key_password(cfg: &Config) -> Result<Option<String>, u8> {
    gost_key_password_for(cfg, openesign_core::gost::GostAlg::A256)
}

/// То же для выбранного профиля: у 512-битного ключа свой файл.
fn gost_key_password_for(
    cfg: &Config,
    profile: openesign_core::gost::GostAlg,
) -> Result<Option<String>, u8> {
    let key_path = cfg.cert_dir().join(profile.key_file());
    let encrypted = std::fs::read(&key_path)
        .map(|b| openesign_core::gost::is_encrypted_pkcs8(&b))
        .unwrap_or(false);
    if !encrypted {
        return Ok(None);
    }
    key_password("ГОСТ-ключ")
}

fn key_password(purpose: &str) -> Result<Option<String>, u8> {
    // Новое имя переменной, затем старое ESIGN_KEY_PASSWORD (совместимость).
    if let Some(env) = esign_env("OPENESIGN_KEY_PASSWORD", "ESIGN_KEY_PASSWORD") {
        let env = env.to_string_lossy().into_owned();
        if env.is_empty() {
            return Ok(None);
        }
        return Ok(Some(env));
    }
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|_| 3u8)?;
        if line.is_empty() {
            eprintln!(
                "ОШИБКА: передайте пароль через OPENESIGN_KEY_PASSWORD или stdin одной строкой."
            );
            return Err(3);
        }
        let pw = line.trim_end_matches(['\r', '\n']).to_string();
        return Ok(if pw.is_empty() { None } else { Some(pw) });
    }
    print!("Пароль приватного ключа ({purpose}; Enter — если ключ без пароля): ");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let pw = read_password_no_echo().map_err(|_| 3u8)?;
    Ok(if pw.is_empty() { None } else { Some(pw) })
}

#[cfg(unix)]
fn read_password_no_echo() -> std::io::Result<String> {
    // Отключаем эхо через termios.
    unsafe {
        let fd = libc::STDIN_FILENO;
        let mut orig: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut orig) != 0 {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            return Ok(line.trim_end_matches(['\r', '\n']).to_string());
        }
        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        libc::tcsetattr(fd, libc::TCSANOW, &noecho);
        let mut line = String::new();
        let r = std::io::stdin().read_line(&mut line);
        libc::tcsetattr(fd, libc::TCSANOW, &orig);
        say!();
        r?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

#[cfg(windows)]
fn read_password_no_echo() -> std::io::Result<String> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(not(any(unix, windows)))]
fn read_password_no_echo() -> std::io::Result<String> {
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// PIN токена: env OPENESIGN_TOKEN_PIN → stdin (не tty) → интерактивный ввод без эха.
/// Пустой PIN — ошибка (ключи на токенах всегда защищены PIN).
fn token_pin(purpose: &str) -> Result<Option<String>, u8> {
    // Новое имя переменной, затем прежнее ESIGN_TOKEN_PIN (совместимость).
    if let Some(env) = esign_env(
        openesign_core::pkcs11::PIN_ENV,
        openesign_core::pkcs11::PIN_ENV_LEGACY,
    ) {
        let env = env.to_string_lossy().into_owned();
        if env.is_empty() {
            eprintln!("ОШИБКА: {} пуст.", openesign_core::pkcs11::PIN_ENV);
            return Err(3);
        }
        return Ok(Some(env));
    }
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|_| 3u8)?;
        if line.trim().is_empty() {
            eprintln!(
                "ОШИБКА: передайте PIN через {} или stdin одной строкой.",
                openesign_core::pkcs11::PIN_ENV
            );
            return Err(3);
        }
        let pw = line.trim_end_matches(['\r', '\n']).to_string();
        return Ok(Some(pw));
    }
    print!("PIN токена ({purpose}): ");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let pw = read_password_no_echo().map_err(|_| 3u8)?;
    if pw.is_empty() {
        eprintln!("ОШИБКА: PIN не может быть пустым.");
        return Err(3);
    }
    Ok(Some(pw))
}

/// Открыть сессию токена по аргументам командной строки.
/// Ok(None) — токен не запрошен (обычный путь через cert.pfx).
fn token_session(
    args: &TokenArgs,
    purpose: &str,
) -> Result<Option<openesign_core::pkcs11::TokenSession>, u8> {
    let spec = match args.spec().map_err(|e| {
        eprintln!("ОШИБКА: {e}");
        1u8
    })? {
        Some(s) => s,
        None => return Ok(None),
    };
    let pin_string = token_pin(purpose)?.ok_or(3u8)?;
    let mut pin = openesign_core::SecretHolder::new();
    pin.set(&pin_string);
    drop(pin_string); // копия живёт в SecretHolder (mlock + zeroize)
    let session = openesign_core::pkcs11::TokenSession::open(&spec, &pin).map_err(|e| {
        eprintln!("ОШИБКА токена: {e}");
        1u8
    })?;
    Ok(Some(session))
}

fn cmd_generate(cfg: &Config, algo: &str) -> Result<u8, u8> {
    if let Some(profile) = openesign_core::gost::GostAlg::from_label(algo) {
        return cmd_generate_gost(cfg, profile);
    }
    if !algo.eq_ignore_ascii_case("rsa") {
        eprintln!(
            "ОШИБКА: неизвестный алгоритм «{algo}». Доступно: rsa, gost2012-256, gost2012-512"
        );
        return Err(2);
    }
    say!("Пароль задаётся один раз при создании ключа и НЕ сохраняется в файлах.");
    let pw = key_password("создание ключа")?;
    if let Some(ref p) = pw {
        for w in openesign_core::certgen::check_password_strength(p) {
            say!("! Слабый пароль: {w}");
        }
    } else {
        say!("! ВНИМАНИЕ: ключ будет создан БЕЗ пароля. Это небезопасно.");
    }
    let info = openesign_core::certgen::generate_certificate(cfg, pw.as_deref()).map_err(|e| {
        eprintln!("ОШИБКА: {e}");
        1u8
    })?;
    if let Some(a) = &info.archived {
        say!("Старый сертификат перемещён в: {}", a.display());
    }
    say!("\n=== Готово ===");
    say!(
        "Ключ+сертификат : {} (PBES2/AES-256, {} итераций)",
        info.pfx_path.display(),
        openesign_core::certgen::KDF_ROUNDS
    );
    say!("Сертификат      : {}", info.cert_path.display());
    say!("Владелец (CN)  : {}", info.common_name);
    say!("Серийный номер : {}", info.serial_hex);
    say!("Действителен   : {} — {}", info.not_before, info.not_after);
    say!("Отпечаток SHA-256:\n  {}", info.fingerprint_grouped);
    say!("\n! Никому не передавайте cert.pfx — это ваша подпись.");
    vsay!(
        "RSA: ключ {} байт, KDF {} итераций, каталог данных {}",
        std::fs::metadata(&info.pfx_path)
            .map(|m| m.len())
            .unwrap_or(0),
        openesign_core::certgen::KDF_ROUNDS,
        openesign_core::config::Config::data_dir().display()
    );
    json_out(serde_json::json!({
        "ok": true,
        "algo": "rsa",
        "key": info.pfx_path.display().to_string(),
        "cert": info.cert_path.display().to_string(),
        "common_name": info.common_name,
        "serial": info.serial_hex,
        "not_before": info.not_before,
        "not_after": info.not_after,
        "fingerprint": info.fingerprint_grouped,
        "kdf_rounds": openesign_core::certgen::KDF_ROUNDS,
    }));
    Ok(0)
}

/// Непустое значение поля DN: пустые строки в конфиге не должны попадать
/// в сертификат (RSA-путь делает так же).
fn non_empty(v: &str) -> Option<String> {
    let t = v.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// Генерация ключа и самоподписанного сертификата по ГОСТ Р 34.10-2012-256.
///
/// Пароль не запрашивается: ключ УНЭП-класса хранится в файле `gost_key.der`
/// (PKCS#8) и защищается правами доступа каталога, а не паролем. Это осознанное
/// ограничение УНЭП; для УКЭП нужен сертифицированный носитель (PKCS#11).
fn cmd_generate_gost(cfg: &Config, profile: openesign_core::gost::GostAlg) -> Result<u8, u8> {
    use openesign_core::gost::{self, SelfSignedParams};

    if cfg.common_name.trim().is_empty() {
        eprintln!("ОШИБКА: не задано имя владельца (common_name).");
        eprintln!("  ГОСТ-сертификат без CN не выпускается: укажите common_name в config.json");
        eprintln!(
            "  (каталог данных: {}), например \"common_name\": \"Иванов Иван\".",
            openesign_core::config::Config::data_dir().display()
        );
        return Err(2);
    }

    // Поля DN — те же, что в RSA-пути: C, ST, L, O, OU, CN (пустые пропускаются).
    let params = SelfSignedParams {
        common_name: cfg.common_name.clone(),
        days: cfg.valid_days as i64,
        serial: None,
        country: non_empty(&cfg.country),
        region: non_empty(&cfg.region),
        city: non_empty(&cfg.city),
        organization: non_empty(&cfg.organization),
        unit: non_empty(&cfg.unit),
    };

    let identity = gost::generate_identity_for(&params, profile).map_err(|e| {
        eprintln!("ОШИБКА: {e}");
        1u8
    })?;

    say!("Пароль задаётся один раз при создании ключа и НЕ сохраняется в файлах.");
    let pw = key_password("создание ГОСТ-ключа")?;
    if let Some(ref p) = pw {
        for w in openesign_core::certgen::check_password_strength(p) {
            say!("! Слабый пароль: {w}");
        }
    } else {
        say!("! ВНИМАНИЕ: ГОСТ-ключ будет создан БЕЗ пароля (открытый PKCS#8).");
        say!(
            "  Любой, кто получит файл {}, сможет подписывать от вашего имени.",
            profile.key_file()
        );
    }

    let dir = cfg.cert_dir();
    let (key_path, cert_path) = gost::save_identity_for(&dir, &identity, profile, pw.as_deref())
        .map_err(|e| {
            eprintln!("ОШИБКА: {e}");
            1u8
        })?;

    let self_ok = gost::verify_self_signed_for(&identity.cert_der, profile).map_err(|e| {
        eprintln!("ОШИБКА: {e}");
        1u8
    })?;
    if !self_ok {
        eprintln!("ОШИБКА: самоподпись сертификата не сходится");
        return Err(1);
    }

    say!(
        "\n=== Готово (ГОСТ Р 34.10-2012, {}, УНЭП) ===",
        match profile {
            gost::GostAlg::A256 => "256 бит",
            gost::GostAlg::A512 => "512 бит",
        }
    );
    say!(
        "Ключ (PKCS#8)  : {}{}",
        key_path.display(),
        if pw.is_some() {
            format!(
                " (зашифрован паролем, PBES2/AES-256, {} итераций)",
                gost::KEY_KDF_ROUNDS
            )
        } else {
            " (без пароля!)".to_string()
        }
    );
    say!("Сертификат     : {}", cert_path.display());
    say!("Корень доверия : {}", dir.join("cert.pem").display());
    say!("Владелец (CN)  : {}", cfg.common_name);
    say!("Срок действия  : {} дней", cfg.valid_days);
    say!(
        "Хэш            : Стрибог-{} ({})",
        if profile == gost::GostAlg::A512 {
            512
        } else {
            256
        },
        profile.digest_oid()
    );
    say!(
        "Подпись        : {} (параметры опущены, RFC 9215)",
        profile.sig_oid()
    );
    say!("\n! Это УНЭП-класс (программный ключ), не УКЭП.");
    say!(
        "! {} — ваша подпись, никому не передавайте.",
        profile.key_file()
    );
    vsay!(
        "ГОСТ: профиль {}, ключ {} байт, сертификат {} байт, KDF {} итераций",
        profile.label(),
        std::fs::metadata(&key_path).map(|m| m.len()).unwrap_or(0),
        std::fs::metadata(&cert_path).map(|m| m.len()).unwrap_or(0),
        gost::KEY_KDF_ROUNDS
    );
    json_out(serde_json::json!({
        "ok": true,
        "algo": if profile == gost::GostAlg::A512 { "gost2012-512" } else { "gost2012-256" },
        "key": key_path.display().to_string(),
        "cert": cert_path.display().to_string(),
        "cert_pem": dir.join("cert.pem").display().to_string(),
        "common_name": cfg.common_name,
        "valid_days": cfg.valid_days,
        "digest_oid": profile.digest_oid().to_string(),
        "signature_oid": profile.sig_oid().to_string(),
        "encrypted": pw.is_some(),
        "kdf_rounds": gost::KEY_KDF_ROUNDS,
    }));
    Ok(0)
}

fn cmd_sign(
    cfg: &Config,
    input: &Path,
    output: &str,
    invisible: bool,
    allow_active: bool,
    algo: &str,
    token: &TokenArgs,
) -> Result<u8, u8> {
    let dst = if output.is_empty() {
        input.with_file_name(format!(
            "{}_signed.pdf",
            input.file_stem().unwrap_or_default().to_string_lossy()
        ))
    } else {
        PathBuf::from(output)
    };
    let result = if let Some(profile) = openesign_core::gost::GostAlg::from_label(algo) {
        if profile != openesign_core::gost::GostAlg::A256 {
            // ГОСТ-512 в PDF пока не поддержан: подпись CMS собирает vendored
            // pdf_signer, где профиль 512-бит не реализован. Врать «подписано»
            // нельзя — говорим прямо и подсказываем рабочий путь.
            eprintln!(
                "ОШИБКА: подпись PDF ключом ГОСТ 2012-512 пока не поддерживается — \
                 используйте sign-file (отсоединённая CMS .sig) или ключ gost2012-256"
            );
            return Err(2);
        }
        // ГОСТ-ключ лежит в cert_dir (gost_key.der/gost_cert.der); пароль нужен,
        // если ключ записан зашифрованным (EncryptedPrivateKeyInfo).
        if token.is_requested() {
            // ГОСТ-подпись PDF идёт через pdf_signer, который считает дайджест
            // SHA-2; ГОСТ-профиль PAdES там ещё не реализован. Молча подписать
            // «чем получится» нельзя — говорим прямо, что делать.
            eprintln!(
                "ОШИБКА: подпись PDF ГОСТ-ключом с токена пока не поддерживается. \
                 Отсоединённая подпись ГОСТ-ключом с токена — есть: \
                 openesign sign-file <файл> --algo gost2012-256 --token <модуль> --key-label <метка>"
            );
            return Err(2);
        }
        let pw = gost_key_password(cfg)?;
        openesign_pdf::sign_one_gost(input, &dst, cfg, pw.as_deref(), invisible, allow_active)
    } else {
        if !algo.eq_ignore_ascii_case("auto") {
            eprintln!(
                "ОШИБКА: неизвестный алгоритм «{algo}». Доступно: auto, gost2012-256, gost2012-512"
            );
            return Err(2);
        }
        let token_session = token_session(token, "подписание")?;
        match &token_session {
            Some(session) => {
                openesign_pdf::sign_one_external(input, &dst, cfg, session, invisible, allow_active)
            }
            None => {
                let pw = key_password("подписание")?;
                openesign_pdf::sign_one(input, &dst, cfg, pw.as_deref(), invisible, allow_active)
            }
        }
    };
    match result {
        Ok(r) => {
            say!("Подписано: {}", r.dst.display());
            say!("Уровень PAdES: {}", r.pades);
            Ok(0)
        }
        Err(openesign_pdf::PdfError::ActiveContent(flags)) => {
            eprintln!("! Документ содержит активные элементы: {flags}");
            eprintln!("  Передайте --allow-active, если уверены.");
            Err(5)
        }
        Err(openesign_pdf::PdfError::Core(openesign_core::CoreError::BadPassword)) => {
            eprintln!("ОШИБКА: неверный пароль закрытого ключа");
            Err(4)
        }
        Err(e) => {
            eprintln!("ОШИБКА: {e}");
            Err(1)
        }
    }
}

fn cmd_batch(
    cfg: &Config,
    folder: &Path,
    invisible: bool,
    allow_active: bool,
    token: &TokenArgs,
) -> Result<u8, u8> {
    if !folder.is_dir() {
        eprintln!("Не папка: {}", folder.display());
        return Err(1);
    }
    let token_session = token_session(token, "пакетное подписание")?;
    let pw = if token_session.is_none() {
        key_password("пакетное подписание")?
    } else {
        None
    };
    let out_dir = folder.join("signed");
    std::fs::create_dir_all(&out_dir).map_err(|_| 1u8)?;

    let mut candidates: Vec<PathBuf> = std::fs::read_dir(folder)
        .map_err(|_| 1u8)?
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
    candidates.sort();

    let mut done = 0;
    let mut skipped = 0;
    let mut failed = 0;
    let mut report = format!(
        "ОТЧЁТ О ПАКЕТНОМ ПОДПИСАНИИ\nПапка   : {}\nНачато  : {} (UTC)\n\n",
        folder.display(),
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ")
    );

    for src in &candidates {
        let dst = out_dir.join(format!(
            "{}_signed.pdf",
            src.file_stem().unwrap_or_default().to_string_lossy()
        ));
        let result = match &token_session {
            Some(session) => {
                openesign_pdf::sign_one_external(src, &dst, cfg, session, invisible, allow_active)
            }
            None => openesign_pdf::sign_one(src, &dst, cfg, pw.as_deref(), invisible, allow_active),
        };
        match result {
            Ok(_) => {
                say!(
                    "✓ подписан: {}",
                    src.file_name().unwrap_or_default().to_string_lossy()
                );
                done += 1;
                report.push_str(&format!(
                    "{} | OK\n",
                    src.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
            Err(openesign_pdf::PdfError::ActiveContent(_)) => {
                say!(
                    "⚠ пропуск (активное содержимое): {}",
                    src.file_name().unwrap_or_default().to_string_lossy()
                );
                skipped += 1;
                report.push_str(&format!(
                    "{} | АКТИВНЫЙ\n",
                    src.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
            Err(e) => {
                say!(
                    "✗ ошибка: {} — {e}",
                    src.file_name().unwrap_or_default().to_string_lossy()
                );
                failed += 1;
                report.push_str(&format!(
                    "{} | ОШИБКА\n",
                    src.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
    }
    report.push_str(&format!(
        "\nИтого: подписано {done}, пропущено {skipped}, ошибок {failed}\n"
    ));
    let report_path = out_dir.join("_batch_report.txt");
    let _ = std::fs::write(&report_path, &report);
    say!("\nГотово: {done} подписано, {skipped} пропущено, {failed} ошибок");
    say!("Результаты: {}", out_dir.display());
    say!("Отчёт     : {}", report_path.display());
    if failed == 0 {
        Ok(0)
    } else {
        Err(2)
    }
}

/// Пакетная отсоединённая подпись произвольных файлов (не только PDF):
/// каждый обычный файл в папке → <папка>/signed/<имя>.sig.
fn cmd_batch_files(cfg: &Config, folder: &Path, token: &TokenArgs) -> Result<u8, u8> {
    if !folder.is_dir() {
        eprintln!("Не папка: {}", folder.display());
        return Err(1);
    }
    let token_session = token_session(token, "пакетное подписание")?;
    let pw = if token_session.is_none() {
        key_password("пакетное подписание")?
    } else {
        None
    };
    let out_dir = folder.join("signed");
    std::fs::create_dir_all(&out_dir).map_err(|_| 1u8)?;

    let mut candidates: Vec<PathBuf> = std::fs::read_dir(folder)
        .map_err(|_| 1u8)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| p.extension().map(|e| e != "sig").unwrap_or(true))
        .collect();
    candidates.sort();

    let mut done = 0;
    let mut failed = 0;
    let mut report = format!(
        "ОТЧЁТ О ПАКЕТНОЙ ПОДПИСИ ФАЙЛОВ\nПапка   : {}\nНачато  : {} (UTC)\n\n",
        folder.display(),
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ")
    );

    for src in &candidates {
        let result = match &token_session {
            Some(session) => openesign_core::cms::sign_detached_external(cfg, src, session),
            None => openesign_core::cms::sign_detached(cfg, src, pw.as_deref()),
        };
        match result {
            Ok(hash) => {
                // sign_detached пишет <файл>.sig рядом с исходным; переносим в signed/.
                let produced = src.with_file_name(format!(
                    "{}.sig",
                    src.file_name().unwrap_or_default().to_string_lossy()
                ));
                let dst = out_dir.join(format!(
                    "{}.sig",
                    src.file_name().unwrap_or_default().to_string_lossy()
                ));
                if std::fs::rename(&produced, &dst).is_err()
                    && std::fs::copy(&produced, &dst).is_ok()
                {
                    let _ = std::fs::remove_file(&produced);
                }
                say!(
                    "✓ подписан: {} (SHA-256: {})",
                    src.file_name().unwrap_or_default().to_string_lossy(),
                    openesign_core::config::fp_grouped(&hash)
                );
                done += 1;
                report.push_str(&format!(
                    "{} | OK | {}\n",
                    src.file_name().unwrap_or_default().to_string_lossy(),
                    openesign_core::config::fp_grouped(&hash)
                ));
            }
            Err(e) => {
                say!(
                    "✗ ошибка: {} — {e}",
                    src.file_name().unwrap_or_default().to_string_lossy()
                );
                failed += 1;
                report.push_str(&format!(
                    "{} | ОШИБКА | {e}\n",
                    src.file_name().unwrap_or_default().to_string_lossy()
                ));
            }
        }
    }
    report.push_str(&format!("\nИтого: подписано {done}, ошибок {failed}\n"));
    let report_path = out_dir.join("_batch_report.txt");
    let _ = std::fs::write(&report_path, &report);
    say!("\nГотово: {done} подписано, {failed} ошибок");
    say!("Результаты: {}", out_dir.display());
    say!("Отчёт     : {}", report_path.display());
    if failed == 0 {
        Ok(0)
    } else {
        Err(2)
    }
}

fn cmd_sign_file(cfg: &Config, input: &Path, algo: &str, token: &TokenArgs) -> Result<u8, u8> {
    let result = if let Some(profile) = openesign_core::gost::GostAlg::from_label(algo) {
        // Два источника ГОСТ-ключа: файл в cert_dir (gost_key.der /
        // gost512_key.der, возможно зашифрованный) или токен. ГОСТ-ключ на
        // токене подписывает сам токен механизмом ТК 26, а результат
        // проверяется по сертификату до того, как попадёт в `.sig`.
        if token.is_requested() && profile != openesign_core::gost::GostAlg::A256 {
            eprintln!(
                "ОШИБКА: ГОСТ 2012-512 на токене пока не поддерживается (нужен механизм \
                 CKM_GOSTR3410_WITH_GOSTR3411_2012_512); используйте файловый ключ"
            );
            return Err(2);
        }
        if token.is_requested() {
            match token_session(token, "подписание")? {
                Some(session) => {
                    if session.key_kind() != openesign_core::pkcs11::TokenKeyKind::Gost256 {
                        eprintln!(
                            "ОШИБКА: на токене выбран ключ {}, а для --algo gost2012-256 нужен \
                             ГОСТ Р 34.10-2012-256",
                            session.key_kind()
                        );
                        return Err(2);
                    }
                    openesign_core::cms::sign_detached_external(cfg, input, &session)
                }
                // --token не указан — значит ключ из файла (см. ниже).
                None => {
                    let pw = gost_key_password_for(cfg, profile)?;
                    openesign_core::cms::sign_detached_gost_for(cfg, input, pw.as_deref(), profile)
                }
            }
        } else {
            let pw = gost_key_password_for(cfg, profile)?;
            openesign_core::cms::sign_detached_gost_for(cfg, input, pw.as_deref(), profile)
        }
    } else {
        if !algo.eq_ignore_ascii_case("auto") {
            eprintln!(
                "ОШИБКА: неизвестный алгоритм «{algo}». Доступно: auto, gost2012-256, gost2012-512"
            );
            return Err(2);
        }
        let token_session = token_session(token, "подписание")?;
        match &token_session {
            Some(session) => openesign_core::cms::sign_detached_external(cfg, input, session),
            None => {
                let pw = key_password("подписание")?;
                openesign_core::cms::sign_detached(cfg, input, pw.as_deref())
            }
        }
    };
    match result {
        Ok(hash) => {
            say!("Подпись сохранена: {}.sig", input.display());
            say!(
                "Уникальный номер подписи (SHA-256):\n  {}",
                openesign_core::config::fp_grouped(&hash)
            );
            let sig_path = format!("{}.sig", input.display());
            vsay!(
                "алгоритм {}, подпись {} байт, файл {} байт",
                algo,
                std::fs::metadata(&sig_path).map(|m| m.len()).unwrap_or(0),
                std::fs::metadata(input).map(|m| m.len()).unwrap_or(0)
            );
            json_out(serde_json::json!({
                "ok": true,
                "input": input.display().to_string(),
                "sig": sig_path,
                "sha256": hash,
                "algo": algo,
            }));
            Ok(0)
        }
        Err(openesign_core::CoreError::BadPassword) => {
            eprintln!("ОШИБКА: не удалось прочитать закрытый ключ — неверный пароль?");
            Err(4)
        }
        Err(e) => {
            eprintln!("ОШИБКА: {e}");
            Err(1)
        }
    }
}

fn cmd_verify(cfg: &Config, input: &Path, report: Option<&Path>) -> Result<u8, u8> {
    match openesign_pdf::check_pdf(input, cfg) {
        Ok(res) => {
            for s in &res.signatures {
                say!("\n--- Подпись #{} ---", s.n);
                say!("  Подписано : {}", s.signer);
                say!(
                    "  Целостность документа: {}",
                    if s.intact {
                        "НЕ НАРУШЕНА"
                    } else {
                        "НАРУШЕНА!"
                    }
                );
                say!(
                    "  Подпись математически верна: {}",
                    if s.valid { "да" } else { "НЕТ!" }
                );
                if s.revoked {
                    say!("  ОТЗЫВ     : СЕРТИФИКАТ ОТОЗВАН!");
                }
                say!("  Доверие: {}", s.matched_by.as_deref().unwrap_or("НЕТ"));
                say!(
                    "  Отпечаток : {}",
                    openesign_core::config::fp_grouped(&s.fingerprint)
                );
            }
            if let Some(rp) = report {
                write_verify_report(input, &res, rp)?;
                say!("Отчёт сохранён: {}", rp.display());
            }
            say!(
                "\nИТОГ: {}",
                if res.ok {
                    "OK — документ подлинный и не изменялся."
                } else {
                    "ВНИМАНИЕ — проверка не пройдена."
                }
            );
            json_out(serde_json::json!({
                "ok": res.ok,
                "input": input.display().to_string(),
                "report": report.map(|p| p.display().to_string()),
            }));
            if res.ok {
                Ok(0)
            } else {
                Err(2)
            }
        }
        Err(e) => {
            eprintln!("{e}");
            json_out(serde_json::json!({
                "ok": false,
                "reason": e.to_string(),
                "input": input.display().to_string(),
            }));
            Err(2)
        }
    }
}

fn write_verify_report(
    pdf_path: &Path,
    res: &openesign_pdf::PdfCheckResult,
    report_path: &Path,
) -> Result<(), u8> {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("Файл      : {}", pdf_path.display()));
    lines.push(format!(
        "Проверено : {} (UTC)",
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S")
    ));
    lines.push(
        "Проверка подписи выполнена OpenESign (openesign verify). Отчёт сформирован автоматически."
            .to_string(),
    );
    lines.push(openesign_pdf::report::RULE.to_string());
    lines.push(String::new());
    for s in &res.signatures {
        lines.push(format!("ПОДПИСЬ #{} — {}", s.n, s.signer));
        lines.push(format!(
            "  Целостность документа : {}",
            if s.intact {
                "не нарушена"
            } else {
                "НАРУШЕНА!"
            }
        ));
        lines.push(format!(
            "  Математическая верность: {}",
            if s.valid { "да" } else { "НЕТ!" }
        ));
        lines.push(format!(
            "  Отзыв сертификата       : {}",
            if s.revoked {
                "ОТОЗВАН!"
            } else {
                "не отозван"
            }
        ));
        lines.push(format!(
            "  Доверие                 : {}",
            s.matched_by
                .as_deref()
                .unwrap_or("не найдено в хранилище доверенных")
        ));
        lines.push(format!(
            "  Отпечаток SHA-256       : {}",
            openesign_core::config::fp_grouped(&s.fingerprint)
        ));
        lines.push(openesign_pdf::report::RULE.to_string());
    }
    lines.push(String::new());
    lines.push(format!(
        "ИТОГ: {}",
        if res.ok {
            "ПОДПИСЬ ВЕРНА — документ подлинный и не изменялся"
        } else {
            "ПРОВЕРКА НЕ ПРОЙДЕНА — документ изменён или подпись не верна"
        }
    ));

    let is_pdf = report_path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("pdf"))
        .unwrap_or(false);
    if is_pdf {
        openesign_pdf::write_text_pdf(report_path, "OpenESign — отчёт о проверке подписи", &lines)
            .map_err(|e| {
                eprintln!("ОШИБКА формирования PDF-отчёта: {e}");
                1u8
            })
    } else {
        let text = lines.join("\n") + "\n";
        std::fs::write(report_path, text).map_err(|e| {
            eprintln!("ОШИБКА записи отчёта: {e}");
            1u8
        })
    }
}

fn cmd_verify_file(cfg: &Config, input: &Path, sig: &Path) -> Result<u8, u8> {
    match openesign_core::cms::verify_detached(cfg, input, sig) {
        Ok(r) if r.ok => {
            say!(
                "OK: подпись верна, файл не изменялся — {}",
                r.trusted_label
                    .as_deref()
                    .unwrap_or("подписант НЕ из вашего хранилища")
            );
            if r.trusted_label.is_none() {
                say!(
                    "Отпечаток подписанта: {}",
                    openesign_core::config::fp_grouped(&r.signer_fingerprint)
                );
                // Подпись верна криптографически, но подписант не из вашего
                // хранилища: код 2 — «проверка не пройдена» по смыслу доверия.
                json_out(serde_json::json!({
                    "ok": true,
                    "trusted": false,
                    "signer_fingerprint": r.signer_fingerprint,
                    "input": input.display().to_string(),
                    "sig": sig.display().to_string(),
                }));
                return Err(2);
            }
            json_out(serde_json::json!({
                "ok": true,
                "trusted": true,
                "signer": r.trusted_label,
                "input": input.display().to_string(),
                "sig": sig.display().to_string(),
            }));
            Ok(0)
        }
        Ok(_) => {
            say!("ПРОВЕРКА НЕ ПРОЙДЕНА: подпись не соответствует файлу.");
            json_out(serde_json::json!({
                "ok": false,
                "reason": "данные не соответствуют подписи",
                "input": input.display().to_string(),
                "sig": sig.display().to_string(),
            }));
            Err(2)
        }
        Err(e) => {
            say!("ПРОВЕРКА НЕ ПРОЙДЕНА: {e}");
            json_out(serde_json::json!({
                "ok": false,
                "reason": e.to_string(),
                "input": input.display().to_string(),
                "sig": sig.display().to_string(),
            }));
            Err(2)
        }
    }
}

fn cmd_journal(csv: Option<&Path>) -> Result<u8, u8> {
    let audit = openesign_core::audit::Audit::open().map_err(|e| {
        eprintln!("ОШИБКА журнала: {e}");
        1u8
    })?;
    let (intact, count) = audit.verify_chain().map_err(|_| 1u8)?;
    say!(
        "Цепочка журнала: {} (записей: {count})",
        if intact {
            "ЦЕЛОСТНА"
        } else {
            "НАРУШЕНА!"
        }
    );
    for row in audit.rows(300).map_err(|_| 1u8)? {
        say!(
            "#{} {} {} {} {} {}",
            row.id,
            row.ts,
            row.action,
            row.actor,
            row.input_path,
            row.result
        );
    }
    if let Some(path) = csv {
        audit.export_csv(path).map_err(|_| 1u8)?;
        say!("CSV сохранён: {}", path.display());
    }
    json_out(serde_json::json!({
        "ok": intact,
        "entries": count,
        "chain_intact": intact,
        "csv": csv.map(|p| p.display().to_string()),
    }));
    Ok(0)
}

fn cmd_cert_info(cfg: &Config) -> Result<u8, u8> {
    match openesign_core::trust::own_cert_info(cfg) {
        Some(info) => {
            say!("Владелец     : {}", info.common_name);
            say!("Организация  : {}", info.organization);
            say!("Серийный номер: {}", info.serial_hex);
            say!("Действителен : {} — {}", info.not_before, info.not_after);
            say!("Отпечаток SHA-256:\n  {}", info.fingerprint_grouped);
            match info.days_left {
                Some(d) if d <= 30 => say!("⚠ Сертификат истекает через {d} дн.!"),
                Some(d) => say!("Сертификат действует ещё {d} дн."),
                None => say!("Срок действия неизвестен"),
            }
            Ok(0)
        }
        None => {
            say!("Сертификат не создан — выполните: openesign generate");
            Err(1)
        }
    }
}
/// `openesign token-info` — слоты, токен(ы), сертификаты; с --login — метки закрытых ключей.
fn cmd_token_info(module: &Path, slot: Option<u64>, login: bool, json: bool) -> Result<u8, u8> {
    if !module.exists() {
        eprintln!("ОШИБКА: модуль PKCS#11 не найден: {}", module.display());
        return Err(1);
    }
    let spec = openesign_core::pkcs11::TokenSpec {
        module: module.to_path_buf(),
        slot,
        key_label: String::new(),
        cert_path: None,
    };
    let pin = if login {
        let pin_string = token_pin("просмотр токена")?.ok_or(3u8)?;
        let mut h = openesign_core::SecretHolder::new();
        h.set(&pin_string);
        drop(pin_string);
        Some(h)
    } else {
        None
    };
    let inv = openesign_core::pkcs11::inventory(&spec, pin.as_ref()).map_err(|e| {
        eprintln!("ОШИБКА: {e}");
        1u8
    })?;
    if json {
        let s = serde_json::to_string_pretty(&inv).map_err(|e| {
            eprintln!("ОШИБКА JSON: {e}");
            1u8
        })?;
        println!("{s}");
        return Ok(0);
    }
    say!("PKCS#11: {}\n", inv.module.display());
    if inv.slots.is_empty() {
        say!("Слоты со вставленным токеном не найдены.");
        return Ok(0);
    }
    for s in &inv.slots {
        say!(
            "Слот {}: {} {} (серийник {})",
            s.slot_id,
            s.label.trim(),
            s.model.trim(),
            s.serial.trim()
        );
        say!("  ГОСТ 2012      : {}", s.gost.summary);
        if !s.initialized {
            say!("  токен не инициализирован");
            continue;
        }
        if s.certs.is_empty() {
            say!("  сертификаты: нет");
        } else {
            say!("  сертификаты:");
            for c in &s.certs {
                say!("   - {} | метка ‘{}’", c.subject, c.label);
                say!("     издатель: {}", c.issuer);
                say!("     действует до: {}", c.not_after);
                say!(
                    "     отпечаток SHA-256: {}",
                    openesign_core::config::fp_grouped(&c.fingerprint_sha256)
                );
            }
        }
        if login {
            if s.private_key_labels.is_empty() {
                say!("  закрытые ключи: не найдены");
            } else {
                say!("  закрытые ключи:");
                for l in &s.private_key_labels {
                    say!("   - {l}");
                }
            }
        } else {
            say!("  (с --login покажу метки закрытых ключей)");
        }
        say!();
    }
    Ok(0)
}
