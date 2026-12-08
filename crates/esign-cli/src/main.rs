//! CLI EZP — замена Python-скриптов 1-в-1.
//!
//! ```text
//! esign generate                          # создать ключ и сертификат
//! esign sign <pdf> [out.pdf] [--invisible] [--allow-active]
//! esign batch <папка> [--invisible] [--allow-active]
//! esign sign-file <файл>                  # → <файл>.sig
//! esign verify <pdf> [--report <отчёт.pdf>]
//! esign verify-file <файл> <файл.sig>
//! esign journal [--csv <файл>]            # журнал + проверка цепочки
//! esign cert-info                         # сведения о сертификате
//! ```
//!
//! Коды возврата как в Python: 0 ok, 2 проверка не пройдена,
//! 3 нет пароля, 4 неверный пароль/нет ключа, 5 активное содержимое.
//!
//! Пароль: переменная `ESIGN_KEY_PASSWORD` или интерактивный ввод
//! (rpassword-стиль: без эха). В файлах паролей нет.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use esign_core::config::Config;

#[derive(Parser)]
#[command(name = "esign", version, about = "Личная электронная подпись (Rust)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Создать ключ и сертификат (старый архивируется)
    Generate,
    /// Подписать PDF
    Sign {
        input: PathBuf,
        #[arg(default_value = "")]
        output: String,
        #[arg(long)]
        invisible: bool,
        #[arg(long)]
        allow_active: bool,
    },
    /// Пакетное подписание папки с PDF
    Batch {
        folder: PathBuf,
        #[arg(long)]
        invisible: bool,
        #[arg(long)]
        allow_active: bool,
    },
    /// Отсоединённая подпись любого файла → <файл>.sig
    SignFile { input: PathBuf },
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
    /// Диагностика: каталог данных, сертификат, доверие, шрифт, журнал, TSA
    Doctor,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => ExitCode::from(code),
        Err(code) => ExitCode::from(code),
    }
}

fn run(cmd: Commands) -> Result<u8, u8> {
    let cfg = Config::load().map_err(|e| {
        eprintln!("ОШИБКА конфига: {e}");
        1u8
    })?;

    match cmd {
        Commands::Generate => cmd_generate(&cfg),
        Commands::Sign { input, output, invisible, allow_active } => {
            cmd_sign(&cfg, &input, &output, invisible, allow_active)
        }
        Commands::Batch { folder, invisible, allow_active } => {
            cmd_batch(&cfg, &folder, invisible, allow_active)
        }
        Commands::SignFile { input } => cmd_sign_file(&cfg, &input),
        Commands::Verify { input, report } => cmd_verify(&cfg, &input, report.as_deref()),
        Commands::VerifyFile { input, sig } => cmd_verify_file(&cfg, &input, &sig),
        Commands::Journal { csv } => cmd_journal(csv.as_deref()),
        Commands::CertInfo => cmd_cert_info(&cfg),
        Commands::Doctor => cmd_doctor(&cfg),
    }
}

fn cmd_doctor(cfg: &Config) -> Result<u8, u8> {
    let mut problems = 0u8;
    println!("EZP doctor — диагностика\n");
    println!("Каталог данных : {}", Config::data_dir().display());
    let cp = Config::config_path();
    println!("config.json    : {}{}", cp.display(), if cp.exists() { "" } else { "  (нет — значения по умолчанию)" });

    match esign_core::trust::own_cert_info(cfg) {
        Some(i) => {
            println!("Сертификат     : {}, {}", i.common_name, i.organization);
            match i.days_left {
                Some(d) if d < 0 => { println!("  ✗ СРОК ДЕЙСТВИЯ ИСТЁК ({d} дн.)"); problems += 1; }
                Some(d) if d <= 30 => { println!("  ⚠ истекает через {d} дн. — запланируйте продление"); problems += 1; }
                Some(d) => println!("  ✓ действует ещё {d} дн."),
                None => println!("  ? срок действия неизвестен"),
            }
        }
        None => { println!("Сертификат     : не создан → esign generate"); problems += 1; }
    }
    match esign_core::certgen::load_pfx(&cfg.pfx_path(), None) {
        Ok(_) => println!("cert.pfx       : читается без пароля"),
        Err(esign_core::CoreError::NotFound(_)) => println!("cert.pfx       : нет"),
        Err(esign_core::CoreError::BadPassword) => println!("cert.pfx       : есть (защищён паролем — это нормально)"),
        Err(e) => { println!("cert.pfx       : ✗ ошибка чтения: {e}"); problems += 1; }
    }

    let roots = esign_core::trust::trusted_certificates(cfg);
    println!("Доверенные     : {} сертификат(ов) (cert.pem + trust/*.pem)", roots.len());
    println!("Отозванные     : {} отпечатк(ов) в revoked_fingerprints.txt", esign_core::trust::load_revoked().len());

    match esign_core::audit::Audit::open().and_then(|a| a.verify_chain()) {
        Ok((true, n)) => println!("Журнал        : ✓ цепочка целостна, {n} записей"),
        Ok((false, n)) => { println!("Журнал        : ✗ ЦЕПОЧКА НАРУШЕНА ({n} записей)"); problems += 1; }
        Err(e) => println!("Журнал        : ? {e}"),
    }

    match esign_pdf::stamp::find_font(cfg) {
        Ok(_) => println!("Шрифт штампа  : ✓ найден (кириллица)"),
        Err(e) => { println!("Шрифт штампа  : ✗ {e}"); problems += 1; }
    }

    let tsa = cfg.tsa_url.trim();
    if tsa.is_empty() {
        println!("TSA            : не задан — подписи без метки времени (B-B)");
    } else {
        match tcp_reachable(tsa) {
            Ok(true) => println!("TSA            : ✓ {tsa} доступен"),
            Ok(false) => { println!("TSA            : ✗ {tsa} недоступен"); problems += 1; }
            Err(e) => { println!("TSA            : ✗ {tsa}: {e}"); problems += 1; }
        }
    }

    println!();
    if problems == 0 {
        println!("ИТОГ: проблем не найдено.");
        Ok(0)
    } else {
        println!("ИТОГ: замечаний — {problems}.");
        Err(1)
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
fn key_password(purpose: &str) -> Result<Option<String>, u8> {
    if let Ok(env) = std::env::var("ESIGN_KEY_PASSWORD") {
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
            eprintln!("ОШИБКА: передайте пароль через ESIGN_KEY_PASSWORD или stdin одной строкой.");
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
        println!();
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

fn cmd_generate(cfg: &Config) -> Result<u8, u8> {
    println!("Пароль задаётся один раз при создании ключа и НЕ сохраняется в файлах.");
    let pw = key_password("создание ключа")?;
    if let Some(ref p) = pw {
        for w in esign_core::certgen::check_password_strength(p) {
            println!("! Слабый пароль: {w}");
        }
    } else {
        println!("! ВНИМАНИЕ: ключ будет создан БЕЗ пароля. Это небезопасно.");
    }
    let info = esign_core::certgen::generate_certificate(cfg, pw.as_deref())
        .map_err(|e| {
            eprintln!("ОШИБКА: {e}");
            1u8
        })?;
    if let Some(a) = &info.archived {
        println!("Старый сертификат перемещён в: {}", a.display());
    }
    println!("\n=== Готово ===");
    println!("Ключ+сертификат : {} (PBES2/AES-256, {} итераций)", info.pfx_path.display(), esign_core::certgen::KDF_ROUNDS);
    println!("Сертификат      : {}", info.cert_path.display());
    println!("Владелец (CN)  : {}", info.common_name);
    println!("Серийный номер : {}", info.serial_hex);
    println!("Действителен   : {} — {}", info.not_before, info.not_after);
    println!("Отпечаток SHA-256:\n  {}", info.fingerprint_grouped);
    println!("\n! Никому не передавайте cert.pfx — это ваша подпись.");
    Ok(0)
}

fn cmd_sign(cfg: &Config, input: &Path, output: &str, invisible: bool, allow_active: bool) -> Result<u8, u8> {
    let dst = if output.is_empty() {
        input.with_file_name(format!("{}_signed.pdf", input.file_stem().unwrap_or_default().to_string_lossy()))
    } else {
        PathBuf::from(output)
    };
    let pw = key_password("подписание")?;
    match esign_pdf::sign_one(input, &dst, cfg, pw.as_deref(), invisible, allow_active) {
        Ok(r) => {
            println!("Подписано: {}", r.dst.display());
            println!("Уровень PAdES: {}", r.pades);
            Ok(0)
        }
        Err(esign_pdf::PdfError::ActiveContent(flags)) => {
            eprintln!("! Документ содержит активные элементы: {flags}");
            eprintln!("  Передайте --allow-active, если уверены.");
            Err(5)
        }
        Err(e) => {
            eprintln!("ОШИБКА: {e}");
            Err(1)
        }
    }
}

fn cmd_batch(cfg: &Config, folder: &Path, invisible: bool, allow_active: bool) -> Result<u8, u8> {
    if !folder.is_dir() {
        eprintln!("Не папка: {}", folder.display());
        return Err(1);
    }
    let pw = key_password("пакетное подписание")?;
    let out_dir = folder.join("signed");
    std::fs::create_dir_all(&out_dir).map_err(|_| 1u8)?;

    let mut candidates: Vec<PathBuf> = std::fs::read_dir(folder)
        .map_err(|_| 1u8)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().map(|e| e == "pdf").unwrap_or(false))
        .filter(|p| !p.file_stem().unwrap_or_default().to_string_lossy().ends_with("_signed"))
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
        let dst = out_dir.join(format!("{}_signed.pdf", src.file_stem().unwrap_or_default().to_string_lossy()));
        match esign_pdf::sign_one(src, &dst, cfg, pw.as_deref(), invisible, allow_active) {
            Ok(_) => {
                println!("✓ подписан: {}", src.file_name().unwrap_or_default().to_string_lossy());
                done += 1;
                report.push_str(&format!("{} | OK\n", src.file_name().unwrap_or_default().to_string_lossy()));
            }
            Err(esign_pdf::PdfError::ActiveContent(_)) => {
                println!("⚠ пропуск (активное содержимое): {}", src.file_name().unwrap_or_default().to_string_lossy());
                skipped += 1;
                report.push_str(&format!("{} | АКТИВНЫЙ\n", src.file_name().unwrap_or_default().to_string_lossy()));
            }
            Err(e) => {
                println!("✗ ошибка: {} — {e}", src.file_name().unwrap_or_default().to_string_lossy());
                failed += 1;
                report.push_str(&format!("{} | ОШИБКА\n", src.file_name().unwrap_or_default().to_string_lossy()));
            }
        }
    }
    report.push_str(&format!("\nИтого: подписано {done}, пропущено {skipped}, ошибок {failed}\n"));
    let report_path = out_dir.join("_batch_report.txt");
    let _ = std::fs::write(&report_path, &report);
    println!("\nГотово: {done} подписано, {skipped} пропущено, {failed} ошибок");
    println!("Результаты: {}", out_dir.display());
    println!("Отчёт     : {}", report_path.display());
    if failed == 0 { Ok(0) } else { Err(2) }
}

fn cmd_sign_file(cfg: &Config, input: &Path) -> Result<u8, u8> {
    let pw = key_password("подписание")?;
    match esign_core::cms::sign_detached(cfg, input, pw.as_deref()) {
        Ok(hash) => {
            println!("Подпись сохранена: {}.sig", input.display());
            println!("Уникальный номер подписи (SHA-256):\n  {}", esign_core::config::fp_grouped(&hash));
            Ok(0)
        }
        Err(esign_core::CoreError::BadPassword) => {
            eprintln!("ОШИБКА: не удалось прочитать ключ из cert.pfx — неверный пароль?");
            Err(4)
        }
        Err(e) => {
            eprintln!("ОШИБКА: {e}");
            Err(1)
        }
    }
}

fn cmd_verify(cfg: &Config, input: &Path, report: Option<&Path>) -> Result<u8, u8> {
    match esign_pdf::check_pdf(input, cfg) {
        Ok(res) => {
            for s in &res.signatures {
                println!("\n--- Подпись #{} ---", s.n);
                println!("  Подписано : {}", s.signer);
                println!("  Целостность документа: {}", if s.intact { "НЕ НАРУШЕНА" } else { "НАРУШЕНА!" });
                println!("  Подпись математически верна: {}", if s.valid { "да" } else { "НЕТ!" });
                if s.revoked {
                    println!("  ОТЗЫВ     : СЕРТИФИКАТ ОТОЗВАН!");
                }
                println!("  Доверие: {}", s.matched_by.as_deref().unwrap_or("НЕТ"));
                println!("  Отпечаток : {}", esign_core::config::fp_grouped(&s.fingerprint));
            }
            if let Some(rp) = report {
                write_verify_report(input, &res, rp);
                println!("Отчёт сохранён: {}", rp.display());
            }
            println!("\nИТОГ: {}", if res.ok { "OK — документ подлинный и не изменялся." } else { "ВНИМАНИЕ — проверка не пройдена." });
            if res.ok { Ok(0) } else { Err(2) }
        }
        Err(e) => {
            eprintln!("{e}");
            Err(2)
        }
    }
}

fn write_verify_report(pdf_path: &Path, res: &esign_pdf::PdfCheckResult, report_path: &Path) {
    // Минимальный текстовый отчёт (PDF-отчёт с кириллицей — Фаза 2.5, через lopdf).
    let mut text = format!(
        "ОТЧЁТ О ПРОВЕРКЕ ПОДПИСИ\nФайл: {}\nПроверено: {} (UTC)\nИТОГ: {}\n\n",
        pdf_path.display(),
        chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
        if res.ok { "ПОДПИСЬ ВЕРНА" } else { "ПРОВЕРКА НЕ ПРОЙДЕНА" }
    );
    for s in &res.signatures {
        text.push_str(&format!(
            "Подпись #{}: {} | целостность={} | верна={} | доверие={} | отозван={}\nОтпечаток: {}\n\n",
            s.n, s.signer, s.intact, s.valid, s.matched_by.as_deref().unwrap_or("нет"), s.revoked,
            esign_core::config::fp_grouped(&s.fingerprint)
        ));
    }
    let _ = std::fs::write(report_path, text);
}

fn cmd_verify_file(cfg: &Config, input: &Path, sig: &Path) -> Result<u8, u8> {
    match esign_core::cms::verify_detached(cfg, input, sig) {
        Ok(r) if r.ok => {
            println!("OK: подпись верна, файл не изменялся — {}", r.trusted_label.as_deref().unwrap_or("подписант НЕ из вашего хранилища"));
            if r.trusted_label.is_none() {
                println!("Отпечаток подписанта: {}", esign_core::config::fp_grouped(&r.signer_fingerprint));
                return Err(2);
            }
            Ok(0)
        }
        Ok(_) => {
            println!("ПРОВЕРКА НЕ ПРОЙДЕНА: подпись не соответствует файлу.");
            Err(2)
        }
        Err(e) => {
            println!("ПРОВЕРКА НЕ ПРОЙДЕНА: {e}");
            Err(2)
        }
    }
}

fn cmd_journal(csv: Option<&Path>) -> Result<u8, u8> {
    let audit = esign_core::audit::Audit::open().map_err(|e| {
        eprintln!("ОШИБКА журнала: {e}");
        1u8
    })?;
    let (intact, count) = audit.verify_chain().map_err(|_| 1u8)?;
    println!("Цепочка журнала: {} (записей: {count})", if intact { "ЦЕЛОСТНА" } else { "НАРУШЕНА!" });
    for row in audit.rows(300).map_err(|_| 1u8)? {
        println!("#{} {} {} {} {} {}", row.id, row.ts, row.action, row.actor, row.input_path, row.result);
    }
    if let Some(path) = csv {
        audit.export_csv(path).map_err(|_| 1u8)?;
        println!("CSV сохранён: {}", path.display());
    }
    Ok(0)
}

fn cmd_cert_info(cfg: &Config) -> Result<u8, u8> {
    match esign_core::trust::own_cert_info(cfg) {
        Some(info) => {
            println!("Владелец     : {}", info.common_name);
            println!("Организация  : {}", info.organization);
            println!("Серийный номер: {}", info.serial_hex);
            println!("Действителен : {} — {}", info.not_before, info.not_after);
            println!("Отпечаток SHA-256:\n  {}", info.fingerprint_grouped);
            match info.days_left {
                Some(d) if d <= 30 => println!("⚠ Сертификат истекает через {d} дн.!"),
                Some(d) => println!("Сертификат действует ещё {d} дн."),
                None => println!("Срок действия неизвестен"),
            }
            Ok(0)
        }
        None => {
            println!("Сертификат не создан — выполните: esign generate");
            Err(1)
        }
    }
}
