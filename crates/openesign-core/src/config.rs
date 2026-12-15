//! Конфигурация — порт `esign_common.load_config/save_config`.
//! Формат `config.json` не меняется: Python- и Rust-версии читают один файл.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{CoreError, Result};

/// Предпочтения подписи ключом на токене (PKCS#11).
/// PIN здесь не хранится — он вводится при каждом подписании и живёт только в памяти.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct TokenPrefs {
    /// Если включено, кнопка «Подписать» использует ключ на токене, а не cert.pfx.
    pub enabled: bool,
    /// Путь к модулю PKCS#11 (`C:\\Windows\\System32\\eTPKCS11.dll`, `/usr/lib/softhsm/libsofthsm2.so`, …).
    pub module: String,
    /// `CKA_LABEL` закрытого ключа на токене.
    pub key_label: String,
    /// Числовой ID слота строкой; пусто — первый слот со вставленным токеном.
    pub slot: String,
    /// Необязательный файл сертификата (PEM/DER), если сертификат не читается с токена.
    pub cert_path: String,
}

/// Настройки подписи. Поля 1-в-1 как в Python `config.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub common_name: String,
    #[serde(default)]
    pub title: String,
    pub organization: String,
    #[serde(default)]
    pub unit: String,
    #[serde(default = "default_country")]
    pub country: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_key_size")]
    pub key_size: u32,
    #[serde(default = "default_valid_days")]
    pub valid_days: u32,
    #[serde(default = "default_output_dir")]
    pub output_dir: String,
    #[serde(default)]
    pub tsa_url: String,
    #[serde(default)]
    pub verify_url: String,
    #[serde(default = "default_true")]
    pub embed_validation_info: bool,
    #[serde(default)]
    pub pades_lta: bool,
    #[serde(default)]
    pub invisible_signature: bool,
    #[serde(default)]
    pub docmdp_no_changes: bool,
    #[serde(default)]
    pub allow_active_content: bool,
    #[serde(default)]
    pub font_path: String,
    #[serde(default = "default_stamp_box", deserialize_with = "de_stamp_box")]
    pub stamp_box: [i64; 4],
    #[serde(default = "default_stamp_header")]
    pub stamp_header: String,
    #[serde(default = "default_stamp_color")]
    pub stamp_color: String,
    #[serde(default = "default_stamp_font_size")]
    pub stamp_font_size: u32,
    #[serde(default = "default_stamp_leading")]
    pub stamp_leading: u32,
    // --- Новые возможности штампа (Rust-версия). В Python-версии эти ключи
    //     игнорируются, поэтому config.json остаётся общим. ---
    /// Дополнительный текст в штампе (1–3 строки через \n).
    #[serde(default)]
    pub stamp_extra: String,
    /// Логотип PNG: рисуется одним цветом — цветом текста штампа.
    #[serde(default)]
    pub stamp_logo_path: String,
    /// Высота логотипа в пунктах.
    #[serde(default = "default_stamp_logo_height")]
    pub stamp_logo_height: u32,
    /// Страница штампа: 0 — первая, -1 — последняя, N — страница N.
    #[serde(default)]
    pub stamp_page: i32,
    /// Увеличивать высоту штампа, если текст не помещается.
    #[serde(default = "default_true")]
    pub stamp_auto_height: bool,
    /// Какие строки выводить (по умолчанию — как в Python-версии).
    #[serde(default = "default_true")]
    pub stamp_show_header: bool,
    #[serde(default = "default_true")]
    pub stamp_show_date: bool,
    #[serde(default = "default_true")]
    pub stamp_show_fingerprint: bool,
    #[serde(default = "default_true")]
    pub stamp_show_selfsigned: bool,
    #[serde(default)]
    pub stamp_show_title: bool,
    #[serde(default)]
    pub stamp_show_organization: bool,
    #[serde(default)]
    pub stamp_show_unit: bool,
    #[serde(default)]
    pub stamp_show_email: bool,
    #[serde(default)]
    pub stamp_show_city: bool,
    #[serde(default)]
    pub stamp_show_validity: bool,
    #[serde(default)]
    pub stamp_show_serial: bool,
    /// Ключ на токене (PKCS#11). Python-версия этот ключ игнорирует.
    #[serde(default)]
    pub token: TokenPrefs,
}

fn default_country() -> String {
    "RU".to_string()
}
fn default_key_size() -> u32 {
    3072
}
fn default_valid_days() -> u32 {
    730
}
fn default_output_dir() -> String {
    "cert".to_string()
}
fn default_true() -> bool {
    true
}
/// Мягкая десериализация `stamp_box`: принимает целые и дробные числа
/// (`28` или `28.7`) и округляет до целых — иначе serde падает
/// «invalid type: floating point, expected i64» и настройки не сохраняются.
fn de_stamp_box<'de, D>(deserializer: D) -> std::result::Result<[i64; 4], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Vec::<f64>::deserialize(deserializer)?;
    if v.len() != 4 || v.iter().any(|x| !x.is_finite()) {
        return Err(serde::de::Error::custom(
            "stamp_box: ожидается массив из 4 конечных чисел",
        ));
    }
    Ok([
        v[0].round() as i64,
        v[1].round() as i64,
        v[2].round() as i64,
        v[3].round() as i64,
    ])
}

fn default_stamp_box() -> [i64; 4] {
    [40, 56, 244, 140]
}
fn default_stamp_header() -> String {
    "Документ подписан электронной подписью".to_string()
}
fn default_stamp_color() -> String {
    "#21305F".to_string()
}
fn default_stamp_font_size() -> u32 {
    8
}
fn default_stamp_leading() -> u32 {
    10
}
fn default_stamp_logo_height() -> u32 {
    32
}

impl Default for Config {
    fn default() -> Self {
        Self {
            common_name: String::new(),
            title: String::new(),
            organization: String::new(),
            unit: String::new(),
            country: default_country(),
            region: String::new(),
            city: String::new(),
            email: String::new(),
            key_size: default_key_size(),
            valid_days: default_valid_days(),
            output_dir: default_output_dir(),
            tsa_url: String::new(),
            verify_url: String::new(),
            embed_validation_info: true,
            pades_lta: false,
            invisible_signature: false,
            docmdp_no_changes: false,
            allow_active_content: false,
            font_path: String::new(),
            stamp_box: default_stamp_box(),
            stamp_header: default_stamp_header(),
            stamp_color: default_stamp_color(),
            stamp_font_size: default_stamp_font_size(),
            stamp_leading: default_stamp_leading(),
            stamp_extra: String::new(),
            stamp_logo_path: String::new(),
            stamp_logo_height: default_stamp_logo_height(),
            stamp_page: 0,
            stamp_auto_height: true,
            stamp_show_header: true,
            stamp_show_date: true,
            stamp_show_fingerprint: true,
            stamp_show_selfsigned: true,
            stamp_show_title: false,
            stamp_show_organization: false,
            stamp_show_unit: false,
            stamp_show_email: false,
            stamp_show_city: false,
            stamp_show_validity: false,
            stamp_show_serial: false,
            token: TokenPrefs::default(),
        }
    }
}

impl Config {
    /// Каталог данных (ключ, конфиг, журнал).
    /// Windows: `%APPDATA%\ESign`, Linux/macOS: `~/.esign`.
    /// Совпадает с Python-версией (`_resolve_data_dir`).
    pub fn data_dir() -> PathBuf {
        data_dir()
    }

    pub fn config_path() -> PathBuf {
        Self::data_dir().join("config.json")
    }

    pub fn cert_dir(&self) -> PathBuf {
        Self::data_dir().join(&self.output_dir)
    }

    pub fn cert_path(&self) -> PathBuf {
        self.cert_dir().join("cert.pem")
    }

    pub fn pfx_path(&self) -> PathBuf {
        self.cert_dir().join("cert.pfx")
    }

    pub fn audit_path() -> PathBuf {
        Self::data_dir().join("audit.db")
    }

    pub fn revoked_path() -> PathBuf {
        Self::data_dir().join("revoked_fingerprints.txt")
    }

    pub fn trust_dir() -> PathBuf {
        Self::data_dir().join("trust")
    }

    pub fn load() -> Result<Self> {
        let path = Self::config_path();
        if !path.exists() {
            ensure_data_dir()?;
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)?;
        serde_json::from_str(&text).map_err(|e| CoreError::Config(format!("{path:?}: {e}")))
    }

    pub fn save(&self) -> Result<()> {
        ensure_data_dir()?;
        let text =
            serde_json::to_string_pretty(self).map_err(|e| CoreError::Config(e.to_string()))?;
        std::fs::write(Self::config_path(), text + "\n")?;
        Ok(())
    }
}

/// Портативная сборка: если рядом с исполняемым файлом лежит маркер
/// `portable.txt` — данные хранятся в подпапке `data` рядом с программой
/// (флешка/папка без установки). `OPENESIGN_DATA_DIR` всегда в приоритете.
#[doc(hidden)]
pub fn portable_data_dir_from(exe: &std::path::Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    if dir.join("portable.txt").is_file() {
        Some(dir.join("data"))
    } else {
        None
    }
}

/// Переменная окружения (новое имя, затем старое `ESIGN_*`).
///
/// Проект переименован в OpenESign; старые переменные продолжают работать,
/// чтобы скрипты и CI прежних версий не ломались.
pub fn env_compat(new: &str, old: &str) -> Option<std::ffi::OsString> {
    match std::env::var_os(new) {
        Some(v) if !v.is_empty() => Some(v),
        _ => std::env::var_os(old).filter(|v| !v.is_empty()),
    }
}

/// Каталог данных профиля пользователя.
///
/// Приоритет: `OPENESIGN_DATA_DIR` (или старый `ESIGN_DATA_DIR`) → `portable.txt`
/// рядом с exe → новый дефолт (`%APPDATA%\OpenESign`, `~/.openesign`) → старый
/// дефолт (`%APPDATA%\ESign`, `~/.esign`), если он существует.
///
/// Старые каталоги читаются намеренно: у пользователей прежних версий там ключ,
/// сертификат и журнал, и переименование не должно выглядеть как «всё пропало».
pub fn data_dir() -> PathBuf {
    if let Some(d) = env_compat("OPENESIGN_DATA_DIR", "ESIGN_DATA_DIR") {
        return PathBuf::from(d);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = portable_data_dir_from(&exe) {
            return p;
        }
    }
    let (new_dir, legacy_dir) = platform_dirs();
    if !new_dir.exists() && legacy_dir.exists() {
        return legacy_dir;
    }
    new_dir
}

/// Платформенные каталоги: новый и прежний (для чтения старых установок).
fn platform_dirs() -> (PathBuf, PathBuf) {
    if cfg!(target_os = "windows") {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let base = PathBuf::from(appdata);
            return (base.join("OpenESign"), base.join("ESign"));
        }
    }
    match dirs::home_dir() {
        Some(home) if cfg!(target_os = "windows") => (
            home.join("AppData").join("Roaming").join("OpenESign"),
            home.join("AppData").join("Roaming").join("ESign"),
        ),
        Some(home) => (home.join(".openesign"), home.join(".esign")),
        None => (PathBuf::from(".openesign"), PathBuf::from(".esign")),
    }
}

/// Создаёт каталог данных и папку `trust/` (как `ensure_data_dir`).
pub fn ensure_data_dir() -> Result<PathBuf> {
    let dir = data_dir();
    std::fs::create_dir_all(&dir)?;
    std::fs::create_dir_all(dir.join("trust"))?;
    Ok(dir)
}

/// Безопасная запись файла с правами 600 (POSIX).
pub fn secure_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// SHA-256 файла в верхнем регистре (как `common.sha256_file`).
pub fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let data = std::fs::read(path)?;
    Ok(hex::encode(Sha256::digest(&data)).to_uppercase())
}

/// SHA-256 байтов в верхнем регистре.
pub fn sha256_bytes(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data)).to_uppercase()
}

/// Группировка отпечатка по 4 символа (как `common.fp_grouped`).
pub fn fp_grouped(fp_hex: &str) -> String {
    fp_hex
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_box_floats_are_rounded_instead_of_failing() {
        // Регрессия: GUI отправлял дробные pt (28.7) → «invalid type: floating point '28.7', expected i64»,
        // настройки (включая логотип и позицию штампа) не сохранялись вовсе.
        let cfg: Config = serde_json::from_str(
            r#"{"common_name":"T","organization":"O","stamp_box":[40.4, 56.6, 244.0, 140.2]}"#,
        )
        .unwrap();
        assert_eq!(cfg.stamp_box, [40, 57, 244, 140]);
        let cfg: Config = serde_json::from_str(
            r#"{"common_name":"T","organization":"O","stamp_box":[40, 56, 244, 140]}"#,
        )
        .unwrap();
        assert_eq!(cfg.stamp_box, [40, 56, 244, 140]);
        assert!(serde_json::from_str::<Config>(
            r#"{"common_name":"T","organization":"O","stamp_box":[1, 2, 3]}"#
        )
        .is_err());
    }

    #[test]
    fn portable_marker_redirects_data_dir() {
        let base = std::env::temp_dir().join(format!("esign-portable-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let exe = base.join("ESign.exe");
        std::fs::write(&exe, b"fake exe").unwrap();

        // без маркера — None; с маркером — <exe-dir>/data
        assert_eq!(portable_data_dir_from(&exe), None);
        std::fs::write(base.join("portable.txt"), "портативный режим").unwrap();
        assert_eq!(portable_data_dir_from(&exe), Some(base.join("data")));

        let _ = std::fs::remove_dir_all(&base);
    }
}
