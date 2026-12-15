//! Проверка обновлений через GitHub Releases API.
//!
//! Без аутентификации (репозиторий публичный). Никакие данные о
//! пользователе не отправляются — только стандартный HTTP-запрос с
//! User-Agent приложения.

use std::time::Duration;

pub const LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/M1stret/OpenESign/releases/latest";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Результат проверки обновления.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UpdateInfo {
    /// Текущая версия приложения.
    pub current: String,
    /// Последняя версия из GitHub Releases (без ведущего «v»).
    pub latest: String,
    /// true, если `latest` строго новее `current`.
    pub update_available: bool,
    /// Ссылка на страницу релиза.
    pub url: String,
    /// Краткое описание релиза (как записано в GitHub).
    pub notes: String,
}

/// Сравнить две версии «major.minor.patch» (допускается ведущая «v» и
/// суффиксы вроде «-rc1», которые отбрасываются).
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn parse(v: &str) -> (u64, u64, u64) {
        let v = v.trim().trim_start_matches(['v', 'V']);
        let v = v.split(['-', '+']).next().unwrap_or(v);
        let mut it = v.split('.');
        let mut next = || it.next().and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
        (next(), next(), next())
    }
    parse(a).cmp(&parse(b))
}

/// Запросить последний релиз. Блокирующий вызов с таймаутом 10 с.
pub fn check_for_update() -> crate::Result<UpdateInfo> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(REQUEST_TIMEOUT))
        .timeout_connect(Some(Duration::from_secs(5)))
        .http_status_as_error(true)
        .build()
        .new_agent();
    let resp = agent
        .get(LATEST_RELEASE_URL)
        .header("User-Agent", concat!("esign/", env!("CARGO_PKG_VERSION")))
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| crate::CoreError::Config(format!("проверка обновления не удалась: {e}")))?;
    let body = resp
        .into_body()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| crate::CoreError::Config(format!("ответ GitHub не прочитан: {e}")))?;
    let json: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| crate::CoreError::Config(format!("ответ GitHub не разобран: {e}")))?;
    let tag = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| crate::CoreError::Config("в ответе GitHub нет tag_name".to_string()))?;
    let latest = tag.trim_start_matches(['v', 'V']).to_string();
    let url = json
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("https://github.com/M1stret/OpenESign/releases")
        .to_string();
    let notes = json
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let update_available = version_cmp(&latest, &current) == std::cmp::Ordering::Greater;
    Ok(UpdateInfo {
        current,
        latest,
        update_available,
        url,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::version_cmp;
    use std::cmp::Ordering;

    #[test]
    fn semver_ordering() {
        assert_eq!(version_cmp("0.3.0", "0.2.0"), Ordering::Greater);
        assert_eq!(version_cmp("v0.2.0", "0.2.0"), Ordering::Equal);
        assert_eq!(version_cmp("1.0.0", "0.9.9"), Ordering::Greater);
        assert_eq!(version_cmp("0.2.1", "0.2.0"), Ordering::Greater);
        assert_eq!(version_cmp("0.2.0", "0.3.0"), Ordering::Less);
        assert_eq!(version_cmp("0.10.0", "0.9.0"), Ordering::Greater);
        assert_eq!(version_cmp("0.3.0-rc1", "0.3.0"), Ordering::Equal);
    }
}
