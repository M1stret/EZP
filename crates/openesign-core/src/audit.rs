//! Журнал с хэш-цепочкой — порт `Audit` из `esign_common.py`.
//!
//! Каждая запись: `row_hash = SHA-256(prev_hash + "|" + поля)`.
//! Подчистить или подменить середину истории невозможно незаметно:
//! `verify_chain()` это обнаруживает. Единственное исключение —
//! явная очистка по запросу пользователя (`clear()`, кнопка в GUI):
//! журнал удаляется целиком, цепочка начинается заново.
//! Схема SQLite и формула хэша — те же, что в Python: старые `audit.db`
//! читаются и проверяются.

use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::{params, Connection};

use crate::config::{self, Config};
use crate::{CoreError, Result};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditRow {
    pub id: i64,
    pub ts: String,
    pub action: String,
    pub actor: String,
    pub input_path: String,
    pub output_path: String,
    pub sig_sha256: String,
    pub result: String,
    pub extra: String,
}

pub struct Audit {
    db_path: PathBuf,
}

impl Audit {
    pub fn open() -> Result<Self> {
        Self::open_at(&Config::audit_path())
    }

    pub fn open_at(db_path: &Path) -> Result<Self> {
        config::ensure_data_dir()?;
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let audit = Audit {
            db_path: db_path.to_path_buf(),
        };
        audit.init()?;
        Ok(audit)
    }

    fn connect(&self) -> Result<Connection> {
        Connection::open(&self.db_path)
            .map_err(|e| CoreError::Audit(format!("{}: {e}", self.db_path.display())))
    }

    fn init(&self) -> Result<()> {
        let con = self.connect()?;
        con.execute_batch(
            "CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT, host TEXT,
                input_path TEXT, input_sha256 TEXT,
                output_path TEXT, sig_sha256 TEXT,
                cert_fingerprint TEXT,
                result TEXT, extra TEXT,
                prev_hash TEXT, row_hash TEXT
            )",
        )
        .map_err(|e| CoreError::Audit(e.to_string()))?;

        // Миграция старых БД без хэш-цепочки (как в Python `_backfill`).
        let has_prev: bool = con
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('events') WHERE name='prev_hash'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .unwrap_or(false);
        if !has_prev {
            con.execute_batch(
                "ALTER TABLE events ADD COLUMN prev_hash TEXT;
                 ALTER TABLE events ADD COLUMN row_hash TEXT",
            )
            .map_err(|e| CoreError::Audit(e.to_string()))?;
            self.backfill(&con)?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.db_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn backfill(&self, con: &Connection) -> Result<()> {
        let mut stmt = con
            .prepare(
                "SELECT id,ts,action,actor,host,input_path,input_sha256,output_path,
                        sig_sha256,cert_fingerprint,result,extra FROM events ORDER BY id",
            )
            .map_err(|e| CoreError::Audit(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                ))
            })
            .map_err(|e| CoreError::Audit(e.to_string()))?;
        let mut prev = GENESIS.to_string();
        for row in rows {
            let (
                id,
                ts,
                action,
                actor,
                host,
                input_path,
                input_sha,
                output_path,
                sig_sha,
                fp,
                result,
                extra,
            ) = row.map_err(|e| CoreError::Audit(e.to_string()))?;
            let fields = [
                ts.as_str(),
                action.as_str(),
                actor.as_deref().unwrap_or(""),
                host.as_deref().unwrap_or(""),
                input_path.as_deref().unwrap_or(""),
                input_sha.as_deref().unwrap_or(""),
                output_path.as_deref().unwrap_or(""),
                sig_sha.as_deref().unwrap_or(""),
                fp.as_deref().unwrap_or(""),
                result.as_deref().unwrap_or(""),
                extra.as_deref().unwrap_or(""),
            ];
            let rh = hash_row(&prev, &fields);
            con.execute(
                "UPDATE events SET prev_hash=?1, row_hash=?2 WHERE id=?3",
                params![prev, rh, id],
            )
            .map_err(|e| CoreError::Audit(e.to_string()))?;
            prev = rh;
        }
        Ok(())
    }

    /// Записать событие. Пароль сюда НИКОГДА не попадает.
    ///
    /// Аргументов много осознанно: журнал пишет полный контекст события
    /// (кто, что, чем, над чем, из какого процесса), и сворачивать их в
    /// структуру пришлось бы в каждом из десятков мест вызова.
    #[allow(clippy::too_many_arguments)]
    pub fn log(
        &self,
        action: &str,
        input_path: &str,
        output_path: &str,
        sig_sha256: &str,
        result: &str,
        extra: &str,
        cfg: Option<&Config>,
    ) -> Result<()> {
        let actor = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "?".to_string());
        let host = hostname::get()
            .map(|h| h.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "?".to_string());

        let in_hash = if !input_path.is_empty() {
            let p = Path::new(input_path);
            if p.is_file() {
                config::sha256_file(p).unwrap_or_default()
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let fp = cfg
            .and_then(|c| crate::trust::own_fingerprint(c).ok())
            .unwrap_or_default();

        let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let fields = [
            ts.as_str(),
            action,
            actor.as_str(),
            host.as_str(),
            input_path,
            in_hash.as_str(),
            output_path,
            sig_sha256,
            fp.as_str(),
            result,
            extra,
        ];

        let con = self.connect()?;
        let prev: Option<String> = con
            .query_row(
                "SELECT row_hash FROM events ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .ok()
            .flatten()
            .filter(|s: &String| !s.is_empty());
        let prev = prev.unwrap_or_else(|| GENESIS.to_string());
        let rh = hash_row(&prev, &fields);

        con.execute(
            "INSERT INTO events(ts,action,actor,host,input_path,input_sha256,
                                output_path,sig_sha256,cert_fingerprint,result,extra,prev_hash,row_hash)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
                fields[6], fields[7], fields[8], fields[9], fields[10], prev, rh
            ],
        )
        .map_err(|e| CoreError::Audit(e.to_string()))?;
        Ok(())
    }

    /// (целостна, число_записей). False при первой битой записи.
    pub fn verify_chain(&self) -> Result<(bool, usize)> {
        let con = self.connect()?;
        let mut stmt = con
            .prepare(
                "SELECT ts,action,actor,host,input_path,input_sha256,output_path,
                        sig_sha256,cert_fingerprint,result,extra,prev_hash,row_hash
                 FROM events ORDER BY id",
            )
            .map_err(|e| CoreError::Audit(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<String>>(12)?,
                ))
            })
            .map_err(|e| CoreError::Audit(e.to_string()))?;

        let mut prev = GENESIS.to_string();
        let mut count = 0usize;
        for row in rows {
            let (
                ts,
                action,
                actor,
                host,
                input_path,
                input_sha,
                output_path,
                sig_sha,
                fp,
                result,
                extra,
                prev_h,
                row_h,
            ) = row.map_err(|e| CoreError::Audit(e.to_string()))?;
            count += 1;
            let fields = [
                ts.as_str(),
                action.as_str(),
                actor.as_deref().unwrap_or(""),
                host.as_deref().unwrap_or(""),
                input_path.as_deref().unwrap_or(""),
                input_sha.as_deref().unwrap_or(""),
                output_path.as_deref().unwrap_or(""),
                sig_sha.as_deref().unwrap_or(""),
                fp.as_deref().unwrap_or(""),
                result.as_deref().unwrap_or(""),
                extra.as_deref().unwrap_or(""),
            ];
            // [CT] Сравнение без раннего выхода: обычное `!=` выходит на первом
            // несовпавшем байте, и по времени ответа можно было бы подбирать
            // хэш цепочки по префиксу. См. `ct` и SECURITY.md §4.2.
            let prev_ok = crate::ct::eq_str(prev_h.as_deref().unwrap_or(""), &prev);
            let row_ok =
                crate::ct::eq_str(&hash_row(&prev, &fields), row_h.as_deref().unwrap_or(""));
            if !(prev_ok && row_ok) {
                return Ok((false, count));
            }
            prev = row_h.unwrap_or_default();
        }
        Ok((true, count))
    }

    pub fn rows(&self, limit: i64) -> Result<Vec<AuditRow>> {
        let con = self.connect()?;
        let mut stmt = con
            .prepare(
                "SELECT id, ts, action, actor, input_path, output_path, sig_sha256, result, extra
                 FROM events ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| CoreError::Audit(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(AuditRow {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    action: r.get(2)?,
                    actor: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    input_path: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    output_path: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    sig_sha256: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    result: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    extra: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                })
            })
            .map_err(|e| CoreError::Audit(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Audit(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn export_csv(&self, path: &Path) -> Result<()> {
        let con = self.connect()?;
        let mut stmt = con
            .prepare(
                "SELECT id,ts,action,actor,host,input_path,input_sha256,output_path,
                        sig_sha256,cert_fingerprint,result,extra,row_hash FROM events ORDER BY id",
            )
            .map_err(|e| CoreError::Audit(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<String>>(12)?,
                ))
            })
            .map_err(|e| CoreError::Audit(e.to_string()))?;

        let mut csv = String::from(
            "id;ts_utc;action;actor;host;input;input_sha256;output;sig_sha256;cert_fp;result;extra;row_hash\n",
        );
        for row in rows {
            let (
                id,
                ts,
                action,
                actor,
                host,
                input_path,
                input_sha,
                output_path,
                sig_sha,
                fp,
                result,
                extra,
                row_hash,
            ) = row.map_err(|e| CoreError::Audit(e.to_string()))?;
            let esc = |s: &Option<String>| s.clone().unwrap_or_default().replace(';', ",");
            csv.push_str(&format!(
                "{};{};{};{};{};{};{};{};{};{};{};{};{}\n",
                id,
                ts,
                action,
                esc(&actor),
                esc(&host),
                esc(&input_path),
                esc(&input_sha),
                esc(&output_path),
                esc(&sig_sha),
                esc(&fp),
                esc(&result),
                esc(&extra),
                esc(&row_hash),
            ));
        }
        std::fs::write(path, "\u{feff}".to_string() + &csv)?;
        Ok(())
    }

    /// Удалить все записи журнала (по явному запросу пользователя).
    /// Возвращает число удалённых строк. Хэш-цепочка начинается заново.
    pub fn clear(&self) -> Result<u64> {
        let con = self.connect()?;
        let n = con
            .execute("DELETE FROM events", [])
            .map_err(|e| CoreError::Audit(e.to_string()))?;
        let _ = con.execute_batch("VACUUM");
        Ok(n as u64)
    }
}

/// Та же формула, что в Python: `SHA-256(prev + "|" + "|".join(fields))`.
fn hash_row(prev_hash: &str, fields: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let payload = format!("{}|{}", prev_hash, fields.join("|"));
    hex::encode(Sha256::digest(payload.as_bytes())).to_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_wipes_rows_and_chain() {
        let dir =
            std::env::temp_dir().join(format!("openesign_audit_clear_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("OPENESIGN_DATA_DIR", &dir);
        let db = dir.join("audit.db");
        let audit = Audit::open_at(&db).unwrap();
        audit.log("test", "", "", "", "ok", "", None).unwrap();
        audit.log("test2", "", "", "", "ok", "", None).unwrap();
        let (intact, count) = audit.verify_chain().unwrap();
        assert!(intact && count == 2);
        let removed = audit.clear().unwrap();
        assert_eq!(removed, 2);
        let (intact, count) = audit.verify_chain().unwrap();
        assert!(intact && count == 0);
        let rows = audit.rows(10).unwrap();
        assert!(rows.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
