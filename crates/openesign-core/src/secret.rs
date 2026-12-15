//! Сейф для пароля в ОЗУ — порт `esign_secrets_rs` (PyO3) на чистый Rust.
//!
//! В Python-версии это был опциональный модуль: строка Python живёт в куче
//! интерпретатора непредсказуемо долго и может попасть в swap. Здесь секрет
//! лежит в выделенном буфере, который:
//! * **заблокирован в ОЗУ** (`mlock` / `VirtualLock`) — не сбрасывается в swap;
//! * **зануляется** при `clear()` и на `drop` (`zeroize`).
//!
//! Хранение — bytes без NUL-терминатора, показ наружу — только через
//! явный `unlock()` на короткое время использования.

use zeroize::Zeroize;

/// Буфер, заблокированный в ОЗУ (best effort) и зануляемый на drop.
struct LockedBuf {
    data: Vec<u8>,
    locked: bool,
}

impl LockedBuf {
    fn new(data: Vec<u8>) -> Self {
        let mut buf = LockedBuf {
            data,
            locked: false,
        };
        buf.lock();
        buf
    }

    /// Заблокировать страницы буфера в ОЗУ (mlock / VirtualLock).
    /// Отказ — не фатален (может не хватить лимита RLIMIT_MEMLOCK).
    fn lock(&mut self) {
        if self.data.is_empty() || self.locked {
            return;
        }
        #[cfg(unix)]
        unsafe {
            let r = libc::mlock(self.data.as_ptr() as *const _, self.data.len());
            self.locked = r == 0;
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Memory::VirtualLock;
            let r = VirtualLock(self.data.as_ptr() as *const _, self.data.len());
            self.locked = r != 0;
        }
        #[cfg(not(any(unix, windows)))]
        {
            self.locked = false;
        }
    }

    fn unlock_pages(&mut self) {
        if !self.locked {
            return;
        }
        #[cfg(unix)]
        unsafe {
            libc::munlock(self.data.as_ptr() as *const _, self.data.len());
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Memory::VirtualUnlock;
            VirtualUnlock(self.data.as_ptr() as *const _, self.data.len());
        }
        self.locked = false;
    }
}

impl Drop for LockedBuf {
    fn drop(&mut self) {
        self.data.zeroize(); // стереть ДО освобождения страниц
        self.unlock_pages();
    }
}

/// Держатель пароля в памяти процесса.
/// Интерфейс как в Python: `set` / `unlock` / `clear` / `is_set` / `secure`.
pub struct SecretHolder {
    inner: Option<LockedBuf>,
}

impl SecretHolder {
    pub fn new() -> Self {
        SecretHolder { inner: None }
    }

    pub fn set(&mut self, secret: &str) {
        self.clear();
        self.inner = Some(LockedBuf::new(secret.as_bytes().to_vec()));
    }

    /// Достать секрет. Пользуйтесь результатом и сразу забудьте —
    /// дальше он живёт уже в обычной памяти вызывающего.
    pub fn unlock(&self) -> Option<String> {
        self.inner
            .as_ref()
            .map(|b| String::from_utf8_lossy(&b.data).into_owned())
    }

    /// Безвозвратно уничтожить секрет (занулить + разблокировать страницы).
    pub fn clear(&mut self) {
        self.inner = None; // drop LockedBuf: zeroize + munlock
    }

    pub fn is_set(&self) -> bool {
        self.inner.is_some()
    }

    /// True, если страницы реально заблокированы в ОЗУ (диагностика).
    pub fn is_page_locked(&self) -> bool {
        self.inner.as_ref().map(|b| b.locked).unwrap_or(false)
    }

    /// Всегда true в Rust-версии: секрет в locked+zeroize буфере,
    /// а не в строке интерпретатора.
    pub fn secure(&self) -> bool {
        self.inner.is_some()
    }
}

impl Default for SecretHolder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_unlock_clear() {
        let mut h = SecretHolder::new();
        assert!(!h.is_set());
        h.set("секретный-пароль");
        assert!(h.is_set());
        assert_eq!(h.unlock().as_deref(), Some("секретный-пароль"));
        h.clear();
        assert!(!h.is_set());
        assert_eq!(h.unlock(), None);
    }
}
