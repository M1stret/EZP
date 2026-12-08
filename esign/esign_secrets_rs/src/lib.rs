//! esign_secrets — «сейф» для секретов в памяти.
//!
//! Зачем: строка Python (`str`) после использования живёт в куче CPython
//! непредсказуемо долго (интернирование, копии сборщика мусора) и может
//! попасть в swap/pagefile. Здесь секрет лежит в выделенном буфере,
//! который по возможности ЗАБЛОКИРОВАН в ОЗУ (mlock/VirtualLock — не
//! сбрасывается в файл подкачки) и ЗАНУЛЯЕТСЯ при уничтожении.
//!
//! Хранение — bytes без NUL-терминатора, показ наружу — только через
//! явный unlock() на короткое время использования.

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use zeroize::Zeroize;

/// Буфер, заблокированный в ОЗУ (best effort) и зануляемый на drop.
struct LockedBuf {
    data: Vec<u8>,
    locked: bool,
}

impl LockedBuf {
    fn new(data: Vec<u8>) -> Self {
        let mut buf = LockedBuf { data, locked: false };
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
            windows_sys::Win32::System::Memory::VirtualUnlock(
                self.data.as_ptr() as *const _, self.data.len());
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

/// Python-объект «сейф»: хранит секрет, отдаёт по требованию.
#[pyclass]
struct SecureBlob {
    inner: Option<LockedBuf>, // None = уже уничтожен вызовом wipe()
}

#[pymethods]
impl SecureBlob {
    #[new]
    fn new(data: &[u8]) -> Self {
        SecureBlob { inner: Some(LockedBuf::new(data.to_vec())) }
    }

    /// Достать секрет (bytes). Пользуйтесь result и сразу забудьте —
    /// дальше он живёт уже в куче Python.
    fn unlock(&self, py: Python<'_>) -> PyResult<Py<pyo3::types::PyBytes>> {
        match &self.inner {
            Some(buf) => Ok(pyo3::types::PyBytes::new(py, &buf.data).into()),
            None => Err(PyRuntimeError::new_err("секрет уже уничтожен (wipe)")),
        }
    }

    /// Безвозвратно уничтожить секрет (занулить + разблокировать страницы).
    fn wipe(&mut self) {
        self.inner = None; // drop LockedBuf: zeroize + munlock
    }

    /// Удалось ли заблокировать страницы в ОЗУ (диагностика).
    fn is_page_locked(&self) -> bool {
        self.inner.as_ref().map(|b| b.locked).unwrap_or(false)
    }

    fn is_wiped(&self) -> bool {
        self.inner.is_none()
    }

    fn __len__(&self) -> usize {
        self.inner.as_ref().map(|b| b.data.len()).unwrap_or(0)
    }
}

/// Функциональный API: зашифровать-через-ОС (Windows DPAPI) при возможности.
/// На не-Windows платформах — заглушка: возвращает вход как есть с флагом
/// protected=False (честно сообщаем вызывающему).
#[pyfunction]
fn os_protect(data: &[u8]) -> PyResult<(Vec<u8>, bool)> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CRYPT_INTEGER_BLOB,
        };
        unsafe {
            let input = CRYPT_INTEGER_BLOB {
                cbData: data.len() as u32,
                pbData: data.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            let ok = CryptProtectData(&input, std::ptr::null(), std::ptr::null(),
                                      std::ptr::null_mut(), std::ptr::null_mut(), 0, &mut output);
            if ok != 0 {
                let blob = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
                windows_sys::Win32::System::Memory::LocalFree(output.pbData as *mut _);
                return Ok((blob, true));
            }
        }
        return Err(PyRuntimeError::new_err("CryptProtectData не сработал"));
    }
    #[cfg(not(windows))]
    {
        Ok((data.to_vec(), false))
    }
}

#[pyfunction]
fn os_unprotect(blob: &[u8]) -> PyResult<(Vec<u8>, bool)> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPT_INTEGER_BLOB,
        };
        unsafe {
            let input = CRYPT_INTEGER_BLOB {
                cbData: blob.len() as u32,
                pbData: blob.as_ptr() as *mut u8,
            };
            let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            let ok = CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(),
                                        std::ptr::null_mut(), std::ptr::null_mut(), 0, &mut output);
            if ok != 0 {
                let plain = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
                windows_sys::Win32::System::Memory::LocalFree(output.pbData as *mut _);
                return Ok((plain, true));
            }
        }
        return Err(PyRuntimeError::new_err("CryptUnprotectData не сработал"));
    }
    #[cfg(not(windows))]
    {
        Ok((blob.to_vec(), false))
    }
}

/// Версия и возможности модуля (для диагностики/самопроверки).
#[pyfunction]
fn capabilities() -> PyResult<Vec<String>> {
    let mut caps = vec!["zeroize".to_string()];
    #[cfg(any(unix, windows))]
    caps.push("page_lock".to_string());
    #[cfg(windows)]
    caps.push("dpapi".to_string());
    Ok(caps)
}

#[pymodule]
fn esign_secrets(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SecureBlob>()?;
    m.add_function(wrap_pyfunction!(os_protect, m)?)?;
    m.add_function(wrap_pyfunction!(os_unprotect, m)?)?;
    m.add_function(wrap_pyfunction!(capabilities, m)?)?;
    Ok(())
}
