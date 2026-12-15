//! Мок-модуль PKCS#11 с ГОСТ-механизмами ТК 26 — **только для тестов**.
//!
//! Зачем он нужен: ГОСТ 2012 на PKCS#11 нельзя проверить ни на SoftHSM (ГОСТ
//! не умеет), ни в песочнице (нет ни Рутокена, ни JaCarta). Мок реализует
//! ровно те функции PKCS#11, которые вызывает `openesign-core::pkcs11`, и
//! отдаёт **настоящую** ГОСТ-подпись настоящим ключом из `openesign-gost`.
//! Поэтому тест проверяет не «вызвалось ли что-то», а весь путь: разбор
//! `C_GetMechanismList` → выбор механизма → `C_Sign` → самопроверка подписи по
//! сертификату → сборку CMS → `verify_detached`.
//!
//! Настройка — переменными окружения (их выставляет тест):
//!
//! | Переменная | Смысл |
//! |---|---|
//! | `MOCK_GOST_KEY_LE` | путь к файлу с 32-байтным LE-скаляром закрытого ключа |
//! | `MOCK_GOST_CERT` | путь к DER-сертификату (публичный ключ должен совпадать) |
//! | `MOCK_GOST_LABEL` | `CKA_LABEL` ключа и сертификата (по умолчанию `gost-test`) |
//! | `MOCK_GOST_MODE` | `combined` (по умолчанию) — с `CKM_GOSTR3410_WITH_GOSTR3411_2012_256`; `raw` — только `CKM_GOSTR3410`; `none` — без ГОСТ-механизмов |
//! | `MOCK_GOST_SWAP_RS` | `1` — вернуть подпись в порядке `r‖s` (эмуляция кривого модуля) |
//!
//! Ничего не пишет на диск, ничего не шифрует: ключ берётся из файла, который
//! создал тест, и живёт только в памяти процесса.

use std::os::raw::c_void;
use std::sync::{Mutex, OnceLock};

use cryptoki_sys::{
    CK_ATTRIBUTE, CK_BBOOL, CK_BYTE, CK_FLAGS, CK_FUNCTION_LIST, CK_MECHANISM, CK_MECHANISM_TYPE,
    CK_OBJECT_HANDLE, CK_RV, CK_SESSION_HANDLE, CK_SLOT_ID, CK_SLOT_INFO, CK_TOKEN_INFO, CK_ULONG,
    CK_USER_TYPE, CK_UTF8CHAR, CK_VERSION,
};
use openesign_gost::{SecretKey, GOST_256_PARAM_SET_A};
use rand::thread_rng;

// --------------------------------------------------------------------------
// Коды возврата и константы PKCS#11 v2.40 (значения — из спецификации)
// --------------------------------------------------------------------------
const CKR_OK: CK_RV = 0x0000_0000;
const CKR_FUNCTION_NOT_SUPPORTED: CK_RV = 0x0000_0054;
const CKR_BUFFER_TOO_SMALL: CK_RV = 0x0000_0150;
const CKR_PIN_INCORRECT: CK_RV = 0x0000_00A0;
const CKR_OBJECT_HANDLE_INVALID: CK_RV = 0x0000_0082;
const CKR_SESSION_HANDLE_INVALID: CK_RV = 0x0000_00B3;
const CKR_MECHANISM_INVALID: CK_RV = 0x0000_0070;
const CKR_OPERATION_NOT_INITIALIZED: CK_RV = 0x0000_0091;
const CKR_ARGUMENTS_BAD: CK_RV = 0x0000_0007;
const CKR_USER_NOT_LOGGED_IN: CK_RV = 0x0000_0101;

/// `CK_UNAVAILABLE_INFORMATION` — «атрибута нет» (все единицы).
const CK_UNAVAILABLE_INFORMATION: CK_ULONG = CK_ULONG::MAX;

const CKA_CLASS: CK_ULONG = 0x0000_0000;
const CKA_LABEL: CK_ULONG = 0x0000_0003;
const CKA_VALUE: CK_ULONG = 0x0000_0011;
const CKA_CERTIFICATE_TYPE: CK_ULONG = 0x0000_0080;
const CKA_KEY_TYPE: CK_ULONG = 0x0000_0100;
const CKA_ID: CK_ULONG = 0x0000_0102;
const CKA_SIGN: CK_ULONG = 0x0000_0108;

const CKO_CERTIFICATE: CK_ULONG = 0x0000_0001;
const CKO_PRIVATE_KEY: CK_ULONG = 0x0000_0003;
const CKC_X_509: CK_ULONG = 0x0000_0000;

const CKU_USER: CK_ULONG = 0x0000_0001;

const CKF_TOKEN_PRESENT: CK_FLAGS = 0x0000_0001;
const CKF_REMOVABLE_DEVICE: CK_FLAGS = 0x0000_0002;
const CKF_HW_SLOT: CK_FLAGS = 0x0000_0004;
const CKF_LOGIN_REQUIRED: CK_FLAGS = 0x0000_0004;
const CKF_USER_PIN_INITIALIZED: CK_FLAGS = 0x0000_0008;

/// `CKK_GOSTR3410` — тип ключа ГОСТ 2012-256 (PKCS#11 v2.40 §2.14).
const CKK_GOSTR3410: CK_ULONG = 0x0000_0030;
/// `CKM_GOSTR3410` — подпись готового 32-байтного хэша.
const CKM_GOSTR3410: CK_MECHANISM_TYPE = 0x0000_1201;
/// `CKM_GOSTR3410_WITH_GOSTR3411_2012_256` — Стрибог + подпись (ТК 26 §5.10).
const CKM_GOSTR3410_WITH_GOSTR3411_2012_256: CK_MECHANISM_TYPE = 0xD432_1008;
/// `CKM_GOSTR3411_2012_256` — хэширование (ТК 26 §5.4).
const CKM_GOSTR3411_2012_256: CK_MECHANISM_TYPE = 0xD432_1012;

const SLOT_ID: CK_SLOT_ID = 1;
const KEY_HANDLE: CK_OBJECT_HANDLE = 1;
const CERT_HANDLE: CK_OBJECT_HANDLE = 2;
const PIN: &[u8] = b"12345678";
const KEY_ID: &[u8] = &[0x47, 0x4F, 0x53, 0x54]; // "GOST"

// --------------------------------------------------------------------------
// Состояние модуля
// --------------------------------------------------------------------------

struct State {
    initialized: bool,
    logged_in: bool,
    session_open: bool,
    /// Объекты, удовлетворяющие активному шаблону поиска.
    found: Vec<CK_OBJECT_HANDLE>,
    sign_mech: Option<CK_MECHANISM_TYPE>,
    cert_der: Vec<u8>,
    label: Vec<u8>,
    secret: Option<SecretKey>,
}

impl State {
    fn new() -> Self {
        Self {
            initialized: false,
            logged_in: false,
            session_open: false,
            found: Vec::new(),
            sign_mech: None,
            cert_der: Vec::new(),
            label: b"gost-test".to_vec(),
            secret: None,
        }
    }

    /// Ленивая загрузка ключа и сертификата из файлов теста.
    fn load(&mut self) {
        if self.secret.is_some() {
            return;
        }
        if let Ok(l) = std::env::var("MOCK_GOST_LABEL") {
            self.label = l.into_bytes();
        }
        let key_path = std::env::var("MOCK_GOST_KEY_LE").expect("MOCK_GOST_KEY_LE не задан");
        let cert_path = std::env::var("MOCK_GOST_CERT").expect("MOCK_GOST_CERT не задан");
        let key = std::fs::read(key_path).expect("файл ключа мока");
        let cert = std::fs::read(cert_path).expect("файл сертификата мока");
        let secret = SecretKey::from_le_slice(&key, &GOST_256_PARAM_SET_A).expect("скаляр ключа");
        self.secret = Some(secret);
        self.cert_der = cert;
    }
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::new()))
}

fn mechanisms() -> Vec<CK_MECHANISM_TYPE> {
    match std::env::var("MOCK_GOST_MODE")
        .unwrap_or_else(|_| "combined".to_string())
        .as_str()
    {
        "none" => Vec::new(),
        // Модуль, который умеет только подпись готового хэша: OpenESign с таким
        // работать не должен и обязан сказать об этом понятно.
        "raw" => vec![CKM_GOSTR3410],
        _ => vec![
            CKM_GOSTR3410_WITH_GOSTR3411_2012_256,
            CKM_GOSTR3411_2012_256,
        ],
    }
}

/// Заполнить фиксированное поле PKCS#11 (пробелы справа, как требует стандарт).
fn padded<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [b' '; N];
    for (dst, src) in out.iter_mut().zip(s.as_bytes()) {
        *dst = *src;
    }
    out
}

fn write_bytes(attr: &mut CK_ATTRIBUTE, value: &[u8]) -> CK_RV {
    if attr.pValue.is_null() {
        attr.ulValueLen = value.len() as CK_ULONG;
        return CKR_OK;
    }
    if (attr.ulValueLen as usize) < value.len() {
        attr.ulValueLen = value.len() as CK_ULONG;
        return CKR_BUFFER_TOO_SMALL;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(value.as_ptr(), attr.pValue as *mut u8, value.len());
    }
    attr.ulValueLen = value.len() as CK_ULONG;
    CKR_OK
}

/// Значение атрибута объекта; `None` — атрибута нет.
fn attribute_value(state: &State, object: CK_OBJECT_HANDLE, ty: CK_ULONG) -> Option<Vec<u8>> {
    let ulong = |v: CK_ULONG| v.to_ne_bytes().to_vec();
    match (object, ty) {
        (KEY_HANDLE, CKA_CLASS) => Some(ulong(CKO_PRIVATE_KEY)),
        (KEY_HANDLE, CKA_KEY_TYPE) => Some(ulong(CKK_GOSTR3410)),
        (KEY_HANDLE, CKA_ID) => Some(KEY_ID.to_vec()),
        (KEY_HANDLE, CKA_SIGN) => Some(vec![1u8]),
        (KEY_HANDLE, CKA_LABEL) => Some(state.label.clone()),
        (CERT_HANDLE, CKA_CLASS) => Some(ulong(CKO_CERTIFICATE)),
        (CERT_HANDLE, CKA_CERTIFICATE_TYPE) => Some(ulong(CKC_X_509)),
        (CERT_HANDLE, CKA_ID) => Some(KEY_ID.to_vec()),
        (CERT_HANDLE, CKA_LABEL) => Some(state.label.clone()),
        (CERT_HANDLE, CKA_VALUE) => Some(state.cert_der.clone()),
        _ => None,
    }
}

/// Совпадает ли объект с шаблоном поиска (сравниваем всё, что задано).
fn matches_template(state: &State, object: CK_OBJECT_HANDLE, template: &[CK_ATTRIBUTE]) -> bool {
    template.iter().all(|attr| {
        let Some(value) = attribute_value(state, object, attr.type_) else {
            return false;
        };
        if attr.pValue.is_null() {
            return true;
        }
        let given = unsafe {
            std::slice::from_raw_parts(attr.pValue as *const u8, attr.ulValueLen as usize)
        };
        given == value.as_slice()
    })
}

// --------------------------------------------------------------------------
// Реализация функций PKCS#11
// --------------------------------------------------------------------------

unsafe extern "C" fn c_initialize(_args: *mut c_void) -> CK_RV {
    state().lock().unwrap().initialized = true;
    CKR_OK
}

unsafe extern "C" fn c_finalize(_reserved: *mut c_void) -> CK_RV {
    *state().lock().unwrap() = State::new();
    CKR_OK
}

unsafe extern "C" fn c_get_info(info: *mut cryptoki_sys::CK_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let info = &mut *info;
    info.cryptokiVersion = CK_VERSION {
        major: 2,
        minor: 40,
    };
    info.manufacturerID = padded("OpenESign mock");
    info.flags = 0;
    info.libraryDescription = padded("gost-token-mock (tests only)");
    info.libraryVersion = CK_VERSION { major: 0, minor: 1 };
    CKR_OK
}

unsafe extern "C" fn c_get_slot_list(
    _token_present: CK_BBOOL,
    slot_list: *mut CK_SLOT_ID,
    count: *mut CK_ULONG,
) -> CK_RV {
    if count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if slot_list.is_null() {
        *count = 1;
        return CKR_OK;
    }
    if *count < 1 {
        *count = 1;
        return CKR_BUFFER_TOO_SMALL;
    }
    *slot_list = SLOT_ID;
    *count = 1;
    CKR_OK
}

unsafe extern "C" fn c_get_slot_info(slot: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
    if slot != SLOT_ID || info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let info = &mut *info;
    info.slotDescription = padded("Mock GOST slot");
    info.manufacturerID = padded("OpenESign");
    info.flags = CKF_TOKEN_PRESENT | CKF_REMOVABLE_DEVICE | CKF_HW_SLOT;
    info.hardwareVersion = CK_VERSION { major: 1, minor: 0 };
    info.firmwareVersion = CK_VERSION { major: 1, minor: 0 };
    CKR_OK
}

unsafe extern "C" fn c_get_token_info(slot: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> CK_RV {
    if slot != SLOT_ID || info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let info = &mut *info;
    info.label = padded("Mock GOST token");
    info.manufacturerID = padded("OpenESign");
    info.model = padded("MOCK-GOST");
    info.serialNumber = padded("0000000000000001");
    info.flags = CKF_TOKEN_PRESENT | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED;
    info.ulMaxSessionCount = 10;
    info.ulSessionCount = 1;
    info.ulMaxRwSessionCount = 10;
    info.ulRwSessionCount = 0;
    info.ulMaxPinLen = 32;
    info.ulMinPinLen = 4;
    info.ulTotalPublicMemory = CK_UNAVAILABLE_INFORMATION;
    info.ulFreePublicMemory = CK_UNAVAILABLE_INFORMATION;
    info.ulTotalPrivateMemory = CK_UNAVAILABLE_INFORMATION;
    info.ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION;
    info.hardwareVersion = CK_VERSION { major: 1, minor: 0 };
    info.firmwareVersion = CK_VERSION { major: 1, minor: 0 };
    info.utcTime = padded("");
    CKR_OK
}

unsafe extern "C" fn c_get_mechanism_list(
    slot: CK_SLOT_ID,
    list: *mut CK_MECHANISM_TYPE,
    count: *mut CK_ULONG,
) -> CK_RV {
    if slot != SLOT_ID || count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mechs = mechanisms();
    if list.is_null() {
        *count = mechs.len() as CK_ULONG;
        return CKR_OK;
    }
    if (*count as usize) < mechs.len() {
        *count = mechs.len() as CK_ULONG;
        return CKR_BUFFER_TOO_SMALL;
    }
    for (i, m) in mechs.iter().enumerate() {
        *list.add(i) = *m;
    }
    *count = mechs.len() as CK_ULONG;
    CKR_OK
}

unsafe extern "C" fn c_open_session(
    slot: CK_SLOT_ID,
    _flags: CK_FLAGS,
    _app: *mut c_void,
    _notify: Option<unsafe extern "C" fn(CK_SLOT_ID, CK_ULONG, *mut c_void) -> CK_RV>,
    session: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    if slot != SLOT_ID || session.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mut st = state().lock().unwrap();
    st.load();
    st.session_open = true;
    *session = 1;
    CKR_OK
}

unsafe extern "C" fn c_close_session(session: CK_SESSION_HANDLE) -> CK_RV {
    if session != 1 {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let mut st = state().lock().unwrap();
    st.session_open = false;
    st.logged_in = false;
    st.sign_mech = None;
    CKR_OK
}

unsafe extern "C" fn c_login(
    session: CK_SESSION_HANDLE,
    user_type: CK_USER_TYPE,
    pin: *mut CK_UTF8CHAR,
    pin_len: CK_ULONG,
) -> CK_RV {
    if session != 1 {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if user_type != CKU_USER || pin.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let given = std::slice::from_raw_parts(pin, pin_len as usize);
    if given != PIN {
        return CKR_PIN_INCORRECT;
    }
    state().lock().unwrap().logged_in = true;
    CKR_OK
}

unsafe extern "C" fn c_logout(session: CK_SESSION_HANDLE) -> CK_RV {
    if session != 1 {
        return CKR_SESSION_HANDLE_INVALID;
    }
    state().lock().unwrap().logged_in = false;
    CKR_OK
}

unsafe extern "C" fn c_find_objects_init(
    session: CK_SESSION_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    if session != 1 {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let mut st = state().lock().unwrap();
    let template = if template.is_null() || count == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(template, count as usize)
    };
    st.found = [KEY_HANDLE, CERT_HANDLE]
        .into_iter()
        .filter(|h| matches_template(&st, *h, template))
        .collect();
    CKR_OK
}

unsafe extern "C" fn c_find_objects(
    session: CK_SESSION_HANDLE,
    objects: *mut CK_OBJECT_HANDLE,
    max_count: CK_ULONG,
    found: *mut CK_ULONG,
) -> CK_RV {
    if session != 1 {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if objects.is_null() || found.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mut st = state().lock().unwrap();
    let handle = st.found.pop();
    match handle {
        Some(h) if max_count > 0 => {
            *objects = h;
            *found = 1;
        }
        _ => *found = 0,
    }
    CKR_OK
}

unsafe extern "C" fn c_find_objects_final(session: CK_SESSION_HANDLE) -> CK_RV {
    if session != 1 {
        return CKR_SESSION_HANDLE_INVALID;
    }
    state().lock().unwrap().found.clear();
    CKR_OK
}

unsafe extern "C" fn c_get_attribute_value(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    if session != 1 {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if template.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let st = state().lock().unwrap();
    if object != KEY_HANDLE && object != CERT_HANDLE {
        return CKR_OBJECT_HANDLE_INVALID;
    }
    let mut rv = CKR_OK;
    for attr in std::slice::from_raw_parts_mut(template, count as usize) {
        match attribute_value(&st, object, attr.type_) {
            Some(value) => {
                let r = write_bytes(attr, &value);
                if r != CKR_OK {
                    rv = r; // CKR_BUFFER_TOO_SMALL: продолжаем, отдадим длину
                }
            }
            None => attr.ulValueLen = CK_UNAVAILABLE_INFORMATION,
        }
    }
    rv
}

unsafe extern "C" fn c_sign_init(
    session: CK_SESSION_HANDLE,
    mechanism: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    if session != 1 {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if mechanism.is_null() || key != KEY_HANDLE {
        return CKR_ARGUMENTS_BAD;
    }
    let mech = (*mechanism).mechanism;
    let st = state().lock().unwrap();
    if !st.logged_in {
        return CKR_USER_NOT_LOGGED_IN;
    }
    drop(st);
    if !mechanisms().contains(&mech) {
        return CKR_MECHANISM_INVALID;
    }
    state().lock().unwrap().sign_mech = Some(mech);
    CKR_OK
}

unsafe extern "C" fn c_sign(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    data_len: CK_ULONG,
    signature: *mut CK_BYTE,
    signature_len: *mut CK_ULONG,
) -> CK_RV {
    if session != 1 || signature_len.is_null() {
        return CKR_SESSION_HANDLE_INVALID;
    }
    let mut st = state().lock().unwrap();
    let Some(mech) = st.sign_mech else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let input = if data.is_null() {
        &[][..]
    } else {
        std::slice::from_raw_parts(data, data_len as usize)
    };
    // Стрибог считает сам токен — ровно как настоящий модуль с
    // CKM_GOSTR3410_WITH_GOSTR3411_2012_256.
    let digest: Vec<u8> = match mech {
        CKM_GOSTR3410_WITH_GOSTR3411_2012_256 => openesign_gost::streebog256(input).to_vec(),
        CKM_GOSTR3410 => {
            if input.len() != 32 {
                return CKR_ARGUMENTS_BAD;
            }
            input.to_vec()
        }
        _ => return CKR_MECHANISM_INVALID,
    };
    let Some(secret) = st.secret.as_ref() else {
        return CKR_OPERATION_NOT_INITIALIZED;
    };
    let mut sig = openesign_gost::sign(
        &digest.as_slice().try_into().unwrap(),
        secret,
        &GOST_256_PARAM_SET_A,
        &mut thread_rng(),
    )
    .to_vec();
    if std::env::var("MOCK_GOST_SWAP_RS").as_deref() == Ok("1") {
        // Кривой модуль: отдаёт r‖s вместо s‖r. OpenESign обязан это заметить.
        let (s, r) = sig.split_at(32);
        let mut swapped = r.to_vec();
        swapped.extend_from_slice(s);
        sig = swapped;
    }

    if signature.is_null() {
        *signature_len = sig.len() as CK_ULONG;
        return CKR_OK;
    }
    if (*signature_len as usize) < sig.len() {
        *signature_len = sig.len() as CK_ULONG;
        return CKR_BUFFER_TOO_SMALL;
    }
    std::ptr::copy_nonoverlapping(sig.as_ptr(), signature, sig.len());
    *signature_len = sig.len() as CK_ULONG;
    st.sign_mech = None; // операция завершена
    CKR_OK
}

unsafe extern "C" fn c_not_supported() -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}

unsafe extern "C" fn c_get_function_list(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    if list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    *list = &raw mut FUNCTION_LIST;
    CKR_OK
}

/// Таблица функций. Всё, чего нет, — `None`: cryptoki вернёт
/// `CKR_FUNCTION_NOT_SUPPORTED`, а не упадёт.
static mut FUNCTION_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize: Some(c_initialize),
    C_Finalize: Some(c_finalize),
    C_GetInfo: Some(c_get_info),
    C_GetFunctionList: Some(c_get_function_list),
    C_GetSlotList: Some(c_get_slot_list),
    C_GetSlotInfo: Some(c_get_slot_info),
    C_GetTokenInfo: Some(c_get_token_info),
    C_GetMechanismList: Some(c_get_mechanism_list),
    C_GetMechanismInfo: None,
    C_InitToken: None,
    C_InitPIN: None,
    C_SetPIN: None,
    C_OpenSession: Some(c_open_session),
    C_CloseSession: Some(c_close_session),
    C_CloseAllSessions: None,
    C_GetSessionInfo: None,
    C_GetOperationState: None,
    C_SetOperationState: None,
    C_Login: Some(c_login),
    C_Logout: Some(c_logout),
    C_CreateObject: None,
    C_CopyObject: None,
    C_DestroyObject: None,
    C_GetObjectSize: None,
    C_GetAttributeValue: Some(c_get_attribute_value),
    C_SetAttributeValue: None,
    C_FindObjectsInit: Some(c_find_objects_init),
    C_FindObjects: Some(c_find_objects),
    C_FindObjectsFinal: Some(c_find_objects_final),
    C_EncryptInit: None,
    C_Encrypt: None,
    C_EncryptUpdate: None,
    C_EncryptFinal: None,
    C_DecryptInit: None,
    C_Decrypt: None,
    C_DecryptUpdate: None,
    C_DecryptFinal: None,
    C_DigestInit: None,
    C_Digest: None,
    C_DigestUpdate: None,
    C_DigestKey: None,
    C_DigestFinal: None,
    C_SignInit: Some(c_sign_init),
    C_Sign: Some(c_sign),
    C_SignUpdate: None,
    C_SignFinal: None,
    C_SignRecoverInit: None,
    C_SignRecover: None,
    C_VerifyInit: None,
    C_Verify: None,
    C_VerifyUpdate: None,
    C_VerifyFinal: None,
    C_VerifyRecoverInit: None,
    C_VerifyRecover: None,
    C_DigestEncryptUpdate: None,
    C_DecryptDigestUpdate: None,
    C_SignEncryptUpdate: None,
    C_DecryptVerifyUpdate: None,
    C_GenerateKey: None,
    C_GenerateKeyPair: None,
    C_WrapKey: None,
    C_UnwrapKey: None,
    C_DeriveKey: None,
    C_SeedRandom: None,
    C_GenerateRandom: None,
    C_GetFunctionStatus: None,
    C_CancelFunction: None,
    C_WaitForSlotEvent: None,
};

/// Точка входа, которую ищет `dlopen`-загрузчик (и `cryptoki`, и любой токен).
#[no_mangle]
pub extern "C" fn C_GetFunctionList(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    unsafe { c_get_function_list(list) }
}

#[allow(dead_code)]
fn _assert_not_supported_is_used() -> CK_RV {
    unsafe { c_not_supported() }
}
