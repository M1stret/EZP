//! Стрибог-256 и Стрибог-512 (ГОСТ Р 34.11-2012).
//!
//! Хэширование само по себе не наше: используется проверенная реализация
//! крейта `streebog`. Здесь — только тонкие обёртки с фиксированной длиной
//! выхода (32 или 64 байта) и OID из RFC 9215 §3.

/// Длина выхода Стрибог-256, байт.
pub const DIGEST_LEN: usize = 32;

/// OID `id-tc26-gost3411-12-256` (RFC 9215 §3), параметры должны быть опущены.
///
/// DER: `06 08 2A 85 03 07 01 01 02 02`.
pub const STREEBOG256_OID: &str = "1.2.643.7.1.1.2.2";

/// Стрибог-256 от произвольного сообщения.
pub fn streebog256(data: &[u8]) -> [u8; DIGEST_LEN] {
    use streebog::{Digest, Streebog256};

    let mut hasher = Streebog256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut digest = [0u8; DIGEST_LEN];
    digest.copy_from_slice(out.as_slice());
    digest
}

/// Длина выхода Стрибог-512, байт.
pub const DIGEST_LEN_512: usize = 64;

/// OID `id-tc26-gost3411-12-512` (RFC 9215 §3), параметры должны быть опущены.
///
/// DER: `06 08 2A 85 03 07 01 01 02 03`.
pub const STREEBOG512_OID: &str = "1.2.643.7.1.1.2.3";

/// Стрибог-512 от произвольного сообщения.
pub fn streebog512(data: &[u8]) -> [u8; DIGEST_LEN_512] {
    use streebog::{Digest, Streebog512};

    let mut hasher = Streebog512::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut digest = [0u8; DIGEST_LEN_512];
    digest.copy_from_slice(out.as_slice());
    digest
}
