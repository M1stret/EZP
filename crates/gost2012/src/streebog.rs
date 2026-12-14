//! Стрибог-256 (ГОСТ Р 34.11-2012).
//!
//! Хэширование само по себе не наше: используется проверенная реализация
//! крейта `streebog`. Здесь — только тонкая обёртка с фиксированной длиной
//! выхода 32 байта и OID из RFC 9215 §3.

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
