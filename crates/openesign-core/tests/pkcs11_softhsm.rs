//! Сквозной тест PKCS#11 на SoftHSM2.
//!
//! Требует переменные окружения:
//!   `ESIGN_TEST_PKCS11_MODULE` — путь к модулю (`…/libsofthsm2.so`);
//!   `ESIGN_TEST_PKCS11_PIN`    — PIN уже инициализированного пользовательского
//!                                токена с достаточным свободным местом;
//!   `ESIGN_TEST_PKCS11_SLOT`   — необязательный числовой ID слота
//!                                (по умолчанию — первый слот с токеном).
//!
//! Без `ESIGN_TEST_PKCS11_MODULE` тест **пропускается** (так он ведёт себя
//! на Windows CI и при обычной разработке).
//!
//! НИКОГДА не указывайте боевой токен: тест генерирует в токене ключевые
//! пары и самоподписанные сертификаты с метками `openesign-e2e-*`.

use std::path::PathBuf;
use std::str::FromStr;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, CertificateType, ObjectClass};
use cryptoki::session::{Session, UserType};
use cryptoki::types::{AuthPin, Ulong};
use der::{Decode, Encode};
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Validity;

use openesign_core::pkcs11::{self, TokenKeyKind, TokenSession, TokenSpec};
use openesign_core::{Config, SecretHolder};

fn module_path() -> Option<PathBuf> {
    std::env::var_os("ESIGN_TEST_PKCS11_MODULE").map(PathBuf::from)
}

fn user_pin() -> String {
    std::env::var("ESIGN_TEST_PKCS11_PIN").expect("ESIGN_TEST_PKCS11_PIN не задан")
}

fn slot_id() -> Option<u64> {
    std::env::var("ESIGN_TEST_PKCS11_SLOT")
        .ok()
        .map(|s| s.parse().unwrap())
}

fn spec(key_label: &str) -> TokenSpec {
    TokenSpec {
        module: module_path().expect("module"),
        slot: slot_id(),
        key_label: key_label.to_string(),
        cert_path: None,
    }
}

fn open_user_session() -> Session {
    let pkcs11 = Pkcs11::new(module_path().unwrap()).expect("загрузка модуля");
    match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(())
        | Err(cryptoki::error::Error::Pkcs11(
            cryptoki::error::RvError::CryptokiAlreadyInitialized,
            _,
        )) => {}
        Err(e) => panic!("C_Initialize: {e}"),
    }
    let slots = pkcs11.get_slots_with_token().expect("слоты");
    let slot = match slot_id() {
        Some(id) => slots
            .into_iter()
            .find(|s| s.id() == id)
            .expect("слот из ESIGN_TEST_PKCS11_SLOT"),
        None => slots.into_iter().next().expect("нет слотов с токеном"),
    };
    let session = pkcs11.open_rw_session(slot).expect("сессия");
    session
        .login(
            UserType::User,
            Some(&AuthPin::new(user_pin().into_boxed_str())),
        )
        .expect("вход по PIN");
    session
}

/// Найти закрытый ключ по метке; если нет — сгенерировать.
/// Возвращает (handle приватного ключа, публичный ключ в виде SPKI-материала).
fn ensure_keypair(session: &Session, kind: TokenKeyKind, label: &str, id: &[u8]) {
    let existing = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .expect("поиск ключа");
    if !existing.is_empty() {
        return;
    }
    match kind {
        TokenKeyKind::Rsa => {
            let pub_template = vec![
                Attribute::Token(true),
                Attribute::Private(false),
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::Id(id.to_vec()),
                Attribute::PublicExponent(vec![0x01, 0x00, 0x01]),
                Attribute::ModulusBits(Ulong::new(2048)),
            ];
            let priv_template = vec![
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::Id(id.to_vec()),
                Attribute::Sign(true),
            ];
            session
                .generate_key_pair(&Mechanism::RsaPkcsKeyPairGen, &pub_template, &priv_template)
                .expect("генерация RSA-2048");
        }
        // SoftHSM 2 ГОСТ не умеет: ГОСТ-плумбинг проверяется мок-модулем
        // (`src/pkcs11_mock*.rs`), а не этим файлом.
        TokenKeyKind::Gost256 | TokenKeyKind::Gost512 => {
            panic!("SoftHSM не поддерживает ГОСТ 2012 ({kind}) — используйте мок-модуль")
        }
        TokenKeyKind::EcdsaP256 => {
            let ec_params = const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7")
                .to_der()
                .expect("DER OID");
            let pub_template = vec![
                Attribute::Token(true),
                Attribute::Private(false),
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::Id(id.to_vec()),
                Attribute::EcParams(ec_params),
            ];
            let priv_template = vec![
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::Id(id.to_vec()),
                Attribute::Sign(true),
            ];
            session
                .generate_key_pair(&Mechanism::EccKeyPairGen, &pub_template, &priv_template)
                .expect("генерация EC P-256");
        }
        TokenKeyKind::EcdsaP384 => unimplemented!("e2e покрывает RSA и P-256"),
    }
}

enum PubMaterial {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Ec { point: Vec<u8> },
}

/// Прочитать публичный ключ токена.
fn public_key_material(session: &Session, label: &str, kind: TokenKeyKind) -> PubMaterial {
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .expect("поиск публичного ключа");
    assert_eq!(handles.len(), 1, "публичный ключ не найден");
    let attrs = session
        .get_attributes(
            handles[0],
            match kind {
                TokenKeyKind::Rsa => &[AttributeType::Modulus, AttributeType::PublicExponent],
                _ => &[AttributeType::EcPoint],
            },
        )
        .expect("атрибуты публичного ключа");
    match kind {
        TokenKeyKind::Rsa => {
            let mut modulus = None;
            let mut exponent = None;
            for a in attrs {
                match a {
                    Attribute::Modulus(v) => modulus = Some(v),
                    Attribute::PublicExponent(v) => exponent = Some(v),
                    _ => {}
                }
            }
            PubMaterial::Rsa {
                modulus: modulus.expect("modulus"),
                exponent: exponent.expect("exponent"),
            }
        }
        _ => {
            let point = attrs.into_iter().find_map(|a| match a {
                Attribute::EcPoint(p) => Some(p),
                _ => None,
            });
            PubMaterial::Ec {
                point: point.expect("EcPoint"),
            }
        }
    }
}

fn rsa_verifying_key(modulus: &[u8], exponent: &[u8]) -> rsa::RsaPublicKey {
    let n = rsa::BigUint::from_bytes_be(modulus);
    let e = rsa::BigUint::from_bytes_be(exponent);
    rsa::RsaPublicKey::new(n, e).expect("RSA public key")
}

fn ec_verifying_key(point: &[u8]) -> p256::ecdsa::VerifyingKey {
    // CKA_EC_POINT приходит как DER OCTET STRING с точкой внутри (SoftHSM).
    let raw = match der::asn1::OctetString::from_der(point) {
        Ok(s) => s.as_bytes().to_vec(),
        Err(_) => point.to_vec(),
    };
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&raw).expect("EC public key")
}

fn cert_der(session: &Session, kind: TokenKeyKind, label: &str, _id: &[u8]) -> Vec<u8> {
    use signature::{Keypair, Signer};
    use spki::DynSignatureAlgorithmIdentifier;

    // Адаптер: CertificateBuilder требует Keypair + DynSignatureAlgorithmIdentifier + Signer.
    // Закрытый ключ живёт на токене; TBSCertificate подписывает устройство.
    struct TokenSigner<'a, VK, Sig> {
        session: &'a Session,
        vk: VK,
        sig_alg: spki::AlgorithmIdentifierOwned,
        private_key: cryptoki::object::ObjectHandle,
        _sig: std::marker::PhantomData<Sig>,
    }

    impl<VK: Clone, Sig> Keypair for TokenSigner<'_, VK, Sig> {
        type VerifyingKey = VK;
        fn verifying_key(&self) -> Self::VerifyingKey {
            self.vk.clone()
        }
    }

    impl<VK: Clone, Sig> DynSignatureAlgorithmIdentifier for TokenSigner<'_, VK, Sig> {
        fn signature_algorithm_identifier(&self) -> spki::Result<spki::AlgorithmIdentifierOwned> {
            Ok(self.sig_alg.clone())
        }
    }

    #[derive(Debug)]
    struct SignError(String);
    impl std::fmt::Display for SignError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl std::error::Error for SignError {}

    impl<'a> Signer<rsa::pkcs1v15::Signature>
        for TokenSigner<'a, rsa::RsaPublicKey, rsa::pkcs1v15::Signature>
    {
        fn try_sign(&self, msg: &[u8]) -> Result<rsa::pkcs1v15::Signature, signature::Error> {
            let raw = self
                .session
                .sign(&Mechanism::Sha256RsaPkcs, self.private_key, msg)
                .map_err(|e| signature::Error::from_source(SignError(e.to_string())))?;
            rsa::pkcs1v15::Signature::try_from(raw.as_slice())
                .map_err(|e| signature::Error::from_source(SignError(e.to_string())))
        }
    }

    impl<'a> Signer<p256::ecdsa::DerSignature>
        for TokenSigner<'a, p256::ecdsa::VerifyingKey, p256::ecdsa::DerSignature>
    {
        fn try_sign(&self, msg: &[u8]) -> Result<p256::ecdsa::DerSignature, signature::Error> {
            use sha2::Digest;
            let digest = sha2::Sha256::digest(msg);
            let raw = self
                .session
                .sign(&Mechanism::Ecdsa, self.private_key, &digest)
                .map_err(|e| signature::Error::from_source(SignError(e.to_string())))?;
            let der = pkcs11::ecdsa_raw_to_der(TokenKeyKind::EcdsaP256, &raw)
                .map_err(|e| signature::Error::from_source(SignError(e)))?;
            p256::ecdsa::DerSignature::from_bytes(&der)
                .map_err(|e| signature::Error::from_source(SignError(e.to_string())))
        }
    }

    let priv_handle = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .expect("приватный ключ")
        .into_iter()
        .next()
        .expect("приватный ключ");

    let material = public_key_material(session, label, kind);
    let name = Name::from_str("CN=openesign-softhsm-e2e,O=OpenESign Test").expect("DN");
    let serial = SerialNumber::from(0x6570u32);
    let validity =
        Validity::from_now(std::time::Duration::from_secs(365 * 24 * 3600)).expect("validity");
    let profile = Profile::Leaf {
        issuer: name.clone(),
        enable_key_agreement: false,
        enable_key_encipherment: false,
    };

    let cert = match kind {
        TokenKeyKind::Gost256 | TokenKeyKind::Gost512 => {
            panic!("SoftHSM не поддерживает ГОСТ 2012 ({kind})")
        }
        TokenKeyKind::Rsa => {
            let (modulus, exponent) = match &material {
                PubMaterial::Rsa { modulus, exponent } => (modulus.clone(), exponent.clone()),
                _ => panic!("атрибуты RSA"),
            };
            let vk = rsa_verifying_key(&modulus, &exponent);
            let spki = SubjectPublicKeyInfoOwned::from_key(vk.clone()).expect("SPKI RSA");
            let signer = TokenSigner {
                session,
                vk,
                sig_alg: spki::AlgorithmIdentifierOwned {
                    oid: const_oid::db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION,
                    parameters: None,
                },
                private_key: priv_handle,
                _sig: std::marker::PhantomData::<rsa::pkcs1v15::Signature>,
            };
            CertificateBuilder::new(profile, serial, validity, name, spki, &signer)
                .expect("builder")
                .build::<rsa::pkcs1v15::Signature>()
                .expect("self-signed RSA cert")
        }
        TokenKeyKind::EcdsaP256 => {
            let point = match &material {
                PubMaterial::Ec { point } => point.clone(),
                _ => panic!("атрибуты EC"),
            };
            let vk = ec_verifying_key(&point);
            let spki = SubjectPublicKeyInfoOwned::from_key(vk).expect("SPKI EC");
            let signer = TokenSigner {
                session,
                vk,
                sig_alg: spki::AlgorithmIdentifierOwned {
                    oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_256,
                    parameters: None,
                },
                private_key: priv_handle,
                _sig: std::marker::PhantomData::<p256::ecdsa::DerSignature>,
            };
            CertificateBuilder::new(profile, serial, validity, name, spki, &signer)
                .expect("builder")
                .build::<p256::ecdsa::DerSignature>()
                .expect("self-signed EC cert")
        }
        TokenKeyKind::EcdsaP384 => unimplemented!(),
    };
    cert.to_der().expect("DER сертификата")
}

/// Убедиться, что на токене есть сертификат с тем же CKA_ID, что у ключа; иначе — создать.
fn ensure_certificate(session: &Session, kind: TokenKeyKind, label: &str, id: &[u8]) -> Vec<u8> {
    let certs = session
        .find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
            Attribute::Id(id.to_vec()),
        ])
        .expect("поиск сертификата");
    if let Some(handle) = certs.into_iter().next() {
        let attrs = session
            .get_attributes(handle, &[AttributeType::Value])
            .expect("значение сертификата");
        for a in attrs {
            if let Attribute::Value(der) = a {
                return der;
            }
        }
        panic!("сертификат без Value");
    }
    let der = cert_der(session, kind, label, id);
    let subject_der = x509_cert::Certificate::from_der(&der)
        .expect("сертификат читается")
        .tbs_certificate
        .subject
        .to_der()
        .expect("DER sujet");
    session
        .create_object(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
            Attribute::Token(true),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(id.to_vec()),
            Attribute::Value(der.clone()),
            Attribute::Subject(subject_der),
        ])
        .expect("запись сертификата на токен");
    der
}

fn case(kind: TokenKeyKind, label: &str, id: &[u8]) {
    // 1. Подготовка токена: ключ и сертификат (самоподписанный, ключ внутри токена).
    {
        let session = open_user_session();
        ensure_keypair(&session, kind, label, id);
        let cert = ensure_certificate(&session, kind, label, id);
        let parsed = x509_cert::Certificate::from_der(&cert).expect("сертификат читается");
        eprintln!(
            "e2e {label}: сертификат {}, ключ {}",
            parsed.tbs_certificate.subject, kind
        );
        let _ = session.logout();
    }

    // 2. Открытие через публичный API библиотеки.
    let mut pin = SecretHolder::new();
    pin.set(&user_pin());
    let token = TokenSession::open(&spec(label), &pin).expect("TokenSession::open");
    assert_eq!(token.key_kind(), kind);
    assert!(!token.certificate_ders().is_empty());
    assert!(token.certificate_ders()[0].len() > 100);

    // 3. Отсоединённая подпись `.sig` roundtrip.
    let dir = std::env::temp_dir().join(format!("openesign-e2e-{}-{}", label, std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("document.bin");
    std::fs::write(&target, b"esign pkcs11 e2e payload\x00\x01\x02").unwrap();

    let prev_data_dir = std::env::var_os("OPENESIGN_DATA_DIR");
    std::env::set_var("OPENESIGN_DATA_DIR", &dir);
    let cfg = Config::load().expect("config");

    let hash = openesign_core::cms::sign_detached_external(&cfg, &target, &token)
        .expect("sign_detached_external");
    eprintln!("e2e {label}: .sig хэш {hash}");

    let sig_path = target.with_file_name("document.bin.sig");
    assert!(sig_path.exists(), "файл .sig не создан");

    let verify =
        openesign_core::cms::verify_detached(&cfg, &target, &sig_path).expect("verify_detached");
    assert!(verify.ok, "отсоединённая подпись не сошлась");

    // 4. Подделка данных ломает проверку.
    std::fs::write(&target, b"forged payload").unwrap();
    let verify_bad = openesign_core::cms::verify_detached(&cfg, &target, &sig_path)
        .expect("verify_detached forged");
    assert!(!verify_bad.ok, "подпись сошлась на подменённых данных!");

    // 5. Inventory (с логином) показывает ключи и сертификаты.
    // SoftHSM допускает только один вход пользователя на токен, поэтому
    // закрываем свою сессию перед отдельной инвентаризацией (как и CLI,
    // который — отдельный процесс на команду).
    drop(token);
    let inv = pkcs11::inventory(&spec(label), Some(&pin)).expect("inventory");
    let joined: Vec<String> = inv
        .slots
        .iter()
        .flat_map(|s| s.private_key_labels.iter().cloned())
        .collect();
    assert!(
        joined.iter().any(|l| l.contains(label)),
        "метка ключа не найдена в inventory: {joined:?}"
    );

    // Восстановить OPENESIGN_DATA_DIR.
    match prev_data_dir {
        Some(d) => std::env::set_var("OPENESIGN_DATA_DIR", d),
        None => std::env::remove_var("OPENESIGN_DATA_DIR"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pkcs11_softhsm_roundtrip() {
    if module_path().is_none() {
        eprintln!("пропуск: ESIGN_TEST_PKCS11_MODULE не задан (SoftHSM2 не настроен)");
        return;
    }
    case(TokenKeyKind::Rsa, "openesign-e2e-rsa", b"openesign-e2e-rsa");
    case(
        TokenKeyKind::EcdsaP256,
        "openesign-e2e-ec",
        b"openesign-e2e-ec",
    );
}
