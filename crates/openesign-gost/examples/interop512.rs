//! Интероп-помощник для 512-битного ГОСТ: печатает и проверяет подписи
//! в формах, которые понимает gostcrypto, чтобы примитивы можно было сверить
//! с независимой реализацией.
//!
//! Использование:
//!
//! ```text
//! # подпись: d (LE, 64 байта), дайджест (октеты Стрибога, 64 байта)
//! cargo run --example interop512 -- sign <d_le_hex> <digest_hex>
//!   → Q=<BE(x)‖BE(y) hex> SIG=<BE(s)‖BE(r) hex>
//!
//! # проверка: открытый ключ BE(x)‖BE(y), дайджест, подпись BE(s)‖BE(r)
//! cargo run --example interop512 -- verify <Q_hex> <digest_hex> <sig_hex>
//!   → OK | BAD
//! ```
//!
//! Формат «Q = BE(x)‖BE(y)» — это то, что ждёт gostcrypto (в нашем SPKI лежит
//! LE(x)‖LE(y), см. RFC 9215 §4.3; тут мы печатаем уже развёрнутое).

use num_bigint::BigUint;
use openesign_gost::{
    streebog512, verify_slice, SecretKey, GOST_512_PARAM_SET_A, KEY_LEN_512, SIGNATURE_LEN_512,
};
use rand_core::OsRng;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn help() -> ! {
    eprintln!("использование:");
    eprintln!("  interop512 sign   <d_le_hex> <digest_hex>");
    eprintln!("  interop512 verify <Q_hex> <digest_hex> <sig_hex>");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let c = &GOST_512_PARAM_SET_A;

    match args.first().map(String::as_str) {
        Some("sign") if args.len() == 3 => {
            let d = unhex(&args[1]);
            let digest = unhex(&args[2]);
            assert_eq!(d.len(), KEY_LEN_512, "d: 64 байта LE");
            assert_eq!(digest.len(), 64, "дайджест: 64 байта");

            let sk = SecretKey::from_le_slice(&d, c).expect("скаляр в [1, q−1]");
            let pk = sk.public_key(c);
            let (x, y) = pk.coords_be_vec(c);
            let sig = openesign_gost::sign_slice(&digest, &sk, c, &mut OsRng);
            assert_eq!(sig.len(), SIGNATURE_LEN_512);

            println!("Q={}", hex(&[x, y].concat()));
            println!("SIG={}", hex(&sig));
        }
        Some("verify") if args.len() == 4 => {
            let q = unhex(&args[1]);
            let digest = unhex(&args[2]);
            let sig = unhex(&args[3]);
            assert_eq!(q.len(), 2 * KEY_LEN_512, "Q: BE(x)‖BE(y)");
            assert_eq!(sig.len(), SIGNATURE_LEN_512, "sig: 128 байт");

            // from_octets_slice ждёт LE(x)‖LE(y) — разворачиваем половины.
            let mut octets = Vec::with_capacity(q.len());
            octets.extend(q[..KEY_LEN_512].iter().rev());
            octets.extend(q[KEY_LEN_512..].iter().rev());
            let pk = openesign_gost::PublicKey::from_octets_slice(&octets, c).expect("Q на кривой");

            println!(
                "{}",
                if verify_slice(&digest, &pk, &sig, c) {
                    "OK"
                } else {
                    "BAD"
                }
            );
        }
        // `streebog <hex>` — удобно для сверки дайджестов с gostcrypto.
        Some("streebog") if args.len() == 2 => {
            println!("{}", hex(&streebog512(&unhex(&args[1]))));
        }
        // `keygen` — свежий скаляр для ручных прогонов.
        Some("keygen") if args.len() == 1 => {
            let sk = SecretKey::generate(c, &mut OsRng);
            let pk = sk.public_key(c);
            let (x, y) = pk.coords_be_vec(c);
            let d = BigUint::from_bytes_be(&sk.to_le_vec()).to_bytes_be();
            println!("d_be={}", hex(&d));
            println!("d_le={}", hex(&sk.to_le_vec()));
            println!("Q={}", hex(&[x, y].concat()));
        }
        _ => help(),
    }
}
