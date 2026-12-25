//! 调试工具：打印一份 ClientHello 的十六进制（结构自检用）。

use br_core::tls::hello::{build_client_hello, ClientHelloInput, Fingerprint, MLKEM768_EK_LEN};

fn main() {
    let alpn = vec!["h2".to_string(), "http/1.1".to_string()];
    let fingerprint = std::env::args()
        .nth(1)
        .map(|text| Fingerprint::parse(&text).expect("valid fingerprint"))
        .unwrap_or(Fingerprint::Chrome);
    let hello = build_client_hello(&ClientHelloInput {
        server_name: "example.com",
        alpn: &alpn,
        random: [7u8; 32],
        session_id: [9u8; 32],
        mlkem_encapsulation_key: &[0u8; MLKEM768_EK_LEN],
        hybrid_x25519_public: [1u8; 32],
        x25519_public: [2u8; 32],
        shuffle_extensions: false,
        fingerprint,
    })
    .expect("build client hello");
    let hex: String = hello.iter().map(|b| format!("{b:02x}")).collect();
    println!("{hex}");
}
