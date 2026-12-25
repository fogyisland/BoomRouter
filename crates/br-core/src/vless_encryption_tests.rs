use super::*;

fn key32() -> String {
    URL_SAFE_NO_PAD.encode([0x2Au8; 32])
}

fn key1184() -> String {
    URL_SAFE_NO_PAD.encode(vec![0x3Bu8; 1184])
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn derive_key_matches_blake3_for_ascii_context() {
    let cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"".to_vec(), b"".to_vec()),
        (b"foo".to_vec(), b"bar".to_vec()),
        (vec![b'c'; 64], b"x".to_vec()),
        (vec![b'c'; 1024], b"x".to_vec()),
        (vec![b'c'; 1025], vec![7u8; 64]),
        (vec![b'c'; 4096], vec![9u8; 1100]),
        (b"VLESS".to_vec(), vec![0x42u8; 96]),
    ];
    for (context, key) in cases {
        let context_str = std::str::from_utf8(&context).unwrap();
        let expected = blake3::derive_key(context_str, &key);
        assert_eq!(derive::derive_key(&context, &key), expected);
    }
}

#[test]
fn derive_key_handles_binary_context() {
    let context: Vec<u8> = (0..1300u32).map(|index| (index * 7 + 3) as u8).collect();
    let key = vec![0x5Au8; 96];
    let first = derive::derive_key(&context, &key);
    assert_eq!(first, derive::derive_key(&context, &key));
    let mut changed = context.clone();
    changed[0] ^= 1;
    assert_ne!(derive::derive_key(&changed, &key), first);
    let short = derive::derive_key(&context[..16], &key);
    assert_ne!(short, first);
}

#[test]
fn aes_ctr_matches_nist_vector() {
    let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        .try_into()
        .unwrap();
    let iv: [u8; 16] = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
    let mut ctr = AesCtr::with_raw_key(&key, &iv);
    let mut data = hex("6bc1bee22e409f96e93d7e117393172a");
    ctr.xor(&mut data);
    assert_eq!(data, hex("601ec313775789a5b7a7f504bbf3d228"));
}

#[test]
fn aes_ctr_is_independent_of_chunking() {
    let key = [0x11u8; 32];
    let iv = [0x22u8; 16];
    let plaintext: Vec<u8> = (0..200u32).map(|index| (index * 13) as u8).collect();
    let mut one = AesCtr::with_raw_key(&key, &iv);
    let mut whole = plaintext.clone();
    one.xor(&mut whole);
    let mut two = AesCtr::with_raw_key(&key, &iv);
    let mut chunks = plaintext.clone();
    for chunk in chunks.chunks_mut(3) {
        two.xor(chunk);
    }
    assert_eq!(whole, chunks);
    // 流在连续调用间保持位置：再异或一段应与一次性连续输出一致。
    let tail = vec![0x77u8; 40];
    let mut whole_tail = tail.clone();
    one.xor(&mut whole_tail);
    let mut chunk_tail = tail;
    for chunk in chunk_tail.chunks_mut(7) {
        two.xor(chunk);
    }
    assert_eq!(whole_tail, chunk_tail);
}

#[test]
fn aead_frames_and_rekey_roundtrip() {
    let key = vec![0x33u8; 96];
    let header = encode_record_header(21);
    for use_aes in [true, false] {
        let mut upload = AeadState::new(b"ctx", key.clone(), use_aes).unwrap();
        let mut download = AeadState::new(b"ctx", key.clone(), use_aes).unwrap();
        let sealed = upload.seal_frame(&header, b"hello").unwrap();
        assert_eq!(sealed.len(), 5 + 16);
        assert_eq!(download.open_frame(&header, &sealed).unwrap(), b"hello");
        assert_eq!(upload.nonce[11], 1);

        upload.nonce = MAX_NONCE;
        download.nonce = MAX_NONCE;
        let sealed = upload.seal_frame(&header, b"rekey-frame").unwrap();
        assert_eq!(upload.nonce, [0u8; 12]);
        assert_eq!(download.open_frame(&header, &sealed).unwrap(), b"rekey-frame");
        assert_eq!(download.nonce, [0u8; 12]);

        let sealed = upload.seal_frame(&header, b"after-rekey").unwrap();
        assert_eq!(upload.nonce[11], 1);
        assert_eq!(download.open_frame(&header, &sealed).unwrap(), b"after-rekey");
    }
}

#[test]
fn aead_rejects_tampered_frames() {
    let header = encode_record_header(20);
    let mut upload = AeadState::new(b"ctx", vec![0x44u8; 96], true).unwrap();
    let mut download = AeadState::new(b"ctx", vec![0x44u8; 96], true).unwrap();
    let mut sealed = upload.seal_frame(&header, b"secret").unwrap();
    sealed[0] ^= 0x01;
    assert!(download.open_frame(&header, &sealed).is_err());
    let mut other = AeadState::new(b"ctx", vec![0x44u8; 96], true).unwrap();
    let sealed = upload.seal_frame(&header, b"secret").unwrap();
    let mut wrong_header = header;
    wrong_header[4] ^= 0x01;
    assert!(other.open_frame(&wrong_header, &sealed).is_err());
}

#[test]
fn parses_encryption_spec_and_roundtrips() {
    assert!(EncryptionConfig::parse("none").unwrap().is_none());
    assert!(EncryptionConfig::parse("").unwrap().is_none());

    let raw = format!(
        "mlkem768x25519plus.xorpub.0rtt.100-111-1111.75-0-111.{}.{}",
        key32(),
        key1184()
    );
    let config = EncryptionConfig::parse(&raw).unwrap().unwrap();
    assert_eq!(config.xor_mode, 1);
    assert!(config.zero_rtt);
    assert_eq!(config.padding.as_deref(), Some("100-111-1111.75-0-111"));
    assert_eq!(config.keys.len(), 2);
    assert_eq!(config.keys[0].len(), 32);
    assert_eq!(config.keys[1].len(), 1184);
    assert_eq!(config.spec(), raw);

    let plain = format!("mlkem768x25519plus.native.1rtt.{}", key32());
    let config = EncryptionConfig::parse(&plain).unwrap().unwrap();
    assert_eq!(config.xor_mode, 0);
    assert!(!config.zero_rtt);
    assert!(config.padding.is_none());
    assert_eq!(config.keys.len(), 1);
    assert_eq!(config.spec(), plain);

    let random = format!("mlkem768x25519plus.random.1rtt.{}.{}", key32(), key32());
    let config = EncryptionConfig::parse(&random).unwrap().unwrap();
    assert_eq!(config.xor_mode, 2);
    assert_eq!(config.keys.len(), 2);
    assert_eq!(config.spec(), random);
}

#[test]
fn rejects_invalid_encryption_specs() {
    assert!(EncryptionConfig::parse("aes-128-gcm").is_err());
    assert!(EncryptionConfig::parse(&format!(
        "mlkem768x25519plus.bogus.1rtt.{}",
        key32()
    ))
    .is_err());
    assert!(EncryptionConfig::parse(&format!(
        "mlkem768x25519plus.native.60s.{}",
        key32()
    ))
    .is_err());
    assert!(EncryptionConfig::parse("mlkem768x25519plus.native.1rtt").is_err());
    assert!(EncryptionConfig::parse("mlkem768x25519plus.native.1rtt.100-111-1111").is_err());
    assert!(EncryptionConfig::parse(&format!(
        "mlkem768x25519plus.native.1rtt.{}",
        URL_SAFE_NO_PAD.encode([1u8; 33])
    ))
    .is_err());
    assert!(EncryptionConfig::parse(&format!(
        "mlkem768x25519plus.native.1rtt.50-111-1111.{}",
        key32()
    ))
    .is_err());
    assert!(EncryptionConfig::parse(&format!(
        "mlkem768x25519plus.native.1rtt.100-10-1111.{}",
        key32()
    ))
    .is_err());
    assert!(EncryptionConfig::parse(&format!(
        "mlkem768x25519plus.native.1rtt.100-111-1111.{}",
        URL_SAFE_NO_PAD.encode([1u8; 33])
    ))
    .is_err());
}

#[test]
fn record_header_validation() {
    assert_eq!(decode_record_len(&encode_record_header(17)).unwrap(), 17);
    assert_eq!(decode_record_len(&encode_record_header(16640)).unwrap(), 16640);
    assert!(decode_record_len(&encode_record_header(16)).is_err());
    assert!(decode_record_len(&encode_record_header(16641)).is_err());
    assert!(decode_record_len(&[22, 3, 3, 0, 30]).is_err());
    assert_eq!(decode_xor_header_len(&[22, 3, 3, 0, 30]), 0);
    assert_eq!(decode_xor_header_len(&[23, 3, 3, 0, 30]), 30);
}
