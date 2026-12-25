# 出站协议实现说明

本文记录 BoomingRouter 各出站协议的线格式、密钥派生与实现状态，便于对照服务端实现排错。

实现位置：

| 模块 | 内容 |
| --- | --- |
| `crates/br-core/src/node/` | 节点模型与各协议链接的解析 / 生成 |
| `crates/br-core/src/dial.rs` | 拨号层：TCP → TLS/REALITY → WS / HTTPUpgrade / gRPC / XHTTP |
| `crates/br-core/src/protocol/` | 协议握手与加密 |
| `crates/br-core/src/crypto/` | 自研 MD5（Shadowsocks 旧版密钥派生）与 SHA-224（Trojan 认证串） |

## 状态一览

| 协议 | 链接解析 | TCP 拨号 | UDP |
| --- | --- | --- | --- |
| VLESS | ✅ | ✅ | ✅ |
| Trojan | ✅ | ✅ | ✅（`CMD=0x03`） |
| Shadowsocks 2017 AEAD | ✅ | ✅ | ✅ |
| Shadowsocks 2022 AEAD | ✅ | ✅ | ⛔（会话协议不同，待补） |
| SOCKS5 出站 | ✅ | ✅ | — |
| HTTP 出站 | ✅ | ✅ | — |
| VMess | ✅ | ✅（AEAD） | ✅（经典 UDP，8174 字节/报文） |
| WireGuard | ✅ | ⛔（依赖系统 WG 接口） | ⛔ |
| Hysteria2 / TUIC | ✅ | ⛔（待补自研 QUIC） | ⛔ |

## VLESS

沿用原有实现：请求头 `Version(1) + UUID(16) + Addons + Command(1) + Address + Port`，
响应头 `Version(1) + Addons`，Vision 走 `xtls-rprx-vision`（TCP only）。

## Trojan

请求头（trojan-gfw 规范）：

```text
hex(SHA224(password)) CRLF
CMD ATYP ADDR PORT CRLF
```

- `CMD`：`0x01` = TCP，`0x03` = UDP。
- `ATYP/ADDR/PORT` 与 SOCKS5 相同（域名带 1 字节长度）。
- 密码摘要为小写十六进制的 SHA-224（56 字节 ASCII），实现见 `crypto::sha224`，
  已用 NIST 向量（`""` / `"abc"` / 56 字节串 / 1000×`a`）回归。

TLS 为默认安全层（`security=tls`），显式写 `security=none` 时按明文处理（仅本地测试）。

## Shadowsocks

### 2017 版 AEAD

- 主密钥：`EVP_BytesToKey(MD5, password)`，长度取加密方式需要（16 / 32 字节）。
- 会话子密钥：`HKDF-SHA1(master_key, salt, info="ss-subkey")`。
- nonce：12 字节 = 8 字节连接级随机前缀 + 4 字节小端计数器，**每次加解密自增 1**。
- TCP 分块：`[长度块（2 字节密文 + 16 字节 tag）][数据块（密文 + 16 字节 tag）]`，
  数据块上限 `0x3FFF`；首个数据块承载目标地址（SOCKS5 格式）。
- UDP：`[salt][tag][密文]`，nonce 取 salt 前 12 字节。

### 2022 版 AEAD

- 预共享密钥：Base64，长度必须等于加密方式所需密钥长度。
- 会话子密钥：`blake3::derive_key("shadowsocks 2022 session subkey", psk || salt)`。
- nonce：12 字节小端计数器（无随机前缀）。
- TCP 请求流：`salt || 加密头块1 || 加密头块2 || (长度块 + 数据块)*`
  - 头块1（11 字节明文）：`type(0) | timestamp(u64be) | length(u16be)`，length 为头块2 明文长度。
  - 头块2（变长明文）：`ATYP | address | port(u16be) | padding_len(u16be) | padding`，
    padding 长度 1..900（服务端要求 padding 或初始载荷至少有一个非空）。
  - 响应流：服务端下发自己的 salt，其固定头为
    `type(1) | timestamp(u64be) | request_salt | length(u16be)`，随后是首个数据块。

## SOCKS5 / HTTP 出站

- SOCKS5：RFC 1928 握手（无认证 / RFC 1929 用户名密码），随后 `CONNECT`。
- HTTP：`CONNECT host:port HTTP/1.1`，读取响应头并要求 2xx。

## VMess

实现对齐 Xray-core / v2ray-core v5 的 `proxy/vmess/aead`（仅 AEAD，不支持旧版 MD5 认证）。
实现位置：`crates/br-core/src/protocol/vmess.rs`（编解码）与
`crates/br-core/src/protocol/vmess_stream.rs`（分块 AEAD 流）、
`crates/br-core/src/protocol/vmess_crypto.rs`（HMAC / KDF / CRC32 / FNV-1a / AES-ECB / AEAD）。

### 请求头

```text
authID(16) | 长度块(2+16) | nonce(8) | 载荷块(len+16)
```

- `authID = AES-ECB(KDF16(cmdKey, "AES Auth ID Encryption"), time(8 大端) | rand(4) | crc32(4 大端))`，
  `cmdKey` 就是 UUID 的 16 个原始字节。
- 长度块与载荷块都是 AES-128-GCM，AAD 为 `authID`，密钥 / nonce 由
  `KDF16(cmdKey, "VMess Header AEAD Key_Length" | "VMess Header AEAD Key", authID, nonce)` 派生，
  nonce 路径用 `VMess Header AEAD Nonce_Length` / `VMess Header AEAD Nonce`。
- `KDF` 是嵌套 HMAC-SHA256：最内层密钥为 `"VMess AEAD KDF"`，路径元素由内向外逐层包裹。

### 请求载荷明文

```text
version(1) | bodyIV(16) | bodyKey(16) | responseHeader(1) | option(1) |
(paddingLen<<4 | security)(1) | 0(1) | command(1) | port(2 大端) | address | padding | fnv1a32(4 大端)
```

- **地址顺序是「端口在前、地址在后」**（上游的 `PortThenAddress`），与 VLESS / Shadowsocks 相反。
- `fnv1a32` 覆盖前面全部字节；`security` 取 `0x03`（AES-128-GCM）或 `0x04`（ChaCha20-Poly1305）。
- `security=auto` 等价于 `aes-128-gcm`；上游服务端不接受 `AUTO` 枚举值，必须落到具体算法。
- `padding` 长度 0..15，写在 `paddingLen` 字段里。

### 响应头

```text
长度块(2+16) | 载荷块(len+16)
```

- 两块的 AAD 均为空，密钥 / nonce 来自
  `KDF16(responseBodyKey, "AEAD Resp Header Len Key" | "AEAD Resp Header Key")` 与
  `KDF(responseBodyIV, "AEAD Resp Header Len IV" | "AEAD Resp Header IV")`。
- 载荷明文为 `[responseHeader, option, cmdID, cmdLen]`，首个字节必须与请求里的 `responseHeader` 一致。

### 载荷分块

- 请求与响应都是分块 AEAD，帧格式 `[u16 大端 密文长度][密文||标签]`，
  nonce 取会话 IV 的前 12 字节，并把前 2 字节替换为大端计数器。
- 单块明文上限 8174 字节（对齐上游 8 KiB 缓冲）；空载荷块（长度 16）表示流结束。
- 响应体密钥 / IV 由请求体派生：`SHA256(requestBodyKey)[:16]` / `SHA256(requestBodyIV)[:16]`。

### UDP 承载

- 走经典 `Command=UDP`（请求载荷 `command=0x02`，v2fly 语义）：一条 TCP 隧道承载
  发往单个目标的 UDP 报文，响应头同样延迟到首次接收时消费。
- **每条报文恰好占用一个载荷块**（对齐上游 `buf.Copy` 把每条报文作为单个 buffer
  写入 chunk writer 的行为），收发都以报文为单位，报文上限即单块明文上限 8174 字节。
- 空载荷块仍表示对端关闭会话，因此空报文无法表达（发送空报文会明确报错）。
- Xray 客户端对非 53/443 端口默认优先 XUDP-over-Mux，但其服务端仍然接受经典 UDP
  请求，两种服务端均可互通；本实现统一使用经典 UDP。
- XUDP 与 Mux-over-VMess 未实现。

### 与上游的差异

本实现不启用 `ChunkMasking`（SHAKE 掩码长度）与 `GlobalPadding`，因此 `option` 固定为 0，
分块长度使用明文 2 字节大端整数。服务端按请求头里的 `option` 位选择解析方式，两端一致即可互通。

### 已知限制

- UDP 使用经典 `Command=UDP`，报文上限 8174 字节；XUDP 与 Mux-over-VMess 未实现。
- `alterId` 仅属于旧版 MD5 认证，AEAD 模式下不参与任何计算。

### 回归向量

`crates/br-core/src/protocol/vmess.rs` 与 `vmess_stream.rs` 的单元测试用固定向量逐字节比对
`authID`、请求载荷、封装后的请求头、响应头、载荷分块与响应头 KDF 派生结果。

## WireGuard（待补）

节点参数：私钥 / 对端公钥 / 可选预共享密钥 / 隧道地址 / allowed_ips / reserved / MTU。
用户态实现需要 Noise_IKpsk2 + BLAKE2s + ChaCha20-Poly1305 以及 IP 封装，
计划采用「系统 WireGuard 接口 + 本实现只负责配置与路由」的方案。

## Hysteria2 / TUIC（待补）

两者都基于 QUIC，需要自研 QUIC 传输层（含 TLS 1.3 的 QUIC 扩展、丢包恢复与拥塞控制）。
节点参数已可解析：`hy2://`（认证串、obfs、带宽）、`tuic://`（`uuid:password`、
拥塞控制、ALPN、SNI）。
