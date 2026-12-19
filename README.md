<p align="center">
  <img src="assets/onp-logo.png" alt="Opela Nexus Protocol (ONP) Logo" width="280" />
</p>

<h1 align="center">Opela Nexus Protocol (ONP)</h1>

<p align="center">
  <strong>Encrypted Binary Transport Protocol for Rust, Node.js, and C</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="SPECIFICATION.md"><img src="https://img.shields.io/badge/ONP-v1.0.0-emerald.svg" alt="Protocol Version: 1.0" /></a>
  <a href="rust/"><img src="https://img.shields.io/badge/Rust-1.75%2B-orange.svg" alt="Rust: 2021 Edition" /></a>
  <a href="typescript/"><img src="https://img.shields.io/badge/TypeScript-5.x-blue.svg" alt="TypeScript: 5.x" /></a>
  <a href="https://www.npmjs.com/package/@opela-team/onp"><img src="https://img.shields.io/npm/v/@opela-team/onp.svg?color=crimson" alt="npm package" /></a>
  <a href="docs/"><img src="https://img.shields.io/badge/Documentation-Complete-purple.svg" alt="Documentation" /></a>
</p>

---

## Overview

Opela Nexus Protocol (ONP) is a compact, encrypted binary protocol for client and server applications such as game launchers, multiplayer backends, desktop apps, and internal services. It runs over TCP, and the session API can carry its frames over other transports.

- **Encrypted**: every packet is sealed with ChaCha20-Poly1305 using fresh keys for each session.
- **Compact**: 38 bytes of overhead per packet.
- **Server verification**: clients can pin the server's Ed25519 public key to block interception.
- **Replay protection**: repeated packets are rejected.
- **Per-session opcodes**: command identifiers are encrypted and also change with every session.

> **Pin a host key on untrusted networks.** Without one, traffic is encrypted but the server is not authenticated, so an active attacker can intercept the connection. See [Verifying the Server](docs/03-guides/server-verification.md).

ONP has not had an independent security audit.

---

## Supported Languages

| Language | Package / Module | What it provides |
| :--- | :--- | :--- |
| **Rust** | [`rust/onp-core`](rust/onp-core/), [`rust/onp-transport`](rust/onp-transport/) | Protocol core and Tokio TCP transport |
| **TypeScript / JavaScript** | [`typescript/`](typescript/) ([`@opela-team/onp`](https://www.npmjs.com/package/@opela-team/onp)) | Session API and TCP client and server for Node.js |
| **C / C++** | [`rust/onp-ffi`](rust/onp-ffi/), [`onp.h`](rust/onp-ffi/include/onp.h) | Dynamic and static library with a C interface |

Other languages can call the C library. There are guides for [Python](docs/03-guides/python-integration.md), [C# and Unity](docs/03-guides/csharp-dotnet.md), [Go](docs/03-guides/golang-integration.md), and [mobile apps](docs/03-guides/mobile-integration.md).

**Platforms:** CI tests the Rust and C libraries on Linux and Windows, and the TypeScript SDK on Node.js 20, 22, and 24. See the [platform guide](docs/03-guides/platforms.md) for other build targets.

**Browsers:** the TypeScript SDK uses Node.js networking and crypto modules, so it does not run in browsers or WebViews. In Electron, use it from the main process.

---

## How It Works

1. **Handshake**: both sides exchange temporary X25519 public keys and random nonces in one round trip. If the server has a host key, it signs the exchange, and a client with the matching pinned key verifies it.
2. **Key derivation**: HKDF-SHA256 turns the shared secret into one key per direction and an opcode seed. The temporary keys are discarded, which gives forward secrecy.
3. **Encryption**: each packet's opcode and payload are encrypted. The 8-byte envelope stays readable but is authenticated, so tampering is detected.
4. **Replay check**: each packet has a 64-bit sequence number, checked against a 64-packet sliding window.

The envelope starts with a fixed `ON` marker and shows the packet length, so ONP traffic can be recognized even though its contents are hidden.

---

## Packet Wire Layout

Every ONP packet is structured into a strictly packed binary layout without dynamic padding:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Magic (0x4F, 0x4E)      |    Ver (0x01) |   Flags (1B)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Payload Length (32-bit LE)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Nonce / Sequence (96 bits / 12B)            |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Encrypted Ciphertext                       |
|           [ Dynamic Opcode (2B) + Payload (N Bytes) ]         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Poly1305 Authentication Tag (16B)             |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Framing Fields:
- **Magic (2 Bytes)**: ASCII `ON` (`0x4F`, `0x4E`) identifying ONP framing.
- **Version (1 Byte)**: Current protocol specification version (`0x01`).
- **Flags (1 Byte)**: Bitmask controlling frame semantics (`HANDSHAKE_SYN = 0x01`, `HANDSHAKE_ACK = 0x02`, `COMPRESSED = 0x04`, `ENCRYPTED = 0x08`, `HEARTBEAT = 0x10`, `ERROR = 0x20`, `TERMINATE = 0x80`).
- **Payload Length (4 Bytes)**: 32-bit little-endian unsigned integer giving the number of bytes after the 8-byte envelope. For encrypted frames this covers the nonce, ciphertext, and tag.
- **Nonce (12 Bytes)**: 96-bit sequence number preventing replay and reordering attacks.
- **Ciphertext**: Authenticated encrypted payload containing the 2-byte polymorphic opcode and application data.
- **Poly1305 Tag (16 Bytes)**: Cryptographic message authentication code verifying wire integrity.

---

## Quick Start: TypeScript / JavaScript

### Installation
Install the official client/server SDK from the public npm registry:

```bash
npm install @opela-team/onp
```

### Client and Server Example

This example creates a host key so that the client can verify the server. In a real application, generate the key pair once, keep the secret key on the server, and ship the public key with the client.

```typescript
import { connectOnp, createOnpServer, generateHostKeyPair, LogicalOpcode } from '@opela-team/onp';

const host = generateHostKeyPair();

const server = createOnpServer((socket) => {
  socket.on('error', (err) => console.error('Connection error:', err));
  socket.on('packet', (packet) => {
    if (packet.opcode === LogicalOpcode.SysPing) {
      socket.sendPacket(LogicalOpcode.SysPong, packet.data);
    }
  });
}, { hostKey: host.secretKey });

server.listen(9095, '127.0.0.1', async () => {
  const client = await connectOnp('127.0.0.1', 9095, { pinnedHostKey: host.publicKey });
  client.on('error', (err) => console.error('Connection error:', err));
  client.on('packet', (packet) => {
    console.log('Received:', LogicalOpcode[packet.opcode], packet.data.toString());
    client.close();
    server.close();
  });

  client.sendPacket(LogicalOpcode.SysPing, Buffer.from('hello'));
});
```

---

## Quick Start: Rust Core

Add the crate to your `Cargo.toml`:

```toml
[dependencies]
onp-core = { path = "rust/onp-core" }
tokio = { version = "1.0", features = ["full"] }
```

### Session Encryption & Decryption

```rust
use onp_core::session::OnpSession;
use onp_core::HostKeyPair;
use onp_core::constants::LogicalOpcode;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Initialize sessions and let the client verify the server
    let host = HostKeyPair::generate();
    let mut client = OnpSession::new_client();
    let mut server = OnpSession::new_server();
    server.set_host_key(&host.secret)?;
    client.set_pinned_host_key(&host.public)?;

    // 2. Execute Ephemeral Curve25519 Handshake
    let syn_frame = client.create_handshake_syn()?;
    let ack_frame = server.process_handshake_syn(&syn_frame)?;
    client.process_handshake_ack(&ack_frame)?;

    // 3. Encrypt payload with polymorphic opcode
    let payload = b"Hello from Rust ONP Core";
    let encrypted_frame = client.encrypt_packet(LogicalOpcode::LobbyJoin, payload)?;

    // 4. Decrypt and verify payload
    let packet = server.decrypt_packet(&encrypted_frame)?;
    println!("Resolved Opcode: {:?}", packet.opcode);
    println!("Decrypted String: {}", String::from_utf8_lossy(&packet.data));

    Ok(())
}
```

---

## Quick Start: C / C++ Native Engine

Compile the native C-ABI shared library with `cargo build --release -p onp-ffi`. Include `onp.h` and link against `onp_ffi`:

```cpp
#include <iostream>
#include <vector>
#include "onp.h"

int main() {
    // 1. Allocate sessions
    OnpSession* client = onp_session_new_client();
    OnpSession* server = onp_session_new_server();

    // 2. Perform 3-step handshake
    std::vector<uint8_t> syn(256), ack(256);
    size_t syn_len = 0, ack_len = 0;

    onp_session_create_handshake_syn(client, syn.data(), syn.size(), &syn_len);
    onp_session_process_handshake_syn(server, syn.data(), syn_len, ack.data(), ack.size(), &ack_len);
    onp_session_process_handshake_ack(client, ack.data(), ack_len);

    // 3. Encrypt application payload
    std::string msg = "Encrypted packet from C++ engine";
    std::vector<uint8_t> frame(msg.size() + onp_overhead_size());
    size_t frame_len = 0;
    onp_session_encrypt(client, ONP_OPCODE_LOBBY_JOIN, (const uint8_t*)msg.data(), msg.size(), frame.data(), frame.size(), &frame_len);

    // 4. Decrypt and verify payload
    std::vector<uint8_t> decrypted(frame_len);
    size_t dec_len = 0;
    uint16_t opcode = 0;
    onp_session_decrypt(server, frame.data(), frame_len, &opcode, decrypted.data(), decrypted.size(), &dec_len);

    std::cout << "Decrypted (" << dec_len << " bytes): " << std::string((char*)decrypted.data(), dec_len) << std::endl;

    // 5. Clean up memory
    onp_session_destroy(client);
    onp_session_destroy(server);
    return 0;
}
```

See the [C and C++ Integration Guide](docs/03-guides/cpp-integration.md) for full details, socket loops, and Unreal Engine setup.

---

## Cryptographic Primitives

| Purpose | Algorithm |
| :--- | :--- |
| Key agreement | X25519 (RFC 7748) |
| Server verification (opt-in) | Ed25519 (RFC 8032) |
| Key derivation | HKDF-SHA256 (RFC 5869) |
| Packet encryption | ChaCha20-Poly1305 (RFC 8439) |
| Opcode mapping | HMAC-SHA256 |

---

## Building and Testing

```bash
# Rust and C libraries
cd rust
cargo test --workspace
cargo bench -p onp-core --bench protocol

# TypeScript SDK
cd typescript
npm ci
npm test
```

---

## Documentation

- [Protocol Specification (RFC v1.0.0)](docs/01-architecture/protocol-specification.md)
- [Cryptographic Handshake & Key Derivation](docs/01-architecture/handshake-flow.md)
- [Session State Machine & Memory Zeroization](docs/01-architecture/state-machine.md)
- [Threat Model & DPI Defense](docs/02-security-and-crypto/threat-model.md)
- [Cryptographic Primitives Reference](docs/02-security-and-crypto/cryptographic-primitives.md)
- [Polymorphic Rolling Opcodes Guide](docs/02-security-and-crypto/polymorphic-opcodes.md)
- [Anti-Replay Sliding Window Filter](docs/02-security-and-crypto/anti-replay-window.md)
- [ONP vs. HTTPS: Security & Trade-Offs](docs/02-security-and-crypto/onp-vs-https.md)
- [C and C++ Integration Guide](docs/03-guides/cpp-integration.md)
- [Mobile Integration Guide (Android, iOS, Flutter, React Native)](docs/03-guides/mobile-integration.md)
- [Rust Integration Guide](docs/03-guides/getting-started-rust.md)
- [TypeScript & JavaScript Guide](docs/03-guides/getting-started-typescript.md)
- [Python Integration Guide](docs/03-guides/python-integration.md)
- [C# / .NET & Unity Guide](docs/03-guides/csharp-dotnet.md)
- [Go Integration Guide](docs/03-guides/golang-integration.md)
- [Multi-Platform Deployment Guide](docs/03-guides/platforms.md)
- [Universal Wire Tunnel Design (planned)](docs/03-guides/universal-wire-tunnel.md)
- [Verifying the Server](docs/03-guides/server-verification.md)
- [Error Handling & Resilience](docs/03-guides/error-handling.md)
- [Performance & Overhead Benchmarks](docs/04-benchmarks/performance-comparison.md)
- [Frequently Asked Questions (FAQ)](docs/05-faq.md)

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
