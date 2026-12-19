# Verifying the Server

By default, ONP encrypts traffic but does not check who is at the other end. An active attacker can sit in the middle and read everything. To prevent this, give the server an Ed25519 host key and pin its public key in the client.

Both keys are 32 raw bytes and work across the Rust, TypeScript, and C libraries.

## TypeScript

Generate a key pair once. Keep the secret key on the server and ship the public key with your client:

```typescript
import { generateHostKeyPair } from '@opela-team/onp';

const { secretKey, publicKey } = generateHostKeyPair();
```

```typescript
const server = createOnpServer(onConnection, { hostKey: secretKey });
const socket = await connectOnp(host, port, { pinnedHostKey: publicKey });
```

## Rust

```rust
let host = onp_core::HostKeyPair::generate();

let server = OnpTcpConnection::accept_with_host_key(stream, &host.secret).await?;
let client = OnpTcpConnection::connect_verified(addr, &host.public).await?;
```

## C / C++

```c
uint8_t secret[ONP_HOST_KEY_SIZE], public_key[ONP_HOST_KEY_SIZE];
onp_host_key_generate(secret, public_key);

onp_session_set_host_key(server, secret);           /* before processing the SYN */
onp_session_set_pinned_host_key(client, public_key); /* before creating the SYN */
```

A failed check returns `ONP_ERR_HOST_VERIFICATION`. The signed ACK frame is 120 bytes instead of 56.

## Compatibility

| Client | Server without a host key | Server with a host key |
| :--- | :--- | :--- |
| Older SDK, or no pinned key | Connects, unverified | Connects, unverified |
| Pinned key | Rejected | Connects, verified |

Upgrade servers first, then release clients with the pinned key.

## Limits

- Only the server is verified. Authenticate users at the application level, for example with a token sent after the handshake.
- Distribute the public key through a trusted channel, such as inside your signed application.
- Changing the host key requires updating the pinned key in clients.
