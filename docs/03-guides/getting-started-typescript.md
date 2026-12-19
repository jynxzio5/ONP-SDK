# Getting Started with TypeScript & JavaScript

## Installation

Install the official client and server SDK from the public npm registry:

```bash
npm install @opela-team/onp
```

---

## Usage Guide

### 1. Connecting a Client

`connectOnp` opens a TCP connection, completes the handshake, and resolves with an `OnpSocket`:

```typescript
import { connectOnp, LogicalOpcode } from '@opela-team/onp';

async function main() {
  const socket = await connectOnp('127.0.0.1', 9095);

  socket.on('packet', (packet) => {
    console.log('Received:', LogicalOpcode[packet.opcode], packet.data.toString());
  });
  socket.on('error', (err) => console.error('Connection error:', err));
  socket.on('close', () => console.log('Connection closed.'));

  socket.sendPacket(LogicalOpcode.SysPing, Buffer.from('hello'));
}

main().catch(console.error);
```

Payloads are raw bytes. To send objects, serialize them yourself, for example with `Buffer.from(JSON.stringify(value))`.

---

### 2. Running a Server

`createOnpServer` returns a Node.js `net.Server`. The callback runs once for each client that completes the handshake:

```typescript
import { createOnpServer, LogicalOpcode } from '@opela-team/onp';

const server = createOnpServer((socket) => {
  socket.on('packet', (packet) => {
    if (packet.opcode === LogicalOpcode.SysPing) {
      socket.sendPacket(LogicalOpcode.SysPong, packet.data);
    }
  });
  socket.on('error', (err) => console.error('Connection error:', err));
});

server.listen(9095, '127.0.0.1');
```

---

### 3. Using Another Transport

`OnpSession` performs the handshake and encryption without any networking. Use it to carry ONP frames over another transport, such as WebSocket binary messages:

```typescript
import { LogicalOpcode, OnpSession } from '@opela-team/onp';

const client = new OnpSession('client');
const server = new OnpSession('server');

// Send each returned frame to the other side with your own transport.
const syn = client.createHandshakeSyn();
const ack = server.processHandshakeSyn(syn);
client.processHandshakeAck(ack);

const frame = client.encryptPacket(LogicalOpcode.RpcCall, Buffer.from('request'));
const packet = server.decryptPacket(frame);
console.log(packet.data.toString());

client.destroy();
server.destroy();
```

The SDK does not include a WebSocket client, automatic reconnection, or request/response matching.
