import test from 'node:test';
import * as assert from 'node:assert';
import * as net from 'node:net';
import * as crypto from 'node:crypto';
import { once } from 'node:events';
import {
  EnvelopeHeader,
  Flags,
  LogicalOpcode,
  OpcodeTable,
  OnpSession,
  createOnpServer,
  connectOnp,
  generateHostKeyPair,
  importHostSecretKey,
} from '../index';

test('EnvelopeHeader: encode and decode', () => {
  const header = new EnvelopeHeader(Flags.ENCRYPTED | Flags.HEARTBEAT, 2048);
  const encoded = header.encode();
  const decoded = EnvelopeHeader.decode(encoded);

  assert.strictEqual(decoded.version, 1);
  assert.strictEqual(decoded.flags, Flags.ENCRYPTED | Flags.HEARTBEAT);
  assert.strictEqual(decoded.payloadLen, 2048);
});

test('OpcodeTable: polymorphic mapping and uniqueness across seeds', () => {
  const seedA = new Uint8Array(32).fill(0x11);
  const seedB = new Uint8Array(32).fill(0x22);

  const tableA = new OpcodeTable(seedA);
  const tableB = new OpcodeTable(seedB);

  const physA = tableA.toPhysical(LogicalOpcode.LobbyJoin);
  const physB = tableB.toPhysical(LogicalOpcode.LobbyJoin);

  assert.notStrictEqual(physA, physB, 'Different seeds must produce different physical opcodes');
  assert.strictEqual(tableA.toLogical(physA), LogicalOpcode.LobbyJoin);
  assert.strictEqual(tableB.toLogical(physB), LogicalOpcode.LobbyJoin);
});

test('OnpSession: end-to-end handshake, encryption, and replay protection', () => {
  const client = new OnpSession('client');
  const server = new OnpSession('server');

  // Handshake
  const syn = client.createHandshakeSyn();
  const ack = server.processHandshakeSyn(syn);
  client.processHandshakeAck(ack);

  assert.strictEqual(client.isEstablished(), true);
  assert.strictEqual(server.isEstablished(), true);

  // Client -> Server
  const message = Buffer.from('CLIENT_SECRET_PAYLOAD_1337');
  const frame = client.encryptPacket(LogicalOpcode.AuthToken, message);

  const decrypted = server.decryptPacket(frame);
  assert.strictEqual(decrypted.opcode, LogicalOpcode.AuthToken);
  assert.deepStrictEqual(decrypted.data, message);

  // Replay protection: replaying the same frame must throw
  assert.throws(() => {
    server.decryptPacket(frame);
  }, /Replay attack detected/);

  // Server -> Client
  const reply = Buffer.from('SERVER_TOKEN_RESPONSE_8888');
  const replyFrame = server.encryptPacket(LogicalOpcode.AuthResult, reply);

  const clientReceived = client.decryptPacket(replyFrame);
  assert.strictEqual(clientReceived.opcode, LogicalOpcode.AuthResult);
  assert.deepStrictEqual(clientReceived.data, reply);
});

test('OnpSession: Window-Jumping DoS resistance (Adversarial Security Test)', () => {
  const client = new OnpSession('client');
  const server = new OnpSession('server');

  const syn = client.createHandshakeSyn();
  const ack = server.processHandshakeSyn(syn);
  client.processHandshakeAck(ack);

  // Packet 1 (valid, seq 1)
  const f1 = client.encryptPacket(LogicalOpcode.SysPing, Buffer.from('PING_1'));
  const p1 = server.decryptPacket(f1);
  assert.strictEqual(p1.opcode, LogicalOpcode.SysPing);

  // Attacker crafts unauthenticated forged packet with sequence 1,000,000
  // Nonce with seq 1,000,000 + random forged ciphertext & MAC tag
  const forgedNonce = Buffer.alloc(12);
  forgedNonce.writeBigUInt64LE(1000000n, 4);
  const forgedPayload = Buffer.concat([forgedNonce, Buffer.alloc(32).fill(0xAA)]);
  const forgedHeader = new EnvelopeHeader(Flags.ENCRYPTED, forgedPayload.length);
  const forgedFrame = Buffer.concat([Buffer.from(forgedHeader.encode()), forgedPayload]);

  // Forged packet MUST fail cryptographic authentication
  assert.throws(() => {
    server.decryptPacket(forgedFrame);
  });

  // Legitimate Packet 2 (seq 2) MUST still succeed (window was not poisoned)
  const f2 = client.encryptPacket(LogicalOpcode.SysPing, Buffer.from('PING_2'));
  const p2 = server.decryptPacket(f2);
  assert.strictEqual(p2.opcode, LogicalOpcode.SysPing);
  assert.deepStrictEqual(p2.data, Buffer.from('PING_2'));
});

test('OnpSession: destroy() zeroizes keys and resets state', () => {
  const client = new OnpSession('client');
  const server = new OnpSession('server');

  const syn = client.createHandshakeSyn();
  const ack = server.processHandshakeSyn(syn);
  client.processHandshakeAck(ack);

  assert.strictEqual(client.isEstablished(), true);
  client.destroy();
  assert.strictEqual(client.isEstablished(), false);

  assert.throws(() => {
    client.encryptPacket(LogicalOpcode.SysPing, Buffer.from('TEST'));
  }, /Session is not established/);
});

test('OnpSocket: live TCP client-server round-trip', async () => {
  let serverSocketReady: any = null;

  const server = createOnpServer((onpSocket) => {
    serverSocketReady = onpSocket;
    onpSocket.on('packet', (packet) => {
      if (packet.opcode === LogicalOpcode.SysPing) {
        onpSocket.sendPacket(LogicalOpcode.SysPong, packet.data);
      }
    });
  });

  await new Promise<void>((res) => server.listen(0, '127.0.0.1', () => res()));
  const port = (server.address() as any).port;

  const clientSocket = await connectOnp('127.0.0.1', port);

  const pongReceived = new Promise<Buffer>((resolve) => {
    clientSocket.on('packet', (packet) => {
      if (packet.opcode === LogicalOpcode.SysPong) {
        resolve(packet.data);
      }
    });
  });

  clientSocket.sendPacket(LogicalOpcode.SysPing, Buffer.from('PING_FROM_NODE_CLIENT'));
  const pongData = await pongReceived;
  assert.strictEqual(pongData.toString(), 'PING_FROM_NODE_CLIENT');

  clientSocket.close();
  if (serverSocketReady) serverSocketReady.close();
  server.close();
});

test('createOnpServer: survives malformed data before the handshake', { timeout: 5000 }, async () => {
  const server = createOnpServer(() => {});
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', () => res()));
  const port = (server.address() as net.AddressInfo).port;

  const bad = net.connect(port, '127.0.0.1');
  bad.on('error', () => {});
  bad.resume();
  bad.write('GET / HTTP/1.1\r\n\r\n');
  await once(bad, 'close');

  // The server must still accept a legitimate client.
  const client = await connectOnp('127.0.0.1', port);
  assert.strictEqual(client.session.isEstablished(), true);
  client.close();
  server.close();
});

test('OnpSocket: malformed data after the handshake closes only that connection', { timeout: 5000 }, async () => {
  // No 'error' listener is attached to the server-side socket on purpose.
  const server = createOnpServer(() => {});
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', () => res()));
  const port = (server.address() as net.AddressInfo).port;

  const bad = await connectOnp('127.0.0.1', port);
  bad.on('error', () => {});
  const closed = once(bad, 'close');
  bad.socket.write('this is not an ONP frame');
  await closed;

  const client = await connectOnp('127.0.0.1', port);
  assert.strictEqual(client.session.isEstablished(), true);
  client.close();
  server.close();
});

test('connectOnp: rejects when the server replies with malformed data', { timeout: 5000 }, async () => {
  const server = net.createServer((socket) => {
    socket.on('error', () => {});
    socket.resume();
    socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
  });
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', () => res()));
  const port = (server.address() as net.AddressInfo).port;

  await assert.rejects(connectOnp('127.0.0.1', port), /Invalid protocol magic/);
  server.close();
});

test('Host key: verifies the server and rejects wrong or missing signatures', () => {
  const host = generateHostKeyPair();
  const handshake = (client: OnpSession, server: OnpSession) =>
    client.processHandshakeAck(server.processHandshakeSyn(client.createHandshakeSyn()));
  const pinned = () => new OnpSession('client', { pinnedHostKey: host.publicKey });

  const client = pinned();
  const server = new OnpSession('server', { hostKey: host.secretKey });
  handshake(client, server);
  const frame = client.encryptPacket(LogicalOpcode.SysPing, Buffer.from('ok'));
  assert.strictEqual(server.decryptPacket(frame).data.toString(), 'ok');

  const wrong = pinned();
  assert.throws(
    () => handshake(wrong, new OnpSession('server', { hostKey: generateHostKeyPair().secretKey })),
    /does not match the pinned host key/
  );
  assert.strictEqual(wrong.isEstablished(), false);

  const unsigned = pinned();
  assert.throws(() => handshake(unsigned, new OnpSession('server')), /did not sign the handshake/);
  assert.strictEqual(unsigned.isEstablished(), false);

  // A client without a pinned key still connects to a signing server.
  handshake(new OnpSession('client'), new OnpSession('server', { hostKey: host.secretKey }));
});

test('Host key: a relay cannot reuse a genuine signature', () => {
  const host = generateHostKeyPair();
  const client = new OnpSession('client', { pinnedHostKey: host.publicKey });
  const syn = client.createHandshakeSyn();

  const server = new OnpSession('server', { hostKey: host.secretKey });
  const genuine = server.processHandshakeSyn(new OnpSession('client').createHandshakeSyn());
  assert.throws(() => client.processHandshakeAck(genuine), /does not match/);

  const forged = Buffer.concat([
    new OnpSession('server').processHandshakeSyn(syn),
    genuine.subarray(genuine.length - 64),
  ]);
  forged.writeUInt32LE(112, 4);
  assert.throws(() => client.processHandshakeAck(forged), /does not match/);
  assert.strictEqual(client.isEstablished(), false);
});

test('Host key: invalid options fail instead of disabling verification', async () => {
  const missing = { pinnedHostKey: undefined };
  assert.throws(() => new OnpSession('client', missing), /32-byte/);
  await assert.rejects(connectOnp('127.0.0.1', 1, missing), /32-byte/);
  assert.throws(() => createOnpServer(() => {}, { hostKey: Buffer.alloc(31) }), /32-byte/);
  assert.throws(() => new OnpSession('server', { pinnedHostKey: Buffer.alloc(32) }), /only valid for a client/);
});

test('Host key: signature matches the Rust test vector', () => {
  const transcript = Buffer.from(Array.from({ length: 96 }, (_, i) => i));
  const signature = crypto.sign(null, transcript, importHostSecretKey(Buffer.alloc(32, 7)));
  assert.strictEqual(signature.toString('hex'), '0a7dc1c9f653c02d6965919a4869b66d188fc0c01e325b9f0490794020a061bfffd48dfcc3013dd21d64dc3582e84b9a507974360c0b57d218d792ffa5d03509');
});

test('Host key: live TCP connection verifies the server', { timeout: 5000 }, async () => {
  const host = generateHostKeyPair();
  const server = createOnpServer(() => {}, { hostKey: host.secretKey });
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', () => res()));
  const port = (server.address() as net.AddressInfo).port;

  const client = await connectOnp('127.0.0.1', port, { pinnedHostKey: host.publicKey });
  assert.strictEqual(client.session.isEstablished(), true);
  client.close();

  await assert.rejects(
    connectOnp('127.0.0.1', port, { pinnedHostKey: generateHostKeyPair().publicKey }),
    /does not match the pinned host key/
  );
  server.close();
});
