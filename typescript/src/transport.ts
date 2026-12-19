/**
 * Node.js net.Socket asynchronous transport engine for ONP.
 */

import * as net from 'net';
import { EventEmitter } from 'events';
import { ENVELOPE_HEADER_SIZE, LogicalOpcode } from './constants';
import { EnvelopeHeader } from './framing';
import { ApplicationPacket } from './packet';
import { OnpSession, SessionOptions } from './session';

export class OnpStreamParser extends EventEmitter {
  private buffer: Buffer = Buffer.alloc(0);

  public feed(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);

    while (this.buffer.length >= ENVELOPE_HEADER_SIZE) {
      const header = EnvelopeHeader.decode(this.buffer.subarray(0, ENVELOPE_HEADER_SIZE));
      const totalLen = ENVELOPE_HEADER_SIZE + header.payloadLen;

      if (this.buffer.length < totalLen) {
        break; // Wait for more data
      }

      const frame = this.buffer.subarray(0, totalLen);
      this.buffer = this.buffer.subarray(totalLen);
      this.emit('frame', frame);
    }
  }
}

export class OnpSocket extends EventEmitter {
  public socket: net.Socket;
  public session: OnpSession;
  private parser: OnpStreamParser = new OnpStreamParser();

  constructor(socket: net.Socket, session: OnpSession) {
    super();
    this.socket = socket;
    this.session = session;

    this.parser.on('frame', (frame: Buffer) => {
      try {
        const packet = this.session.decryptPacket(frame);
        this.emit('packet', packet);
      } catch (err) {
        this.reportError(err);
      }
    });

    this.socket.on('data', (chunk) => {
      try {
        this.parser.feed(chunk);
      } catch (err) {
        // A bad header means the stream can no longer be split into frames.
        this.socket.destroy();
        this.reportError(err);
      }
    });
    this.socket.on('close', (hadError) => this.emit('close', hadError));
    this.socket.on('error', (err) => this.reportError(err));
  }

  /**
   * Emits 'error' only when someone is listening. Node throws on an unhandled
   * 'error' event, which would let a remote peer terminate the process.
   */
  private reportError(err: unknown): void {
    if (this.listenerCount('error') > 0) {
      this.emit('error', err);
    }
  }

  public sendPacket(opcode: LogicalOpcode, payload: Uint8Array): void {
    const frame = this.session.encryptPacket(opcode, payload);
    this.socket.write(frame);
  }

  public close(): void {
    this.socket.end();
  }
}

/**
 * Connects to a remote ONP server and establishes an encrypted session.
 * Pass `pinnedHostKey` to authenticate the server. Without it, an active attacker
 * can intercept the connection.
 */
export async function connectOnp(
  host: string,
  port: number,
  options: SessionOptions = {}
): Promise<OnpSocket> {
  return new Promise((resolve, reject) => {
    const session = new OnpSession('client', options);
    const socket = net.createConnection({ host, port });
    const parser = new OnpStreamParser();

    socket.once('error', reject);

    socket.on('connect', () => {
      try {
        const synFrame = session.createHandshakeSyn();
        socket.write(synFrame);
      } catch (err) {
        reject(err);
      }
    });

    const onHandshakeFrame = (frame: Buffer) => {
      try {
        session.processHandshakeAck(frame);
        parser.off('frame', onHandshakeFrame);
        socket.off('data', onData);
        socket.off('error', reject);

        const onpSocket = new OnpSocket(socket, session);
        resolve(onpSocket);
      } catch (err) {
        socket.destroy();
        reject(err);
      }
    };

    const onData = (chunk: Buffer) => {
      try {
        parser.feed(chunk);
      } catch (err) {
        socket.destroy();
        reject(err);
      }
    };
    parser.on('frame', onHandshakeFrame);
    socket.on('data', onData);
  });
}

/**
 * Creates an ONP server that accepts incoming connections and conducts handshakes automatically.
 * Pass `hostKey` to sign handshakes, so that clients can verify this server.
 */
export function createOnpServer(
  onConnection: (socket: OnpSocket) => void,
  options: SessionOptions = {}
): net.Server {
  // Report invalid options now instead of on the first connection.
  new OnpSession('server', options).destroy();

  const server = net.createServer((socket) => {
    const session = new OnpSession('server', options);
    const parser = new OnpStreamParser();

    // Without a listener, a connection reset during the handshake would be thrown.
    const onHandshakeError = () => socket.destroy();
    socket.on('error', onHandshakeError);

    const onHandshakeFrame = (frame: Buffer) => {
      try {
        const ackFrame = session.processHandshakeSyn(frame);
        socket.write(ackFrame);

        parser.off('frame', onHandshakeFrame);
        socket.off('data', onData);

        const onpSocket = new OnpSocket(socket, session);
        socket.off('error', onHandshakeError);
        onConnection(onpSocket);
      } catch (err) {
        socket.destroy();
      }
    };

    const onData = (chunk: Buffer) => {
      try {
        parser.feed(chunk);
      } catch (err) {
        socket.destroy();
      }
    };
    parser.on('frame', onHandshakeFrame);
    socket.on('data', onData);
  });

  return server;
}
