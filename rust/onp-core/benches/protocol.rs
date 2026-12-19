//! Microbenchmarks for the protocol core. Run with: cargo bench -p onp-core

use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use onp_core::crypto::{decrypt_aead, encrypt_aead};
use onp_core::{flags, AntiReplayWindow, EnvelopeHeader, LogicalOpcode, OnpSession, OpcodeTable};

fn framing(c: &mut Criterion) {
    let header = EnvelopeHeader::new(flags::ENCRYPTED, 1024);
    let bytes = header.encode();
    c.bench_function("envelope_encode", |b| b.iter(|| black_box(&header).encode()));
    c.bench_function("envelope_decode", |b| {
        b.iter(|| EnvelopeHeader::decode(black_box(&bytes)).unwrap())
    });
}

fn opcodes(c: &mut Criterion) {
    let seed = [0x42u8; 32];
    c.bench_function("opcode_table_setup", |b| b.iter(|| OpcodeTable::from_seed(black_box(&seed))));
}

fn aead(c: &mut Criterion) {
    let (key, nonce, aad, plaintext) = ([1u8; 32], [2u8; 12], [3u8; 8], [4u8; 1024]);
    let sealed = encrypt_aead(&key, &nonce, &aad, &plaintext).unwrap();

    let mut group = c.benchmark_group("aead_1kb");
    group.throughput(Throughput::Bytes(plaintext.len() as u64));
    group.bench_function("encrypt", |b| {
        b.iter(|| encrypt_aead(&key, &nonce, &aad, black_box(&plaintext)).unwrap())
    });
    group.bench_function("decrypt", |b| {
        b.iter(|| decrypt_aead(&key, &nonce, &aad, black_box(&sealed)).unwrap())
    });
    group.finish();
}

fn session(c: &mut Criterion) {
    c.bench_function("replay_window", |b| {
        let mut window = AntiReplayWindow::new();
        let mut sequence = 0u64;
        b.iter(|| {
            sequence += 1;
            window.check_and_update(black_box(sequence))
        })
    });

    c.bench_function("handshake_both_sides", |b| {
        b.iter_batched(
            || (OnpSession::new_client(), OnpSession::new_server()),
            |(mut client, mut server)| {
                let syn = client.create_handshake_syn().unwrap();
                let ack = server.process_handshake_syn(&syn).unwrap();
                client.process_handshake_ack(&ack).unwrap();
                (client, server)
            },
            BatchSize::SmallInput,
        )
    });

    c.bench_function("packet_encrypt_1kb", |b| {
        let (mut client, mut server) = (OnpSession::new_client(), OnpSession::new_server());
        let syn = client.create_handshake_syn().unwrap();
        let ack = server.process_handshake_syn(&syn).unwrap();
        client.process_handshake_ack(&ack).unwrap();
        let payload = [5u8; 1024];
        b.iter(|| client.encrypt_packet(LogicalOpcode::RpcCall, black_box(&payload)).unwrap())
    });
}

criterion_group!(benches, framing, opcodes, aead, session);
criterion_main!(benches);
