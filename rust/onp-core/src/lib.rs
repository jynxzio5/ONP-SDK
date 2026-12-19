//! # Opela Nexus Protocol (ONP) Core
//!
//! A zero-knowledge, high-speed binary wire protocol engineered for Opela Nexus.
//! Features:
//! - Total packet confidentiality with ChaCha20-Poly1305 AEAD.
//! - Ephemeral Diffie-Hellman Key Exchange (Curve25519) + HKDF-SHA256.
//! - Polymorphic rolling opcodes derived from session seeds.
//! - Monotonic sequence numbering and 64-bit sliding window anti-replay protection.

pub mod constants;
pub mod crypto;
pub mod errors;
pub mod framing;
pub mod opcode;
pub mod packet;
pub mod session;

pub use constants::{flags, LogicalOpcode, PROTOCOL_MAGIC, PROTOCOL_VERSION};
pub use crypto::HostKeyPair;
pub use errors::{OnpError, OnpResult};
pub use framing::{EnvelopeHeader, construct_nonce, extract_sequence};
pub use opcode::OpcodeTable;
pub use packet::{ApplicationPacket, HandshakeAck, HandshakeSyn};
pub use session::{AntiReplayWindow, OnpSession, SessionRole, SessionState};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_encode_decode() {
        let original = EnvelopeHeader::new(flags::ENCRYPTED | flags::HEARTBEAT, 1024);
        let encoded = original.encode();
        let decoded = EnvelopeHeader::decode(&encoded).expect("Decode should succeed");
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_polymorphic_opcode_uniqueness() {
        let seed1 = [0x42u8; 32];
        let seed2 = [0x99u8; 32];

        let mut table1 = OpcodeTable::from_seed(&seed1);
        let mut table2 = OpcodeTable::from_seed(&seed2);

        let phys1 = table1.to_physical(LogicalOpcode::LobbyJoin);
        let phys2 = table2.to_physical(LogicalOpcode::LobbyJoin);

        // Different seeds MUST produce different physical opcodes
        assert_ne!(phys1, phys2);

        // Reverse mapping must perfectly restore the original logical opcode
        assert_eq!(table1.to_logical(phys1).unwrap(), LogicalOpcode::LobbyJoin);
        assert_eq!(table2.to_logical(phys2).unwrap(), LogicalOpcode::LobbyJoin);
    }

    #[test]
    fn test_crypto_tamper_resistance() {
        let mut client = OnpSession::new_client();
        let mut server = OnpSession::new_server();

        // 1. Handshake
        let syn_frame = client.create_handshake_syn().unwrap();
        let ack_frame = server.process_handshake_syn(&syn_frame).unwrap();
        client.process_handshake_ack(&ack_frame).unwrap();

        assert!(client.is_established());
        assert!(server.is_established());

        // 2. Encrypt packet
        let mut frame = client
            .encrypt_packet(LogicalOpcode::SysPing, b"SAFE_PAYLOAD_123")
            .unwrap();

        // 3. Tamper with a single byte in ciphertext
        let last_idx = frame.len() - 1;
        frame[last_idx] ^= 0x01; // flip 1 bit

        // 4. Decrypt must fail authentication
        let result = server.decrypt_packet(&frame);
        assert!(result.is_err());
    }

    #[test]
    fn test_anti_replay_window() {
        let mut client = OnpSession::new_client();
        let mut server = OnpSession::new_server();

        let syn_frame = client.create_handshake_syn().unwrap();
        let ack_frame = server.process_handshake_syn(&syn_frame).unwrap();
        client.process_handshake_ack(&ack_frame).unwrap();

        let frame = client
            .encrypt_packet(LogicalOpcode::LobbyJoin, b"LOBBY_DATA")
            .unwrap();

        // First receive must succeed
        let packet = server.decrypt_packet(&frame).unwrap();
        assert_eq!(packet.opcode, LogicalOpcode::LobbyJoin);
        assert_eq!(packet.data, b"LOBBY_DATA");

        // Replaying the exact same packet must be rejected
        let replay_result = server.decrypt_packet(&frame);
        match replay_result {
            Err(OnpError::ReplayDetected { sequence: 1 }) => (),
            other => panic!("Expected ReplayDetected error, got: {:?}", other),
        }
    }

    #[test]
    fn test_full_bidirectional_session() {
        let mut client = OnpSession::new_client();
        let mut server = OnpSession::new_server();

        // Handshake
        let syn = client.create_handshake_syn().unwrap();
        let ack = server.process_handshake_syn(&syn).unwrap();
        client.process_handshake_ack(&ack).unwrap();

        // Client -> Server
        let client_msg = b"OPELA_CLIENT_REQUEST_TOKEN";
        let c_frame = client.encrypt_packet(LogicalOpcode::AuthToken, client_msg).unwrap();
        let s_received = server.decrypt_packet(&c_frame).unwrap();
        assert_eq!(s_received.opcode, LogicalOpcode::AuthToken);
        assert_eq!(s_received.data, client_msg);

        // Server -> Client
        let server_reply = b"AUTH_SUCCESS_TOKEN_998877";
        let s_frame = server.encrypt_packet(LogicalOpcode::AuthResult, server_reply).unwrap();
        let c_received = client.decrypt_packet(&s_frame).unwrap();
        assert_eq!(c_received.opcode, LogicalOpcode::AuthResult);
        assert_eq!(c_received.data, server_reply);
    }

    #[test]
    fn test_window_jumping_dos_resistance() {
        use crate::constants::NONCE_SIZE;

        let mut client = OnpSession::new_client();
        let mut server = OnpSession::new_server();

        let syn = client.create_handshake_syn().unwrap();
        let ack = server.process_handshake_syn(&syn).unwrap();
        client.process_handshake_ack(&ack).unwrap();

        // Packet 1 (valid, seq 1)
        let f1 = client.encrypt_packet(LogicalOpcode::SysPing, b"PING_1").unwrap();
        let p1 = server.decrypt_packet(&f1).unwrap();
        assert_eq!(p1.opcode, LogicalOpcode::SysPing);

        // Attacker creates unauthenticated forged frame with seq 1,000,000
        let mut forged_nonce = [0u8; NONCE_SIZE];
        forged_nonce[4..12].copy_from_slice(&1_000_000u64.to_le_bytes());

        let mut forged_payload = Vec::new();
        forged_payload.extend_from_slice(&forged_nonce);
        forged_payload.extend_from_slice(&[0xAA; 32]); // Fake ciphertext + tag

        let header = EnvelopeHeader::new(flags::ENCRYPTED, forged_payload.len() as u32);
        let mut forged_frame = Vec::new();
        forged_frame.extend_from_slice(&header.encode());
        forged_frame.extend_from_slice(&forged_payload);

        // Forged frame must fail decryption
        assert!(server.decrypt_packet(&forged_frame).is_err());

        // Legitimate Packet 2 (seq 2) must still succeed (window was NOT poisoned)
        let f2 = client.encrypt_packet(LogicalOpcode::SysPing, b"PING_2").unwrap();
        let p2 = server.decrypt_packet(&f2).unwrap();
        assert_eq!(p2.opcode, LogicalOpcode::SysPing);
        assert_eq!(p2.data, b"PING_2");
    }

    fn handshake(client: &mut OnpSession, server: &mut OnpSession) -> OnpResult<()> {
        let syn = client.create_handshake_syn()?;
        let ack = server.process_handshake_syn(&syn)?;
        client.process_handshake_ack(&ack)
    }

    #[test]
    fn test_host_key_verification() {
        let host = HostKeyPair::generate();

        // Matching key succeeds, and traffic flows.
        let (mut client, mut server) = (OnpSession::new_client(), OnpSession::new_server());
        client.set_pinned_host_key(&host.public).unwrap();
        server.set_host_key(&host.secret).unwrap();
        handshake(&mut client, &mut server).unwrap();
        let frame = client.encrypt_packet(LogicalOpcode::SysPing, b"ok").unwrap();
        assert_eq!(server.decrypt_packet(&frame).unwrap().data, b"ok");

        // A server with a different key is rejected.
        let (mut client, mut server) = (OnpSession::new_client(), OnpSession::new_server());
        client.set_pinned_host_key(&host.public).unwrap();
        server.set_host_key(&HostKeyPair::generate().secret).unwrap();
        assert!(matches!(handshake(&mut client, &mut server), Err(OnpError::HostVerificationFailed(_))));
        assert!(!client.is_established());

        // An unsigned ACK is rejected, so an attacker cannot strip the signature.
        let (mut client, mut server) = (OnpSession::new_client(), OnpSession::new_server());
        client.set_pinned_host_key(&host.public).unwrap();
        assert!(matches!(handshake(&mut client, &mut server), Err(OnpError::HostVerificationFailed(_))));
        assert!(!client.is_established());

        // A client without a pinned key still connects to a signing server.
        let (mut client, mut server) = (OnpSession::new_client(), OnpSession::new_server());
        server.set_host_key(&host.secret).unwrap();
        handshake(&mut client, &mut server).unwrap();
    }

    #[test]
    fn test_host_key_rejects_relay_and_replayed_ack() {
        let host = HostKeyPair::generate();
        let mut client = OnpSession::new_client();
        client.set_pinned_host_key(&host.public).unwrap();
        let syn = client.create_handshake_syn().unwrap();

        // A relay gets a genuine signature for its own handshake with the server.
        let mut relay = OnpSession::new_client();
        let mut server = OnpSession::new_server();
        server.set_host_key(&host.secret).unwrap();
        let relay_syn = relay.create_handshake_syn().unwrap();
        let genuine = server.process_handshake_syn(&relay_syn).unwrap();

        // Forwarding that ACK fails, because it covers the relay's SYN.
        assert!(matches!(client.process_handshake_ack(&genuine), Err(OnpError::HostVerificationFailed(_))));

        // Attaching that signature to the relay's own ACK fails too.
        let mut spoof = OnpSession::new_server();
        let mut forged = spoof.process_handshake_syn(&syn).unwrap();
        forged.extend_from_slice(&genuine[genuine.len() - 64..]);
        forged[4..8].copy_from_slice(&112u32.to_le_bytes());
        assert!(matches!(client.process_handshake_ack(&forged), Err(OnpError::HostVerificationFailed(_))));
        assert!(!client.is_established());
    }

    #[test]
    fn test_host_signature_vector() {
        use ed25519_dalek::{Signer, SigningKey};
        // The TypeScript suite checks the same vector.
        let transcript: Vec<u8> = (0u8..96).collect();
        let syn = HandshakeSyn::decode(&transcript[..48]).unwrap();
        let ack = HandshakeAck::decode(&transcript[48..]).unwrap();
        let built = crypto::handshake_transcript(&syn, &ack);
        assert_eq!(&built[..], &transcript[..]);
        let signature = SigningKey::from_bytes(&[7u8; 32]).sign(&built);
        let hex: String = signature.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "0a7dc1c9f653c02d6965919a4869b66d188fc0c01e325b9f0490794020a061bfffd48dfcc3013dd21d64dc3582e84b9a507974360c0b57d218d792ffa5d03509");
    }

    #[test]
    fn test_session_destroy() {
        let mut client = OnpSession::new_client();
        let mut server = OnpSession::new_server();

        let syn = client.create_handshake_syn().unwrap();
        let ack = server.process_handshake_syn(&syn).unwrap();
        client.process_handshake_ack(&ack).unwrap();

        assert!(client.is_established());
        client.destroy();
        assert!(!client.is_established());

        assert!(client.encrypt_packet(LogicalOpcode::SysPing, b"FAIL").is_err());
    }
}
