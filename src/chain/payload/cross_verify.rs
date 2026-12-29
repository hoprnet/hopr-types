//! Cross-verification tests comparing the full signed EIP-1559 bytes produced by the
//! alloy-backed `bindings_based` implementation against the manual `static_based` one.
//!
//! These tests run unconditionally: `hopr-bindings` is a dev-dependency so both
//! implementations are always compiled during `cargo test`, regardless of whether the
//! `use-bindings` production feature is active.

#![cfg(test)]

use multiaddr::Multiaddr;
use std::str::FromStr;

use hopr_bindings::{
    exports::alloy::{
        consensus::{Transaction, TxEnvelope},
        eips::eip2718::Decodable2718,
        sol_types::SolCall,
    },
    hopr_channels::HoprChannels::redeemTicketCall,
};

use crate::chain::payload::tests::{
    CONTRACT_ADDRS_JSON, PRIVATE_KEY_1, PRIVATE_KEY_2, REDEEMABLE_TICKET,
};
use crate::chain::payload::{
    CurvyErc777Payload, CurvyNote, Erc777Payload, GasEstimation, PayloadGenerator,
    SignableTransaction, bindings_based, static_based,
};
use crate::crypto::prelude::*;
use crate::internal::prelude::*;
use crate::internal::tickets::REDEEM_CALL_SELECTOR;
use crate::primitive::prelude::*;

lazy_static::lazy_static! {
    // bindings_based always uses hopr_bindings::ContractAddresses (available as dev-dep).
    static ref B_ADDRS: hopr_bindings::ContractAddresses = serde_json::from_str(CONTRACT_ADDRS_JSON).unwrap();
    // static_based uses crate::chain::ContractAddresses (local struct when not use-bindings).
    static ref S_ADDRS: crate::chain::ContractAddresses = serde_json::from_str(CONTRACT_ADDRS_JSON).unwrap();
    // Shared Safe module address used across all `SafePayloadGenerator` tests below.
    static ref MODULE: Address = [1u8; Address::SIZE].into();
}

fn basic_gens(
    key: &ChainKeypair,
) -> (
    bindings_based::BasicPayloadGenerator,
    static_based::BasicPayloadGenerator,
) {
    (
        bindings_based::BasicPayloadGenerator::new(key.into(), *B_ADDRS),
        static_based::BasicPayloadGenerator::new(key.into(), *S_ADDRS),
    )
}

fn safe_gens(
    key: &ChainKeypair,
) -> (
    bindings_based::SafePayloadGenerator,
    static_based::SafePayloadGenerator,
) {
    (
        bindings_based::SafePayloadGenerator::new(key, *B_ADDRS, *MODULE),
        static_based::SafePayloadGenerator::new(key, *S_ADDRS, *MODULE),
    )
}

fn decode(signed: &[u8]) -> TxEnvelope {
    TxEnvelope::decode_2718(&mut &signed[..]).expect("signed transaction must decode")
}

macro_rules! assert_signed_eq {
    ($label:expr, $tx_b:expr, $tx_s:expr, $nonce:expr, $chain_id:expr, $key:expr, $gas:expr) => {{
        let b = $tx_b
            .sign_and_encode_to_eip2718($nonce, $chain_id, None, $key)
            .await
            .expect(concat!($label, ": bindings sign failed"));
        let s = $tx_s
            .sign_and_encode_to_eip2718($nonce, $chain_id, None, $key)
            .await
            .expect(concat!($label, ": static sign failed"));
        assert_eq!(
            b,
            s,
            "{}: signed transaction mismatch\n  bindings: {}\n  static  : {}",
            $label,
            const_hex::encode(&*b),
            const_hex::encode(&*s),
        );
        assert_eq!(decode(&b).gas_limit(), $gas, "{}: gas limit", $label);
    }};
}

#[test]
fn redeem_call_selector_matches_bindings() {
    assert_eq!(REDEEM_CALL_SELECTOR, redeemTicketCall::SELECTOR);
}

#[tokio::test]
async fn announce_basic() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let kb = KeyBinding::new(
        (&key).into(),
        &OffchainKeypair::from_secret(&PRIVATE_KEY_1)?,
    );
    let ma = Multiaddr::from_str("/ip4/1.2.3.4/tcp/56")?;
    let ad = AnnouncementData::new(kb, Some(ma))?;

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "announce_basic",
        b_gen.announce(ad.clone(), 100_u32.into())?,
        s_gen.announce(ad, 100_u32.into())?,
        2,
        1,
        &key,
        750_000
    );
    Ok(())
}

#[tokio::test]
async fn announce_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let kb = KeyBinding::new(
        (&key).into(),
        &OffchainKeypair::from_secret(&PRIVATE_KEY_1)?,
    );
    let ma = Multiaddr::from_str("/ip4/5.6.7.8/tcp/99")?;
    let ad = AnnouncementData::new(kb, Some(ma))?;

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "announce_safe",
        b_gen.announce(ad.clone(), 0_u32.into())?,
        s_gen.announce(ad, 0_u32.into())?,
        1,
        1,
        &key,
        750_000
    );
    Ok(())
}

#[tokio::test]
async fn redeem_ticket_basic() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_2)?;
    let ticket = *REDEEMABLE_TICKET;

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "redeem_ticket_basic",
        b_gen.redeem_ticket(ticket)?,
        s_gen.redeem_ticket(ticket)?,
        1,
        1,
        &key,
        450_000
    );
    Ok(())
}

#[tokio::test]
async fn redeem_ticket_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_2)?;
    let ticket = *REDEEMABLE_TICKET;

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "redeem_ticket_safe",
        b_gen.redeem_ticket(ticket)?,
        s_gen.redeem_ticket(ticket)?,
        2,
        1,
        &key,
        450_000
    );
    Ok(())
}

#[tokio::test]
async fn withdraw_basic() -> anyhow::Result<()> {
    let key_alice = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let key_bob = ChainKeypair::from_secret(&PRIVATE_KEY_2)?;

    let (b_gen, s_gen) = basic_gens(&key_alice);

    assert_signed_eq!(
        "withdraw_basic",
        b_gen.transfer((&key_bob).into(), HoprBalance::from(100))?,
        s_gen.transfer((&key_bob).into(), HoprBalance::from(100))?,
        1,
        1,
        &key_bob,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn withdraw_safe() -> anyhow::Result<()> {
    let key_alice = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let key_bob = ChainKeypair::from_secret(&PRIVATE_KEY_2)?;

    let (b_gen, s_gen) = safe_gens(&key_alice);

    assert_signed_eq!(
        "withdraw_safe",
        b_gen.transfer((&key_bob).into(), HoprBalance::from(100))?,
        s_gen.transfer((&key_bob).into(), HoprBalance::from(100))?,
        2,
        1,
        &key_bob,
        300_000
    );
    Ok(())
}

/// A Curvy direct shield with full-width words, so no field can pass by being zero-padded alike.
fn direct_shield() -> Erc777Payload {
    Erc777Payload::Curvy(CurvyErc777Payload::DirectShield {
        aggregator: [0xcc; Address::SIZE].into(),
        note: CurvyNote {
            owner_hash: U256::from_big_endian(&[0x11; 32]),
            token: U256::from_big_endian(&[0x22; 32]),
            amount: U256::from_big_endian(&[0x33; 32]),
            ephemeral_key: [
                U256::from_big_endian(&[0x44; 32]),
                U256::from_big_endian(&[0x55; 32]),
            ],
            view_tag: 0xabcd,
        },
    })
}

#[tokio::test]
async fn send_erc777_basic() -> anyhow::Result<()> {
    let key_alice = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let key_bob = ChainKeypair::from_secret(&PRIVATE_KEY_2)?;

    let (b_gen, s_gen) = basic_gens(&key_alice);

    assert_signed_eq!(
        "send_erc777_basic",
        b_gen.send_erc777((&key_bob).into(), HoprBalance::from(100), &direct_shield())?,
        s_gen.send_erc777((&key_bob).into(), HoprBalance::from(100), &direct_shield())?,
        1,
        1,
        &key_alice,
        500_000
    );
    Ok(())
}

#[tokio::test]
async fn send_erc777_safe() -> anyhow::Result<()> {
    let key_alice = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let key_bob = ChainKeypair::from_secret(&PRIVATE_KEY_2)?;

    let (b_gen, s_gen) = safe_gens(&key_alice);

    assert_signed_eq!(
        "send_erc777_safe",
        b_gen.send_erc777((&key_bob).into(), HoprBalance::from(100), &direct_shield())?,
        s_gen.send_erc777((&key_bob).into(), HoprBalance::from(100), &direct_shield())?,
        2,
        1,
        &key_alice,
        500_000
    );
    Ok(())
}

#[tokio::test]
async fn fund_channel() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let dest: Address = [0xab; Address::SIZE].into();

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "fund_channel",
        b_gen.fund_channel(dest, HoprBalance::from(1000))?,
        s_gen.fund_channel(dest, HoprBalance::from(1000))?,
        5,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn fund_channel_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let dest: Address = [0xab; Address::SIZE].into();

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "fund_channel_safe",
        b_gen.fund_channel(dest, HoprBalance::from(1000))?,
        s_gen.fund_channel(dest, HoprBalance::from(1000))?,
        5,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn close_incoming_channel() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let source: Address = [0xcd; Address::SIZE].into();

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "close_incoming",
        b_gen.close_incoming_channel(source)?,
        s_gen.close_incoming_channel(source)?,
        3,
        1,
        &key,
        350_000
    );
    Ok(())
}

#[tokio::test]
async fn initiate_outgoing_channel_closure() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let dest: Address = [0xef; Address::SIZE].into();

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "initiate_closure",
        b_gen.initiate_outgoing_channel_closure(dest)?,
        s_gen.initiate_outgoing_channel_closure(dest)?,
        4,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn cross_verify_finalize_outgoing_channel_closure() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let dest: Address = [0xef; Address::SIZE].into();

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "finalize_closure",
        b_gen.finalize_outgoing_channel_closure(dest)?,
        s_gen.finalize_outgoing_channel_closure(dest)?,
        4,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn cross_verify_register_safe_by_node() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let safe: Address = [0x55; Address::SIZE].into();

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "register_safe",
        b_gen.register_safe_by_node(safe)?,
        s_gen.register_safe_by_node(safe)?,
        7,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn approve_basic() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let spender: Address = [0x11; Address::SIZE].into();

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "approve_basic",
        b_gen.approve(spender, HoprBalance::from(1000))?,
        s_gen.approve(spender, HoprBalance::from(1000))?,
        9,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn approve_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let spender: Address = [0x11; Address::SIZE].into();

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "approve_safe",
        b_gen.approve(spender, HoprBalance::from(1000))?,
        s_gen.approve(spender, HoprBalance::from(1000))?,
        10,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn withdraw_xdai_basic() -> anyhow::Result<()> {
    let key_alice = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let key_bob = ChainKeypair::from_secret(&PRIVATE_KEY_2)?;

    let (b_gen, s_gen) = basic_gens(&key_alice);

    assert_signed_eq!(
        "withdraw_xdai_basic",
        b_gen.transfer((&key_bob).into(), XDaiBalance::from(100))?,
        s_gen.transfer((&key_bob).into(), XDaiBalance::from(100))?,
        11,
        1,
        &key_bob,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn withdraw_xdai_safe() -> anyhow::Result<()> {
    let key_alice = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let key_bob = ChainKeypair::from_secret(&PRIVATE_KEY_2)?;

    let (b_gen, s_gen) = safe_gens(&key_alice);

    assert_signed_eq!(
        "withdraw_xdai_safe",
        b_gen.transfer((&key_bob).into(), XDaiBalance::from(100))?,
        s_gen.transfer((&key_bob).into(), XDaiBalance::from(100))?,
        12,
        1,
        &key_bob,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn close_incoming_channel_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let source: Address = [0xcd; Address::SIZE].into();

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "close_incoming_safe",
        b_gen.close_incoming_channel(source)?,
        s_gen.close_incoming_channel(source)?,
        13,
        1,
        &key,
        350_000
    );
    Ok(())
}

#[tokio::test]
async fn initiate_outgoing_channel_closure_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let dest: Address = [0xef; Address::SIZE].into();

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "initiate_closure_safe",
        b_gen.initiate_outgoing_channel_closure(dest)?,
        s_gen.initiate_outgoing_channel_closure(dest)?,
        14,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn finalize_outgoing_channel_closure_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let dest: Address = [0xef; Address::SIZE].into();

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "finalize_closure_safe",
        b_gen.finalize_outgoing_channel_closure(dest)?,
        s_gen.finalize_outgoing_channel_closure(dest)?,
        15,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn register_safe_by_node_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let safe: Address = [0x55; Address::SIZE].into();

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "register_safe_safe",
        b_gen.register_safe_by_node(safe)?,
        s_gen.register_safe_by_node(safe)?,
        16,
        1,
        &key,
        300_000
    );
    Ok(())
}

#[tokio::test]
async fn deploy_safe_without_node() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let admins: Vec<Address> = vec![[0x22; Address::SIZE].into(), [0x33; Address::SIZE].into()];
    let nonce = [0x44u8; 32];

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "deploy_safe_without_node",
        b_gen.deploy_safe(HoprBalance::from(1000), &admins, false, nonce)?,
        s_gen.deploy_safe(HoprBalance::from(1000), &admins, false, nonce)?,
        17,
        1,
        &key,
        2_000_000
    );
    Ok(())
}

#[tokio::test]
async fn deploy_safe_with_node() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let admins: Vec<Address> = vec![[0x22; Address::SIZE].into(), [0x33; Address::SIZE].into()];
    let nonce = [0x44u8; 32];

    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "deploy_safe_with_node",
        b_gen.deploy_safe(HoprBalance::from(1000), &admins, true, nonce)?,
        s_gen.deploy_safe(HoprBalance::from(1000), &admins, true, nonce)?,
        18,
        1,
        &key,
        2_000_000
    );
    Ok(())
}

#[tokio::test]
async fn deregister_node_by_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;

    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "deregister_node",
        b_gen.deregister_node_by_safe()?,
        s_gen.deregister_node_by_safe()?,
        8,
        1,
        &key,
        500_000
    );
    Ok(())
}

#[tokio::test]
async fn register_service_safe_with_burn() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let service_type = ServiceType::from_str("gvpn:exit")?;
    let metadata = ServiceMetadata::try_from(br#"{\"endpoint\":\"1.2.3.4:443\"}"#.to_vec())?;
    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "register_service_safe_with_burn",
        b_gen.register_service(service_type, metadata.clone(), HoprBalance::from(100))?,
        s_gen.register_service(service_type, metadata, HoprBalance::from(100))?,
        19,
        1,
        &key,
        2_600_000
    );
    Ok(())
}

#[tokio::test]
async fn update_service_safe_without_burn() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let service_type = ServiceType::from_str("gvpn:exit")?;
    let metadata = ServiceMetadata::try_from(b"updated".to_vec())?;
    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "update_service_safe_without_burn",
        b_gen.update_service(service_type, metadata.clone(), HoprBalance::zero())?,
        s_gen.update_service(service_type, metadata, HoprBalance::zero())?,
        20,
        1,
        &key,
        2_500_000
    );
    Ok(())
}

#[tokio::test]
async fn deregister_service_safe() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let service_type = ServiceType::from_str("gvpn:exit")?;
    let (b_gen, s_gen) = safe_gens(&key);

    assert_signed_eq!(
        "deregister_service_safe",
        b_gen.deregister_service(service_type)?,
        s_gen.deregister_service(service_type)?,
        21,
        1,
        &key,
        650_000
    );
    Ok(())
}

#[test]
fn paid_service_write_requires_safe_generator() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let service_type = ServiceType::from_str("gvpn:exit")?;
    let metadata = ServiceMetadata::try_from(b"metadata".to_vec())?;
    let (b_gen, s_gen) = basic_gens(&key);

    assert!(
        b_gen
            .register_service(service_type, metadata.clone(), HoprBalance::from(1))
            .is_err()
    );
    assert!(
        s_gen
            .register_service(service_type, metadata, HoprBalance::from(1))
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn service_writes_basic() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let service_type = ServiceType::from_str("gvpn:exit")?;
    let metadata = ServiceMetadata::try_from(b"metadata".to_vec())?;
    let (b_gen, s_gen) = basic_gens(&key);

    assert_signed_eq!(
        "register_service_basic",
        b_gen.register_service(service_type, metadata.clone(), HoprBalance::zero())?,
        s_gen.register_service(service_type, metadata.clone(), HoprBalance::zero())?,
        23,
        1,
        &key,
        2_600_000
    );
    assert_signed_eq!(
        "update_service_basic",
        b_gen.update_service(service_type, metadata.clone(), HoprBalance::zero())?,
        s_gen.update_service(service_type, metadata, HoprBalance::zero())?,
        24,
        1,
        &key,
        2_500_000
    );
    assert_signed_eq!(
        "deregister_service_basic",
        b_gen.deregister_service(service_type)?,
        s_gen.deregister_service(service_type)?,
        25,
        1,
        &key,
        650_000
    );
    Ok(())
}

/// RLP integers must not start with a zero byte, which `r` or `s` does in about 1% of signatures.
#[tokio::test]
async fn signature_with_leading_zero_byte() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let dest: Address = [0xab; Address::SIZE].into();
    let (b_gen, s_gen) = basic_gens(&key);

    // With this key and transaction, nonce 649 gives such an `s` and nonce 33 such an `r`.
    for nonce in [649, 33] {
        assert_signed_eq!(
            "signature_with_leading_zero_byte",
            b_gen.fund_channel(dest, HoprBalance::from(1000))?,
            s_gen.fund_channel(dest, HoprBalance::from(1000))?,
            nonce,
            1,
            &key,
            300_000
        );

        let signed = s_gen
            .fund_channel(dest, HoprBalance::from(1000))?
            .sign_and_encode_to_eip2718(nonce, 1, None, &key)
            .await?;
        let tx = decode(&signed);
        let signature = tx.signature();
        assert!(
            [signature.r(), signature.s()]
                .iter()
                .any(|v| v.to_be_bytes::<32>()[0] == 0),
            "nonce {nonce} no longer gives a leading zero byte"
        );
    }
    Ok(())
}

#[tokio::test]
async fn contract_call() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let to: Address = [0xab; Address::SIZE].into();

    assert_signed_eq!(
        "contract_call",
        bindings_based::contract_call(to, 1000.into(), vec![0, 1, 2]),
        static_based::contract_call(to, 1000.into(), vec![0, 1, 2]),
        22,
        1,
        &key,
        10_000_000
    );
    Ok(())
}

#[tokio::test]
async fn gas_estimation_limit_applies_only_to_requests_without_one() -> anyhow::Result<()> {
    let key = ChainKeypair::from_secret(&PRIVATE_KEY_1)?;
    let to: Address = [0xab; Address::SIZE].into();
    let estimation = GasEstimation {
        gas_limit: 123_456,
        max_fee_per_gas: 7,
        max_priority_fee_per_gas: 3,
    };
    let (b_gen, s_gen) = basic_gens(&key);

    let cases = [
        (
            bindings_based::contract_call(to, 1000.into(), vec![0, 1, 2])
                .sign_and_encode_to_eip2718(1, 1, Some(estimation), &key)
                .await?,
            static_based::contract_call(to, 1000.into(), vec![0, 1, 2])
                .sign_and_encode_to_eip2718(1, 1, Some(estimation), &key)
                .await?,
            123_456,
        ),
        (
            b_gen
                .fund_channel(to, HoprBalance::from(1000))?
                .sign_and_encode_to_eip2718(1, 1, Some(estimation), &key)
                .await?,
            s_gen
                .fund_channel(to, HoprBalance::from(1000))?
                .sign_and_encode_to_eip2718(1, 1, Some(estimation), &key)
                .await?,
            300_000,
        ),
    ];

    for (b, s, gas_limit) in cases {
        assert_eq!(b, s);
        let tx = decode(&b);
        assert_eq!(tx.gas_limit(), gas_limit);
        assert_eq!(tx.max_fee_per_gas(), 7);
        assert_eq!(tx.max_priority_fee_per_gas(), Some(3));
    }
    Ok(())
}
