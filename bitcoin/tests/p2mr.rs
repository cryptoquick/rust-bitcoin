//! Tests of P2MR (BIP-0360) through the public API.

use bitcoin::p2mr::P2mrControlBlock;
use bitcoin::taproot::TapNodeHash;
use bitcoin::{hex, TaprootLeafBuf};

// From `p2mr_different_version_leaves` in the BIP-0360 construction vectors: a tapscript leaf and
// a leaf of version 0xfa, with their control blocks.
const ROOT: &str = "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef";
const TAPSCRIPT_LEAF: &str = "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac";
const TAPSCRIPT_CONTROL: &str =
    "c1f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a";
const FUTURE_LEAF: &str = "06424950333431";
const FUTURE_CONTROL: &str = "fb8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7";

fn bytes(s: &str) -> Vec<u8> { hex::decode_to_vec(s).unwrap() }

fn root() -> TapNodeHash { TapNodeHash::from_byte_array(bytes(ROOT).try_into().unwrap()) }

fn leaf(s: &str) -> TaprootLeafBuf { TaprootLeafBuf::from_hex_no_length_prefix(s).unwrap() }

#[test]
fn control_block_of_a_leaf_of_another_version_round_trips() {
    let control = P2mrControlBlock::decode(&bytes(FUTURE_CONTROL)).unwrap();
    assert_eq!(control.serialize(), bytes(FUTURE_CONTROL));
    assert_eq!(control.size(), bytes(FUTURE_CONTROL).len());
}

#[test]
fn leaf_of_another_version_is_verified_with_its_version() {
    let control = P2mrControlBlock::decode(&bytes(FUTURE_CONTROL)).unwrap();
    control.verify_script_in_merkle_root_path(&leaf(FUTURE_LEAF), root());
}

#[test]
#[should_panic(expected = "left == right")]
fn leaf_of_another_version_fails_against_its_sibling_script() {
    let control = P2mrControlBlock::decode(&bytes(FUTURE_CONTROL)).unwrap();
    control.verify_script_in_merkle_root_path(&leaf(TAPSCRIPT_LEAF), root());
}

#[test]
fn control_byte_without_its_low_bit_is_refused() {
    let mut control = bytes(FUTURE_CONTROL);
    control[0] = 0xfa;
    assert!(P2mrControlBlock::decode(&control).is_err());
}

#[test]
fn tapscript_control_block_is_unchanged() {
    let control = P2mrControlBlock::decode(&bytes(TAPSCRIPT_CONTROL)).unwrap();
    assert_eq!(control.serialize(), bytes(TAPSCRIPT_CONTROL));
    control.verify_script_in_merkle_root_path(&leaf(TAPSCRIPT_LEAF), root());
}
