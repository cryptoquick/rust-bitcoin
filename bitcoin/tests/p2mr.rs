//! Tests of P2MR (BIP-0360) through the public API.

use bitcoin::ext::*;
use bitcoin::hashes::sha256;
use bitcoin::hex::{self, DisplayHex as _};
use bitcoin::p2mr::{
    P2mrBuilder, P2mrControlBlock, P2mrControlBlockError, P2mrError, P2mrSpend, P2mrSpendError,
};
use bitcoin::secp256k1::{schnorr, Keypair, XOnlyPublicKey};
use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, SigFromSliceError, Signature, TapLeafHash, TapNodeHash};
use bitcoin::{
    Address, AddressParams, Amount, P2mrScriptBuf, P2mrSpendInfo, ScriptPubKeyBuf, TaprootLeafBuf,
    Transaction, TxOut, Witness,
};
use serde::Deserialize as _;
use serde_json::Value;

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

// The vector files of BIP-0360, `bip-0360/ref-impl/common/tests/data/*.json` in bitcoin/bips at
// commit c1adae92e056679a24d0849d46a9909e5f3cbf93 (2026-12-09), with their SHA-256.
const CONSTRUCTION: (&str, &str) = (
    include_str!("data/bip360/p2mr_construction.json"),
    "ff5aa68096f02e2178c7101335a748aa5ca0ebe435e5fea8867157576d8b9ddf",
);
const PQC_CONSTRUCTION: (&str, &str) = (
    include_str!("data/bip360/p2mr_pqc_construction.json"),
    "a576c784a52dcd0cf93437c2783dffd34a622cff2c4dfbc61d319eeccc16f758",
);
const SPENDING: (&str, &str) = (
    include_str!("data/bip360/p2mr_spending.json"),
    "99f1e3eaf672f1b19370503ac037edd191a54d95692a3aa67e0dc552794ed49e",
);

fn parse(file: (&str, &str)) -> Value {
    // The depth-128 tree of the spending file nests deeper than serde_json's default limit.
    let mut de = serde_json::Deserializer::from_str(file.0);
    de.disable_recursion_limit();
    Value::deserialize(&mut de).unwrap()
}

fn transaction(v: &Value) -> Transaction { encoding::decode_from_slice(&hex_bytes(v)).unwrap() }

fn hex_bytes(v: &Value) -> Vec<u8> { hex::decode_to_vec(v.as_str().unwrap()).unwrap() }

fn hex_list(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_owned()).collect()
}

/// A leaf of a vector's script tree.
struct Leaf {
    id: u64,
    depth: u8,
    script: TaprootLeafBuf,
    version: LeafVersion,
}

impl Leaf {
    fn key(&self) -> (TaprootLeafBuf, LeafVersion) { (self.script.clone(), self.version) }
}

/// The leaves of a script tree in depth-first order.
fn leaves(tree: &Value) -> Vec<Leaf> {
    fn walk(v: &Value, depth: u8, out: &mut Vec<Leaf>) {
        match v {
            Value::Array(children) => {
                assert_eq!(children.len(), 2, "a branch has two children");
                for child in children {
                    walk(child, depth + 1, out);
                }
            }
            leaf => out.push(Leaf {
                id: leaf["id"].as_u64().unwrap(),
                depth,
                script: TaprootLeafBuf::from_bytes(hex_bytes(&leaf["script"])),
                version: LeafVersion::from_consensus(leaf["leafVersion"].as_u64().unwrap() as u8)
                    .unwrap(),
            }),
        }
    }
    let mut out = Vec::new();
    walk(tree, 0, &mut out);
    out
}

fn spend_info(leaves: &[Leaf]) -> P2mrSpendInfo {
    let mut builder = P2mrBuilder::new();
    for leaf in leaves {
        builder = builder.add_leaf_with_ver(leaf.depth, leaf.script.clone(), leaf.version).unwrap();
    }
    builder.finalize().unwrap()
}

/// Every control block of a spend info, one per leaf, in hex and sorted.
fn all_control_blocks(info: &P2mrSpendInfo) -> Vec<String> {
    let mut out: Vec<String> = info
        .script_map()
        .iter()
        .flat_map(|(key, branches)| {
            branches.iter().map(move |branch| {
                P2mrControlBlock::with_leaf_version(key.1, branch.clone())
                    .serialize()
                    .to_lower_hex_string()
            })
        })
        .collect();
    out.sort();
    out
}

/// What the vectors of a construction file were checked for.
#[derive(Debug, PartialEq)]
struct Construction {
    /// Vectors of a P2MR output, checked in full.
    outputs: usize,
    /// Vectors without a script tree, which P2MR requires.
    without_tree: usize,
    /// Vectors with an internal key, which the P2MR API has no way to take.
    with_internal_key: usize,
}

fn check_construction_file(file: (&str, &str)) -> Construction {
    let data = parse(file);
    assert_eq!(data["version"], 1);
    let mut checked = Construction { outputs: 0, without_tree: 0, with_internal_key: 0 };
    for vector in data["test_vectors"].as_array().unwrap() {
        let id = vector["id"].as_str().unwrap();
        let (given, inter, expected) =
            (&vector["given"], &vector["intermediary"], &vector["expected"]);

        if given.get("internalPubkey").is_some() {
            assert!(expected["error"].as_str().unwrap().contains("internal pubkey"), "{}", id);
            checked.with_internal_key += 1;
            continue;
        }
        let Some(tree) = given.get("scriptTree").filter(|t| !t.is_null()) else {
            assert!(expected["error"].as_str().unwrap().contains("script tree"), "{}", id);
            checked.without_tree += 1;
            continue;
        };

        let leaves = leaves(tree);
        let ids: Vec<u64> = leaves.iter().map(|l| l.id).collect();
        assert_eq!(ids, (0..leaves.len() as u64).collect::<Vec<_>>(), "{}: depth-first ids", id);

        let leaf_hashes: Vec<String> = leaves
            .iter()
            .map(|l| {
                TapLeafHash::from_script(&l.script, l.version).to_byte_array().to_lower_hex_string()
            })
            .collect();
        assert_eq!(leaf_hashes, hex_list(&inter["leafHashes"]), "{}: leaf hashes", id);

        let info = spend_info(&leaves);
        let root = info.merkle_root();
        assert_eq!(root.to_byte_array().to_lower_hex_string(), inter["merkleRoot"], "{}", id);

        let script_pubkey = P2mrScriptBuf::new_p2mr(root);
        assert_eq!(
            script_pubkey.as_script().as_bytes().to_lower_hex_string(),
            expected["scriptPubKey"],
            "{}: scriptPubKey",
            id
        );
        assert_eq!(
            Address::p2mr(root, AddressParams::MAINNET).to_string(),
            expected["bip350Address"],
            "{}: address",
            id
        );

        // The vector gives the control block of each leaf; every one is in the script map, and a
        // script that is a leaf more than once is spent through its shortest one.
        let expected_blocks = hex_list(&expected["scriptPathControlBlocks"]);
        let mut sorted = expected_blocks.clone();
        sorted.sort();
        assert_eq!(all_control_blocks(&info), sorted, "{}: control blocks", id);
        for (leaf, block) in leaves.iter().zip(&expected_blocks) {
            let decoded = P2mrControlBlock::decode(&hex::decode_to_vec(block).unwrap()).unwrap();
            assert_eq!(decoded.leaf_version, leaf.version, "{}: leaf {}", id, leaf.id);
            assert!(decoded.verify_p2mr_commitment(root, &leaf.script), "{}: leaf {}", id, leaf.id);
            let shortest = leaves
                .iter()
                .zip(&expected_blocks)
                .filter(|(other, _)| other.key() == leaf.key())
                .map(|(_, block)| block)
                .min_by_key(|block| block.len())
                .unwrap();
            let ours = info.control_block(&leaf.key()).unwrap().serialize().to_lower_hex_string();
            assert_eq!(&ours, shortest, "{}: control block of leaf {}", id, leaf.id);
        }
        checked.outputs += 1;
    }
    checked
}

#[test]
fn bip_360_construction_vectors() {
    assert_eq!(
        check_construction_file(CONSTRUCTION),
        Construction { outputs: 7, without_tree: 1, with_internal_key: 1 }
    );
    assert_eq!(
        check_construction_file(PQC_CONSTRUCTION),
        Construction { outputs: 6, without_tree: 1, with_internal_key: 0 }
    );
    // The vectors without a script tree expect an error: the builder of an empty tree refuses to
    // finalize.
    assert_eq!(P2mrBuilder::new().finalize(), Err(P2mrError::LeafAdditionError));
}

fn prevout(utxo: &Value) -> TxOut {
    TxOut {
        amount: Amount::from_sat(utxo["amountSats"].as_u64().unwrap()).unwrap(),
        script_pubkey: ScriptPubKeyBuf::from_bytes(hex_bytes(&utxo["scriptPubKey"])),
    }
}

/// The key of a `<32-byte key> OP_CHECKSIG` leaf.
fn checksig_key(script: &[u8]) -> Option<XOnlyPublicKey> {
    match script {
        [0x20, key @ .., 0xac] => XOnlyPublicKey::from_byte_array(key.try_into().ok()?).ok(),
        _ => None,
    }
}

#[test]
fn bip_360_spending_vectors() {
    let data = parse(SPENDING);
    assert_eq!(data["version"], 1);
    let mut inputs = 0;
    for (g, group) in data["scriptPathSpending"].as_array().unwrap().iter().enumerate() {
        let unsigned = transaction(&group["given"]["rawUnsignedTx"]);
        let prevouts: Vec<TxOut> =
            group["given"]["utxosSpent"].as_array().unwrap().iter().map(prevout).collect();
        let mut signed = unsigned.clone();

        for input in group["inputSpending"].as_array().unwrap() {
            let (given, inter) = (&input["given"], &input["intermediary"]);
            let n = given["txinIndex"].as_u64().unwrap() as usize;
            let tag = format!("group {} input {}", g, n);

            let leaves = leaves(&given["scriptTree"]);
            let leaf = leaves.iter().find(|l| l.id == given["leafId"].as_u64().unwrap()).unwrap();
            let info = spend_info(&leaves);
            let root = info.merkle_root();
            let leaf_hash = TapLeafHash::from_script(&leaf.script, leaf.version);
            assert_eq!(
                leaf_hash.to_byte_array().to_lower_hex_string(),
                inter["leafHash"],
                "{}",
                tag
            );
            assert_eq!(root.to_byte_array().to_lower_hex_string(), inter["merkleRoot"], "{}", tag);
            assert_eq!(
                prevouts[n].script_pubkey,
                P2mrScriptBuf::new_p2mr(root).as_scriptbuf(),
                "{}: spent output",
                tag
            );
            let control = info.control_block(&leaf.key()).unwrap().serialize();
            assert_eq!(control.to_lower_hex_string(), inter["controlBlock"], "{}", tag);

            let annex = given["annex"].as_str().map(|_| hex_bytes(&given["annex"]));
            let mut witness = Witness::new();
            if let Some(key) = given["privkey"].as_str() {
                let hash_type =
                    TapSighashType::from_consensus_u8(given["hashType"].as_u64().unwrap() as u8)
                        .unwrap();
                let annex = || annex.as_deref().map(|a| Annex::new(a).unwrap());
                let mut cache = SighashCache::new(&unsigned);
                let mut message = Vec::new();
                cache
                    .taproot_encode_signing_data_to(
                        &mut message,
                        n,
                        &Prevouts::All(&prevouts),
                        annex(),
                        Some((leaf_hash, 0xFFFF_FFFF)),
                        hash_type,
                    )
                    .unwrap();
                assert_eq!(message.to_lower_hex_string(), inter["sigMsg"], "{}", tag);
                let sighash = cache
                    .taproot_script_spend_signature_hash(
                        n,
                        &Prevouts::All(&prevouts),
                        leaf_hash,
                        hash_type,
                        annex(),
                        None,
                    )
                    .unwrap();
                assert_eq!(
                    sighash.to_byte_array().to_lower_hex_string(),
                    inter["sigHash"],
                    "{}",
                    tag
                );

                let secret = hex::decode_to_vec(key).unwrap().try_into().unwrap();
                let keypair = Keypair::from_secret_bytes(secret).unwrap();
                let signature = Signature {
                    signature: schnorr::sign_with_aux_rand(sighash.as_ref(), &keypair, &[0; 32]),
                    sighash_type: hash_type,
                };
                witness.push(signature.to_vec());
            }
            witness.push(leaf.script.as_bytes());
            witness.push(&control);
            if let Some(annex) = &annex {
                witness.push(annex);
            }
            let ours: Vec<String> = witness.iter().map(|e| e.to_lower_hex_string()).collect();
            assert_eq!(ours, hex_list(&input["expected"]["witness"]), "{}: witness", tag);

            // The witness read back: the same parts, committing to the spent output's root.
            let spend = P2mrSpend::from_witness(&witness).unwrap();
            assert_eq!(spend.leaf_script(), leaf.script.as_script(), "{}", tag);
            assert_eq!(spend.leaf_version(), leaf.version, "{}", tag);
            assert_eq!(spend.annex().map(|a| a.as_bytes().to_vec()), annex, "{}", tag);
            assert_eq!(spend.compute_merkle_root(), root, "{}", tag);
            signed.inputs[n].witness = witness;
            inputs += 1;
        }
        assert_eq!(
            encoding::encode_to_vec(&signed),
            hex_bytes(&group["auxiliary"]["fullySignedTx"]),
            "group {}: signed transaction",
            g
        );
    }
    assert_eq!(inputs, 12);
}

/// What the spending of an invalid vector's input fails on, as far as a library without a
/// script interpreter can tell.
#[derive(Debug, PartialEq)]
enum Refusal {
    Witness(P2mrSpendError),
    WitnessProgramMismatch,
    InvalidHashType,
    MissingSignature,
    InvalidSignature,
}

fn refusal(tx: &Transaction, n: usize, prevouts: &[TxOut]) -> Option<Refusal> {
    let spend = match P2mrSpend::from_witness(&tx.inputs[n].witness) {
        Ok(spend) => spend,
        Err(e) => return Some(Refusal::Witness(e)),
    };
    let program = &prevouts[n].script_pubkey.as_bytes()[2..];
    if spend.compute_merkle_root().to_byte_array() != program {
        return Some(Refusal::WitnessProgramMismatch);
    }
    let key = checksig_key(spend.leaf_script().as_bytes())?;
    let Some(signature) = spend.initial_stack().next() else {
        return Some(Refusal::MissingSignature);
    };
    let signature = match Signature::from_slice(signature) {
        Ok(signature) => signature,
        Err(SigFromSliceError::SighashType(_)) => return Some(Refusal::InvalidHashType),
        Err(_) => return Some(Refusal::InvalidSignature),
    };
    let leaf_hash = TapLeafHash::from_script(spend.leaf_script(), spend.leaf_version());
    let sighash = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            n,
            &Prevouts::All(prevouts),
            leaf_hash,
            signature.sighash_type,
            spend.annex(),
            None,
        )
        .unwrap();
    match schnorr::verify(&signature.signature, sighash.as_ref(), &key) {
        Ok(()) => None,
        Err(_) => Some(Refusal::InvalidSignature),
    }
}

#[test]
fn bip_360_invalid_spending_vectors() {
    let data = parse(SPENDING);
    let invalid = data["invalidSpending"].as_array().unwrap();
    for vector in invalid {
        let id = vector["id"].as_str().unwrap();
        let tx = transaction(&vector["given"]["rawTx"]);
        let prevout = prevout(&vector["given"]["utxoSpent"]);
        let control_block = || tx.inputs[0].witness.last().unwrap();
        let expected = match vector["expected"]["error"].as_str().unwrap() {
            "empty witness" => Refusal::Witness(P2mrSpendError::EmptyWitness),
            "fewer than two witness elements" =>
                Refusal::Witness(P2mrSpendError::FewerThanTwoElements),
            "annex with fewer than two remaining witness elements" =>
                Refusal::Witness(P2mrSpendError::AnnexWithoutScript),
            "invalid control byte" => Refusal::Witness(P2mrSpendError::ControlBlock(
                P2mrControlBlockError::InvalidControlByte(control_block()[0]),
            )),
            "invalid control block size" => Refusal::Witness(P2mrSpendError::ControlBlock(
                P2mrControlBlockError::InvalidSize(control_block().len()),
            )),
            "witness program mismatch" => Refusal::WitnessProgramMismatch,
            "invalid hash type" => Refusal::InvalidHashType,
            "missing signature" => Refusal::MissingSignature,
            "invalid signature" => Refusal::InvalidSignature,
            other => panic!("{}: error {:?} has no case in this test", id, other),
        };
        assert_eq!(refusal(&tx, 0, &[prevout]), Some(expected), "{}", id);
    }
    assert_eq!(invalid.len(), 11);
}

#[test]
fn valid_spends_are_not_refused() {
    // Every input of the signed transactions of the spending vectors passes the checks the
    // invalid vectors fail on, signatures included.
    let data = parse(SPENDING);
    let mut checked = 0;
    for group in data["scriptPathSpending"].as_array().unwrap() {
        let tx = transaction(&group["auxiliary"]["fullySignedTx"]);
        let prevouts: Vec<TxOut> =
            group["given"]["utxosSpent"].as_array().unwrap().iter().map(prevout).collect();
        for n in 0..tx.inputs.len() {
            assert_eq!(refusal(&tx, n, &prevouts), None, "input {}", n);
            checked += 1;
        }
    }
    assert_eq!(checked, 12);
}

#[test]
fn the_spent_outputs_are_the_p2mr_outputs_of_their_roots() {
    let data = parse(SPENDING);
    for group in data["scriptPathSpending"].as_array().unwrap() {
        for utxo in group["given"]["utxosSpent"].as_array().unwrap() {
            let script_pubkey = prevout(utxo).script_pubkey;
            assert!(script_pubkey.is_p2mr());
            let root =
                TapNodeHash::from_byte_array(script_pubkey.as_bytes()[2..].try_into().unwrap());
            assert_eq!(P2mrScriptBuf::new_p2mr(root).as_scriptbuf(), script_pubkey);
        }
    }
}

#[test]
fn vector_files_are_the_pinned_ones() {
    // A new copy of the vectors must update the commit and the hashes above.
    for (text, hash) in [CONSTRUCTION, PQC_CONSTRUCTION, SPENDING] {
        assert_eq!(sha256::Hash::hash(text.as_bytes()).to_string(), hash);
    }
}
