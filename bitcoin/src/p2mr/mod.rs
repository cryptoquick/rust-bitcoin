// SPDX-License-Identifier: CC0-1.0

//! Pay-to-Merkle-Root (P2MR) as specified by BIP-360.
//!
//! P2MR is a witness v2 output type that commits to a merkle root of scripts without a
//! key-path spend (unlike Taproot / P2TR).
//!
//! This module originated on the p2mr branch (formerly p2qrh / p2tsh) and was carried through
//! the merge with current master. Some types were updated to match master's script/taproot API
//! (`ScriptPubKeyBuf`, `TapScriptBuf`, `TaprootMerkleBranchBuf`, etc.).

use core::fmt;
use core::ops::{Deref, DerefMut};

use io::Write;

use crate::prelude::Vec;
use crate::script::ScriptPubKeyBufExt as _;
use crate::taproot::{
    LeafVersion, TapNodeHash, TapNodeHashExt as _, TaprootBuilder, TaprootBuilderError,
    TaprootMerkleBranch, TaprootMerkleBranchBuf, TAPROOT_CONTROL_NODE_SIZE,
};
use crate::{
    ScriptPubKey, ScriptPubKeyBuf, TapScriptBuf, TaprootLeaf, TaprootLeafBuf, WitnessProgram,
};

/// Size of the P2MR control-block header (leaf version / parity byte only; no internal key).
///
/// Note: the original 0.32 implementation reused `TAPROOT_CONTROL_BASE_SIZE` (33) in size/decode
/// while only encoding 1 header byte. That mismatch is corrected here to match the encoder.
pub const P2MR_CONTROL_BASE_SIZE: usize = 1;

/// The control byte is the same as the control byte in a P2TR control block, including the 7 bits
/// used to specify the tapleaf version.
/// The parity bit of the control byte is always 1 since P2MR does not have a key-spend path.
pub const P2MR_CONTROL_BYTE: u8 = 0xc1;

/// P2MR leaf version will always be 0xc0.
pub const P2MR_LEAF_VERSION: u8 = 0xc0;

/// A wrapper around [`ScriptPubKeyBuf`] for P2MR (Pay to Merkle Root) scripts.
pub struct P2mrScriptBuf {
    inner: ScriptPubKeyBuf,
}

impl P2mrScriptBuf {
    /// Creates a new P2MR script from a [`ScriptPubKeyBuf`].
    pub fn new(inner: ScriptPubKeyBuf) -> Self { Self { inner } }

    /// Generates P2MR scriptPubKey output.
    ///
    /// Only accepts the merkle root since keypath spend is disabled in P2MR.
    /// Encodes as witness version 2 with a 32-byte program (the merkle root).
    pub fn new_p2mr(merkle_root: TapNodeHash) -> Self {
        let script = ScriptPubKeyBuf::new_witness_program(&WitnessProgram::p2mr(merkle_root));
        Self::new(script)
    }

    /// Returns the script as a reference.
    pub fn as_script(&self) -> &ScriptPubKey { self.inner.as_script() }

    /// Returns a clone of the inner script buffer.
    pub fn as_scriptbuf(&self) -> ScriptPubKeyBuf { self.inner.clone() }
}

/// A builder for P2MR (Pay to Merkle Root) scripts.
#[derive(Clone)]
pub struct P2mrBuilder {
    inner: TaprootBuilder,
}

impl Deref for P2mrBuilder {
    type Target = TaprootBuilder;

    fn deref(&self) -> &Self::Target { &self.inner }
}

impl DerefMut for P2mrBuilder {
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.inner }
}

impl P2mrBuilder {
    /// Creates a new P2MR builder.
    pub fn new() -> Self { Self { inner: TaprootBuilder::new() } }

    /// Adds a leaf with standard TapScript version to the P2MR builder.
    pub fn add_leaf(self, depth: u8, script: TapScriptBuf) -> Result<Self, P2mrError> {
        match self.inner.add_leaf_with_ver(depth, script.into(), LeafVersion::TapScript) {
            Ok(builder) => Ok(Self { inner: builder }),
            Err(_) => Err(P2mrError::LeafAdditionError),
        }
    }

    /// Adds a leaf to the P2MR builder.
    pub fn add_leaf_with_ver(
        self,
        depth: u8,
        script: TaprootLeafBuf,
        leaf_version: LeafVersion,
    ) -> Result<Self, P2mrError> {
        match self.inner.add_leaf_with_ver(depth, script, leaf_version) {
            Ok(builder) => Ok(Self { inner: builder }),
            Err(_) => Err(P2mrError::LeafAdditionError),
        }
    }

    /// Finalizes the P2MR builder.
    pub fn finalize(self) -> Result<P2mrSpendInfo, P2mrError> {
        let merkle_root_node_info =
            self.inner.try_into_node_info().map_err(|_| P2mrError::LeafAdditionError)?;

        Ok(P2mrSpendInfo { merkle_root: Some(merkle_root_node_info.node_hash()) })
    }

    /// Converts the P2MR builder into a Taproot builder.
    pub fn into_inner(self) -> TaprootBuilder { self.inner }

    /// Creates a new [`P2mrBuilder`] from a list of scripts (with default script version) and
    /// weights of satisfaction for that script.
    ///
    /// See [`TaprootBuilder::with_huffman_tree`] for details.
    pub fn with_huffman_tree<I>(script_weights: I) -> Result<Self, TaprootBuilderError>
    where
        I: IntoIterator<Item = (u32, TapScriptBuf)>,
    {
        let inner = TaprootBuilder::with_huffman_tree(script_weights)?;
        Ok(Self { inner })
    }
}

impl Default for P2mrBuilder {
    fn default() -> Self { Self::new() }
}

/// A struct for P2MR spend information.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P2mrSpendInfo {
    /// The merkle root of the script path.
    pub merkle_root: Option<TapNodeHash>,
}

/// A control block for P2MR (Pay to Merkle Root) script path spending.
///
/// This is a simplified version of Taproot's control block that excludes key-related fields.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct P2mrControlBlock {
    /// The merkle branch of the leaf.
    pub merkle_branch: TaprootMerkleBranchBuf,
}

impl P2mrControlBlock {
    /// Creates a new P2MR control block.
    ///
    /// This is a simplified version of Taproot's control block that excludes key-related fields.
    ///
    /// The merkle branch is the path from the leaf to the merkle root.
    pub fn new(merkle_branch: TaprootMerkleBranchBuf) -> Self { Self { merkle_branch } }

    /// Returns the size of control block. Faster and more efficient than calling
    /// `Self::serialize().len()`. Can be handy for fee estimation.
    pub fn size(&self) -> usize {
        P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * self.merkle_branch.len()
    }

    /// Serializes to a writer.
    ///
    /// # Returns
    ///
    /// The number of bytes written to the writer.
    pub fn encode<W: Write + ?Sized>(&self, writer: &mut W) -> io::Result<usize> {
        writer.write_all(&[P2MR_CONTROL_BYTE])?;
        self.merkle_branch.encode(writer)?;
        Ok(self.size())
    }

    /// Decodes a P2MR control block from a slice.
    pub fn decode(sl: &[u8]) -> Result<Self, P2mrError> {
        if sl.len() < P2MR_CONTROL_BASE_SIZE
            || !(sl.len() - P2MR_CONTROL_BASE_SIZE).is_multiple_of(TAPROOT_CONTROL_NODE_SIZE)
        {
            return Err(P2mrError::InvalidControlBlockSize(sl.len()));
        }
        if sl[0] != P2MR_CONTROL_BYTE {
            return Err(P2mrError::InvalidControlBlockSize(sl.len()));
        }
        let merkle_branch = TaprootMerkleBranchBuf::decode(&sl[P2MR_CONTROL_BASE_SIZE..])
            .map_err(|_| P2mrError::InvalidControlBlockSize(sl.len()))?;
        Ok(Self { merkle_branch })
    }

    /// Serializes the control block.
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.size());
        self.encode(&mut buf).expect("writers don't error");
        buf
    }

    /// Given a merkle_root and Script, verify that the merkle path found in this control block is
    /// correct.
    ///
    /// # Panics
    ///
    /// Panics if the reconstructed root does not match `merkle_root`.
    pub fn verify_script_in_merkle_root_path(
        &self,
        script: &TaprootLeaf,
        merkle_root: TapNodeHash,
    ) {
        // Initially the curr_hash is the leaf hash
        let mut curr_hash = TapNodeHash::from_script(
            script,
            LeafVersion::from_consensus(P2MR_LEAF_VERSION).expect("0xc0 is valid"),
        );

        // re-construct the merkle root referencing the merkle path found in this control block
        for elem in &self.merkle_branch {
            curr_hash = TapNodeHash::from_node_hashes(curr_hash, *elem);
        }

        assert_eq!(merkle_root, curr_hash);
    }

    /// Returns a borrowed view of the merkle branch.
    pub fn merkle_branch(&self) -> &TaprootMerkleBranch { self.merkle_branch.as_ref() }
}

/// An error type for P2MR (Pay to Merkle Root) scripts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum P2mrError {
    /// An error that occurs when adding a leaf to the P2MR builder.
    LeafAdditionError,
    /// Control block had an invalid length or header byte.
    InvalidControlBlockSize(usize),
}

impl fmt::Display for P2mrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LeafAdditionError => write!(f, "failed to add leaf to P2MR builder"),
            Self::InvalidControlBlockSize(len) => {
                write!(f, "invalid P2MR control block size: {}", len)
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for P2mrError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LeafAdditionError | Self::InvalidControlBlockSize(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::hex;

    // From `p2mr_different_version_leaves` in the BIP-0360 construction vectors: a tapscript leaf
    // and its sibling, a leaf of version 0xfa.
    const ROOT: &str = "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef";
    const TAPSCRIPT_LEAF: &str =
        "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac";
    const TAPSCRIPT_CONTROL: &str =
        "c1f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a";
    const FUTURE_LEAF: &str = "06424950333431";

    fn bytes(s: &str) -> Vec<u8> { hex::decode_to_vec(s).unwrap() }

    fn node(s: &str) -> TapNodeHash {
        TapNodeHash::from_byte_array(bytes(s).try_into().expect("32 bytes"))
    }

    fn leaf(s: &str) -> TaprootLeafBuf { TaprootLeafBuf::from_hex_no_length_prefix(s).unwrap() }

    fn tapscript(s: &str) -> TapScriptBuf { TapScriptBuf::from_hex_no_length_prefix(s).unwrap() }

    fn root_of(builder: P2mrBuilder) -> TapNodeHash {
        builder.finalize().unwrap().merkle_root.unwrap()
    }

    fn different_version_leaves() -> P2mrBuilder {
        P2mrBuilder::new()
            .add_leaf(1, tapscript(TAPSCRIPT_LEAF))
            .unwrap()
            .add_leaf_with_ver(1, leaf(FUTURE_LEAF), LeafVersion::from_consensus(0xfa).unwrap())
            .unwrap()
    }

    #[test]
    fn control_block_of_a_tapscript_leaf() {
        let control = P2mrControlBlock::decode(&bytes(TAPSCRIPT_CONTROL)).unwrap();
        assert_eq!(control.serialize(), bytes(TAPSCRIPT_CONTROL));
        assert_eq!(control.size(), 33);
        assert_eq!(control.merkle_branch().len(), 1);
        assert_eq!(P2mrControlBlock::new(control.merkle_branch.clone()), control);
        control.verify_script_in_merkle_root_path(&leaf(TAPSCRIPT_LEAF), node(ROOT));
    }

    #[test]
    fn control_blocks_of_an_invalid_size_are_refused() {
        // 1 + 32m bytes with m at most 128.
        for len in [0, 2, 32, 34, 1 + 129 * TAPROOT_CONTROL_NODE_SIZE] {
            assert_eq!(
                P2mrControlBlock::decode(&vec![0xc1; len]),
                Err(P2mrError::InvalidControlBlockSize(len))
            );
        }
    }

    #[test]
    #[should_panic(expected = "left == right")]
    fn verify_script_in_merkle_root_path_panics_for_another_root() {
        let control = P2mrControlBlock::decode(&bytes(TAPSCRIPT_CONTROL)).unwrap();
        let sibling = node(&TAPSCRIPT_CONTROL[2..]);
        control.verify_script_in_merkle_root_path(&leaf(TAPSCRIPT_LEAF), sibling);
    }

    #[test]
    fn builders_refuse_a_leaf_deeper_than_128_and_an_incomplete_tree() {
        assert_eq!(
            P2mrBuilder::new().add_leaf(129, tapscript("51")).err(),
            Some(P2mrError::LeafAdditionError)
        );
        assert_eq!(
            P2mrBuilder::new().add_leaf_with_ver(129, leaf("51"), LeafVersion::TapScript).err(),
            Some(P2mrError::LeafAdditionError)
        );
        assert_eq!(P2mrBuilder::new().finalize(), Err(P2mrError::LeafAdditionError));
        let incomplete = P2mrBuilder::new().add_leaf(1, tapscript("51")).unwrap();
        assert_eq!(incomplete.finalize(), Err(P2mrError::LeafAdditionError));
        assert_eq!(
            P2mrBuilder::with_huffman_tree(Vec::<(u32, TapScriptBuf)>::new()).err(),
            Some(TaprootBuilderError::EmptyTree)
        );
    }

    #[test]
    fn default_builder_is_a_new_builder() {
        assert_eq!(P2mrBuilder::default().finalize(), Err(P2mrError::LeafAdditionError));
        assert_eq!(
            root_of(P2mrBuilder::default().add_leaf(0, tapscript("51")).unwrap()),
            root_of(P2mrBuilder::new().add_leaf(0, tapscript("51")).unwrap())
        );
    }

    #[test]
    fn huffman_root_does_not_depend_on_the_order_of_the_scripts() {
        let forward =
            vec![(1, tapscript(TAPSCRIPT_LEAF)), (2, tapscript("51")), (3, tapscript("52"))];
        let mut backward = forward.clone();
        backward.reverse();
        assert_eq!(
            root_of(P2mrBuilder::with_huffman_tree(forward).unwrap()),
            root_of(P2mrBuilder::with_huffman_tree(backward).unwrap())
        );
    }

    #[test]
    fn huffman_tree_builds_the_same_root_as_the_leaves_at_their_depths() {
        let weighted = vec![(1, tapscript(TAPSCRIPT_LEAF)), (2, tapscript("51"))];
        let by_hand = P2mrBuilder::new()
            .add_leaf(1, tapscript(TAPSCRIPT_LEAF))
            .unwrap()
            .add_leaf(1, tapscript("51"))
            .unwrap();
        assert_eq!(root_of(P2mrBuilder::with_huffman_tree(weighted).unwrap()), root_of(by_hand));
    }

    #[test]
    fn the_taproot_builder_is_reached_through_deref_and_into_inner() {
        let mut builder = P2mrBuilder::new();
        let inner: &mut TaprootBuilder = &mut builder;
        *inner = TaprootBuilder::new().add_leaf(0, tapscript("51")).unwrap();
        assert!(builder.is_finalizable());
        let root = root_of(builder.clone());
        assert_eq!(root, root_of(P2mrBuilder::new().add_leaf(0, tapscript("51")).unwrap()));
        assert_eq!(builder.into_inner().try_into_node_info().unwrap().node_hash(), root);
    }

    #[test]
    fn script_pubkey_is_the_witness_v2_program_of_the_root() {
        let root = root_of(different_version_leaves());
        assert_eq!(root, node(ROOT));
        let script = P2mrScriptBuf::new_p2mr(root);
        assert_eq!(script.as_script().as_bytes(), bytes(&alloc::format!("5220{}", ROOT)));
        assert_eq!(P2mrScriptBuf::new(script.as_scriptbuf()).as_scriptbuf(), script.as_scriptbuf());
    }
}
