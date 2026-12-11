// SPDX-License-Identifier: CC0-1.0

//! Pay-to-Merkle-Root (P2MR) as specified by BIP-360.
//!
//! P2MR is a witness v2 output type that commits to a merkle root of scripts without a
//! key-path spend (unlike Taproot / P2TR).
//!
//! This module originated on the p2mr branch (formerly p2qrh / p2tsh) and was carried through
//! the merge with current master. Some types were updated to match master's script/taproot API
//! (`ScriptPubKeyBuf`, `TapScriptBuf`, `TaprootMerkleBranchBuf`, etc.).

use core::convert::Infallible;
use core::fmt;
use core::ops::{Deref, DerefMut};

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use internals::write_err;
use io::Write;

use crate::prelude::{BTreeMap, BTreeSet, ToOwned as _, Vec};
use crate::script::ScriptPubKeyBufExt as _;
use crate::sighash::Annex;
use crate::taproot::{
    InvalidTaprootLeafVersionError, LeafVersion, NodeInfo, TapNodeHash, TapNodeHashExt as _,
    TaprootBuilder, TaprootBuilderError, TaprootMerkleBranch, TaprootMerkleBranchBuf,
    TAPROOT_ANNEX_PREFIX, TAPROOT_CONTROL_NODE_SIZE, TAPROOT_LEAF_MASK,
};
use crate::{
    ScriptPubKey, ScriptPubKeyBuf, TapScriptBuf, TaprootLeaf, TaprootLeafBuf, Witness,
    WitnessProgram,
};

/// Size of the P2MR control-block header (leaf version / parity byte only; no internal key).
///
/// Note: the original 0.32 implementation reused `TAPROOT_CONTROL_BASE_SIZE` (33) in size/decode
/// while only encoding 1 header byte. That mismatch is corrected here to match the encoder.
pub const P2MR_CONTROL_BASE_SIZE: usize = 1;

/// The control byte of a control block for a BIP-0342 tapscript leaf: leaf version 0xc0 with the
/// low bit set.
pub const P2MR_CONTROL_BYTE: u8 = 0xc1;

/// The leaf version of BIP-0342 tapscript.
#[deprecated(since = "TBD", note = "use `LeafVersion::TapScript` instead")]
pub const P2MR_LEAF_VERSION: u8 = 0xc0;

/// The low bit of the control byte, which BIP-0360 requires to be set. In P2TR it holds the
/// parity of the output key, which P2MR does not have.
const P2MR_CONTROL_BYTE_LOW_BIT: u8 = 0x01;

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

        Ok(P2mrSpendInfo::from_node_info(merkle_root_node_info))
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

type P2mrScriptMerkleProofMap =
    BTreeMap<(TaprootLeafBuf, LeafVersion), BTreeSet<TaprootMerkleBranchBuf>>;

/// A struct for P2MR spend information: the merkle root of a script tree and the merkle branches
/// of its leaves.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P2mrSpendInfo {
    merkle_root: TapNodeHash,
    /// Map from (script, leaf_version) to the merkle branches of the leaves with that script and
    /// version. Every set is non-empty. Hidden nodes count in the merkle root but are not in the
    /// map.
    script_map: P2mrScriptMerkleProofMap,
}

impl P2mrSpendInfo {
    /// Computes the [`P2mrSpendInfo`] of the script tree `node`.
    ///
    /// This is useful when you want to manually build a script tree without using
    /// [`P2mrBuilder`]. Hidden nodes count in the merkle root but have no control block.
    pub fn from_node_info(node: NodeInfo) -> Self {
        let mut script_map = P2mrScriptMerkleProofMap::new();
        for leaf in node.leaf_nodes() {
            if let Some((script, version)) = leaf.leaf().as_script() {
                script_map
                    .entry((script.to_owned(), version))
                    .or_default()
                    .insert(leaf.merkle_branch().to_owned());
            }
        }
        Self { merkle_root: node.node_hash(), script_map }
    }

    /// Returns the merkle root of the script tree: the witness program of the P2MR output.
    pub fn merkle_root(&self) -> TapNodeHash { self.merkle_root }

    /// Returns a reference to the internal script map.
    pub fn script_map(&self) -> &P2mrScriptMerkleProofMap { &self.script_map }

    /// Constructs the [`P2mrControlBlock`] that spends the output through the given script of the
    /// given version.
    ///
    /// # Returns
    ///
    /// - If the script is a leaf more than once, the control block of the shortest branch.
    /// - If the script is not a leaf of this version, `None`.
    pub fn control_block(
        &self,
        script_ver: &(TaprootLeafBuf, LeafVersion),
    ) -> Option<P2mrControlBlock> {
        let shortest = self
            .script_map
            .get(script_ver)?
            .iter()
            .min_by_key(|branch| branch.len())
            .expect("every set of the script map is non-empty");
        Some(P2mrControlBlock::with_leaf_version(script_ver.1, shortest.clone()))
    }
}

/// A control block for P2MR (Pay to Merkle Root) script path spending.
///
/// This is a simplified version of Taproot's control block that excludes key-related fields: the
/// leaf version and the merkle branch of the leaf.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct P2mrControlBlock {
    /// The leaf version of the script this control block proves.
    pub leaf_version: LeafVersion,
    /// The merkle branch of the leaf.
    pub merkle_branch: TaprootMerkleBranchBuf,
}

impl P2mrControlBlock {
    /// Creates a new P2MR control block for a BIP-0342 tapscript leaf.
    ///
    /// The merkle branch is the path from the leaf to the merkle root. For a leaf of another
    /// version, use [`Self::with_leaf_version`].
    pub fn new(merkle_branch: TaprootMerkleBranchBuf) -> Self {
        Self::with_leaf_version(LeafVersion::TapScript, merkle_branch)
    }

    /// Creates a new P2MR control block for a leaf of the given version.
    pub fn with_leaf_version(
        leaf_version: LeafVersion,
        merkle_branch: TaprootMerkleBranchBuf,
    ) -> Self {
        Self { leaf_version, merkle_branch }
    }

    /// Returns the control byte: the leaf version with its low bit set.
    pub fn control_byte(&self) -> u8 {
        self.leaf_version.to_consensus() | P2MR_CONTROL_BYTE_LOW_BIT
    }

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
        writer.write_all(&[self.control_byte()])?;
        self.merkle_branch.encode(writer)?;
        Ok(self.size())
    }

    /// Decodes a P2MR control block from a slice, checking its size before its control byte as
    /// BIP-0360 does.
    ///
    /// # Errors
    ///
    /// - [`P2mrControlBlockError::InvalidSize`] if `sl` is not of size 1 + 32m for an integer m
    ///   between 0 and 128 inclusive.
    /// - [`P2mrControlBlockError::InvalidControlByte`] if the low bit of the control byte is not
    ///   set.
    /// - [`P2mrControlBlockError::InvalidLeafVersion`] if the leaf version is 0x50: BIP-0360
    ///   accepts it, but [`LeafVersion`] cannot hold it since BIP-0341 excludes it from P2TR.
    pub fn decode(sl: &[u8]) -> Result<Self, P2mrControlBlockError> {
        let (leaf_version, merkle_branch) = decode_control_block(sl)?;
        Ok(Self { leaf_version, merkle_branch: merkle_branch.to_owned() })
    }

    /// Serializes the control block.
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.size());
        self.encode(&mut buf).expect("writers don't error");
        buf
    }

    /// Computes the merkle root that `script`, a leaf of this control block's version, commits to
    /// through this control block's merkle branch.
    pub fn compute_merkle_root(&self, script: &TaprootLeaf) -> TapNodeHash {
        compute_merkle_root(script, self.leaf_version, self.merkle_branch())
    }

    /// Verifies that this control block proves `script` against `merkle_root`, the witness
    /// program of the P2MR output being spent.
    ///
    /// Only checks that the script is a leaf of the tree whose root is `merkle_root`. Full
    /// verification must also execute the script with the witness data.
    pub fn verify_p2mr_commitment(&self, merkle_root: TapNodeHash, script: &TaprootLeaf) -> bool {
        self.compute_merkle_root(script) == merkle_root
    }

    /// Given a merkle_root and Script, verify that the merkle path found in this control block is
    /// correct.
    ///
    /// See [`Self::verify_p2mr_commitment`] for a version that does not panic.
    ///
    /// # Panics
    ///
    /// Panics if the reconstructed root does not match `merkle_root`.
    pub fn verify_script_in_merkle_root_path(
        &self,
        script: &TaprootLeaf,
        merkle_root: TapNodeHash,
    ) {
        assert_eq!(merkle_root, self.compute_merkle_root(script));
    }

    /// Returns a borrowed view of the merkle branch.
    pub fn merkle_branch(&self) -> &TaprootMerkleBranch { self.merkle_branch.as_ref() }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for P2mrControlBlock {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Self::decode(u.arbitrary()?).map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

fn decode_control_block(
    sl: &[u8],
) -> Result<(LeafVersion, &TaprootMerkleBranch), P2mrControlBlockError> {
    let invalid_size = || P2mrControlBlockError::InvalidSize(sl.len());
    let (&control_byte, nodes) = sl.split_first().ok_or_else(invalid_size)?;
    let merkle_branch = TaprootMerkleBranch::decode(nodes).map_err(|_| invalid_size())?;
    if control_byte & P2MR_CONTROL_BYTE_LOW_BIT == 0 {
        return Err(P2mrControlBlockError::InvalidControlByte(control_byte));
    }
    let leaf_version = LeafVersion::from_consensus(control_byte & TAPROOT_LEAF_MASK)
        .map_err(P2mrControlBlockError::InvalidLeafVersion)?;
    Ok((leaf_version, merkle_branch))
}

fn compute_merkle_root(
    script: &TaprootLeaf,
    leaf_version: LeafVersion,
    merkle_branch: &TaprootMerkleBranch,
) -> TapNodeHash {
    let mut hash = TapNodeHash::from_script(script, leaf_version);
    for node in merkle_branch {
        hash = TapNodeHash::from_node_hashes(hash, *node);
    }
    hash
}

/// The parts of a P2MR (BIP-0360) witness.
///
/// P2MR has no key path: every spend reveals a leaf script and its control block, after the
/// initial stack and before an optional annex. Parsing applies the structural rules of the script
/// validation of BIP-0360; it does not check the commitment (see [`Self::compute_merkle_root`]),
/// run the script or verify signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrSpend<'a> {
    witness: &'a Witness,
    initial_stack_len: usize,
    leaf_script: &'a TaprootLeaf,
    leaf_version: LeafVersion,
    merkle_branch: &'a TaprootMerkleBranch,
    annex: Option<Annex<'a>>,
}

impl<'a> P2mrSpend<'a> {
    /// Parses the witness of an input that spends a P2MR output.
    ///
    /// # Errors
    ///
    /// - [`P2mrSpendError::EmptyWitness`] if the witness has no element.
    /// - [`P2mrSpendError::AnnexWithoutScript`] if the witness has exactly two elements and the
    ///   last one is an annex (starts with 0x50).
    /// - [`P2mrSpendError::FewerThanTwoElements`] if fewer than two elements are left once the
    ///   annex is removed.
    /// - [`P2mrSpendError::ControlBlock`] if the control block cannot be decoded.
    pub fn from_witness(witness: &'a Witness) -> Result<Self, P2mrSpendError> {
        let len = witness.len();
        let last = witness.last().ok_or(P2mrSpendError::EmptyWitness)?;
        let has_annex = len >= 2 && last.first() == Some(&TAPROOT_ANNEX_PREFIX);
        if has_annex && len == 2 {
            return Err(P2mrSpendError::AnnexWithoutScript);
        }
        let (annex, remaining) = if has_annex {
            (Some(Annex::new(last).expect("starts with the annex prefix")), len - 1)
        } else {
            (None, len)
        };
        if remaining < 2 {
            return Err(P2mrSpendError::FewerThanTwoElements);
        }
        let control_block = witness.get(remaining - 1).expect("remaining >= 2");
        let (leaf_version, merkle_branch) =
            decode_control_block(control_block).map_err(P2mrSpendError::ControlBlock)?;
        let leaf_script =
            TaprootLeaf::from_bytes(witness.get(remaining - 2).expect("remaining >= 2"));
        Ok(Self {
            witness,
            initial_stack_len: remaining - 2,
            leaf_script,
            leaf_version,
            merkle_branch,
            annex,
        })
    }

    /// Returns the elements the leaf script runs on: the witness without the script, the
    /// control block and the annex.
    pub fn initial_stack(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.witness.iter().take(self.initial_stack_len)
    }

    /// Returns the revealed leaf script.
    pub fn leaf_script(&self) -> &'a TaprootLeaf { self.leaf_script }

    /// Returns the leaf version of the control block.
    pub fn leaf_version(&self) -> LeafVersion { self.leaf_version }

    /// Returns the merkle branch of the control block.
    pub fn merkle_branch(&self) -> &'a TaprootMerkleBranch { self.merkle_branch }

    /// Returns the control block, copying its merkle branch.
    pub fn to_control_block(&self) -> P2mrControlBlock {
        P2mrControlBlock::with_leaf_version(self.leaf_version, self.merkle_branch.to_owned())
    }

    /// Returns the annex, if the witness has one.
    pub fn annex(&self) -> Option<Annex<'a>> { self.annex.clone() }

    /// Computes the merkle root this spend commits to. The spend is valid for an output only if
    /// this is the output's witness program.
    pub fn compute_merkle_root(&self) -> TapNodeHash {
        compute_merkle_root(self.leaf_script, self.leaf_version, self.merkle_branch)
    }
}

/// An error decoding a P2MR control block.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum P2mrControlBlockError {
    /// The control block is not of size 1 + 32m for an integer m between 0 and 128 inclusive.
    InvalidSize(usize),
    /// The low bit of the control byte is not set.
    InvalidControlByte(u8),
    /// The leaf version of the control byte cannot be held by [`LeafVersion`].
    InvalidLeafVersion(InvalidTaprootLeafVersionError),
}

impl From<Infallible> for P2mrControlBlockError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for P2mrControlBlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize(len) => write!(f, "invalid P2MR control block size: {}", len),
            Self::InvalidControlByte(byte) => {
                write!(f, "invalid P2MR control byte {:#04x}: its low bit must be set", byte)
            }
            Self::InvalidLeafVersion(ref e) => write_err!(f, "invalid P2MR leaf version"; e),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for P2mrControlBlockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidLeafVersion(e) => Some(e),
            Self::InvalidSize(_) | Self::InvalidControlByte(_) => None,
        }
    }
}

/// An error parsing a P2MR witness.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum P2mrSpendError {
    /// The witness has no element.
    EmptyWitness,
    /// The witness has exactly two elements and the last one is an annex.
    AnnexWithoutScript,
    /// Fewer than two elements are left once the annex is removed.
    FewerThanTwoElements,
    /// The control block cannot be decoded.
    ControlBlock(P2mrControlBlockError),
}

impl From<Infallible> for P2mrSpendError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for P2mrSpendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyWitness => write!(f, "empty P2MR witness"),
            Self::AnnexWithoutScript => {
                write!(f, "P2MR witness of two elements ending in an annex")
            }
            Self::FewerThanTwoElements => {
                write!(f, "P2MR witness with fewer than two elements besides the annex")
            }
            Self::ControlBlock(ref e) => write_err!(f, "invalid P2MR control block"; e),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for P2mrSpendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ControlBlock(e) => Some(e),
            Self::EmptyWitness | Self::AnnexWithoutScript | Self::FewerThanTwoElements => None,
        }
    }
}

/// An error type for P2MR (Pay to Merkle Root) scripts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum P2mrError {
    /// An error that occurs when adding a leaf to the P2MR builder.
    LeafAdditionError,
}

impl From<Infallible> for P2mrError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for P2mrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LeafAdditionError => write!(f, "failed to add leaf to P2MR builder"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for P2mrError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LeafAdditionError => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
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
    const FUTURE_CONTROL: &str =
        "fb8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7";

    fn bytes(s: &str) -> Vec<u8> { hex::decode_to_vec(s).unwrap() }

    fn node(s: &str) -> TapNodeHash {
        TapNodeHash::from_byte_array(bytes(s).try_into().expect("32 bytes"))
    }

    fn leaf(s: &str) -> TaprootLeafBuf { TaprootLeafBuf::from_hex_no_length_prefix(s).unwrap() }

    fn tapscript(s: &str) -> TapScriptBuf { TapScriptBuf::from_hex_no_length_prefix(s).unwrap() }

    fn version(v: u8) -> LeafVersion { LeafVersion::from_consensus(v).unwrap() }

    fn branch(nodes: usize) -> TaprootMerkleBranchBuf {
        let raw: Vec<u8> = (0..nodes * TAPROOT_CONTROL_NODE_SIZE).map(|i| i as u8).collect();
        TaprootMerkleBranchBuf::decode(&raw).unwrap()
    }

    fn root_of(builder: P2mrBuilder) -> TapNodeHash { builder.finalize().unwrap().merkle_root() }

    fn different_version_leaves() -> P2mrBuilder {
        P2mrBuilder::new()
            .add_leaf(1, tapscript(TAPSCRIPT_LEAF))
            .unwrap()
            .add_leaf_with_ver(1, leaf(FUTURE_LEAF), version(0xfa))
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
                Err(P2mrControlBlockError::InvalidSize(len))
            );
        }
        // The size is checked before the control byte.
        assert_eq!(
            P2mrControlBlock::decode(&[0xc0, 0x00]),
            Err(P2mrControlBlockError::InvalidSize(2))
        );
    }

    #[test]
    fn control_block_of_a_future_leaf_version() {
        let control = P2mrControlBlock::decode(&bytes(FUTURE_CONTROL)).unwrap();
        assert_eq!(control.leaf_version, version(0xfa));
        assert_eq!(control.control_byte(), 0xfb);
        assert_eq!(control.serialize(), bytes(FUTURE_CONTROL));
        assert!(control.verify_p2mr_commitment(node(ROOT), &leaf(FUTURE_LEAF)));
        let built = P2mrControlBlock::with_leaf_version(version(0xfa), control.merkle_branch);
        assert_eq!(built.serialize(), bytes(FUTURE_CONTROL));
    }

    #[test]
    fn control_bytes_without_their_low_bit_and_leaf_version_0x50_are_refused() {
        for byte in [0xc0, 0xfa, 0x00, 0x50] {
            assert_eq!(
                P2mrControlBlock::decode(&[byte]),
                Err(P2mrControlBlockError::InvalidControlByte(byte))
            );
        }
        let mut low_bit_cleared = bytes(TAPSCRIPT_CONTROL);
        low_bit_cleared[0] = 0xc0;
        assert_eq!(
            P2mrControlBlock::decode(&low_bit_cleared),
            Err(P2mrControlBlockError::InvalidControlByte(0xc0))
        );
        // BIP-0360 accepts leaf version 0x50, which `LeafVersion` cannot hold.
        let error = LeafVersion::from_consensus(0x50).unwrap_err();
        assert_eq!(
            P2mrControlBlock::decode(&[0x51]),
            Err(P2mrControlBlockError::InvalidLeafVersion(error))
        );
    }

    #[test]
    fn tapscript_control_blocks_are_unchanged() {
        let control = P2mrControlBlock::decode(&bytes(TAPSCRIPT_CONTROL)).unwrap();
        assert_eq!(control.leaf_version, LeafVersion::TapScript);
        assert_eq!(control.control_byte(), P2MR_CONTROL_BYTE);
        assert!(control.verify_p2mr_commitment(node(ROOT), &leaf(TAPSCRIPT_LEAF)));
        assert_eq!(
            P2mrControlBlock::new(branch(3)),
            P2mrControlBlock::with_leaf_version(LeafVersion::TapScript, branch(3))
        );
        assert_eq!(
            P2mrControlBlock::decode(&[P2MR_CONTROL_BYTE]),
            Ok(P2mrControlBlock::new(branch(0)))
        );
    }

    #[test]
    fn commitment_fails_for_another_leaf_version_script_or_root() {
        let future = P2mrControlBlock::decode(&bytes(FUTURE_CONTROL)).unwrap();
        let as_tapscript = P2mrControlBlock::new(future.merkle_branch.clone());
        assert!(!as_tapscript.verify_p2mr_commitment(node(ROOT), &leaf(FUTURE_LEAF)));
        assert!(!future.verify_p2mr_commitment(node(ROOT), &leaf(TAPSCRIPT_LEAF)));
        assert!(!future.verify_p2mr_commitment(node(&TAPSCRIPT_CONTROL[2..]), &leaf(FUTURE_LEAF)));
    }

    #[test]
    fn encoding_round_trips_for_every_version_and_depth() {
        for v in [0xc0, 0xfa, 0x00, 0x52, 0xfe] {
            for nodes in [0, 1, 7, 8, 128] {
                let control = P2mrControlBlock::with_leaf_version(version(v), branch(nodes));
                let encoded = control.serialize();
                assert_eq!(encoded.len(), control.size());
                assert_eq!(encoded.len(), 1 + 32 * nodes);
                assert_eq!(encoded[0], v | 1);
                assert_eq!(P2mrControlBlock::decode(&encoded), Ok(control));
            }
        }
    }

    #[test]
    fn errors_name_their_cause() {
        let leaf_version = P2mrControlBlockError::InvalidLeafVersion(
            LeafVersion::from_consensus(0x50).unwrap_err(),
        );
        assert_eq!(
            P2mrControlBlockError::InvalidSize(2).to_string(),
            "invalid P2MR control block size: 2"
        );
        assert_eq!(
            P2mrControlBlockError::InvalidControlByte(0xc0).to_string(),
            "invalid P2MR control byte 0xc0: its low bit must be set"
        );
        assert_eq!(P2mrError::LeafAdditionError.to_string(), "failed to add leaf to P2MR builder");
        #[cfg(feature = "std")]
        {
            use std::error::Error as _;

            assert_eq!(leaf_version.to_string(), "invalid P2MR leaf version");
            let source = leaf_version.source().unwrap().to_string();
            assert_eq!(source, "leaf version(80) must have the least significant bit 0");
            assert!(P2mrControlBlockError::InvalidSize(2).source().is_none());
            assert!(P2mrControlBlockError::InvalidControlByte(0xc0).source().is_none());
            assert!(P2mrError::LeafAdditionError.source().is_none());
        }
        #[cfg(not(feature = "std"))]
        assert_eq!(
            leaf_version.to_string(),
            "invalid P2MR leaf version: leaf version(80) must have the least significant bit 0"
        );
    }

    // `p2mr_duplicate_leaves` in the BIP-0360 construction vectors: the same script at depth 1
    // and at depth 2, and their control blocks.
    const DUPLICATE: &str = "2071981521ad9fc9036687364118fb6ccd2035b96a423c59c5430e98310a11abe2ac";
    const DUPLICATE_SIBLING: &str =
        "20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac";
    const DUPLICATE_ROOT: &str = "3ab4f80153012398a7df2df273b0bd3cdb839883320ff06d62e8cc1ecb351ba7";
    const DUPLICATE_CONTROLS: [&str; 3] = [
        "c13a9adbb72f00022f76909e0f4bbab37dacafadb59618a4a13a123e13cb6f3019",
        "c1f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9df154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d",
        "c1737ed1fe30bc42b8022d717b44f0d93516617af64a64753b7a06bf16b26cd711f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d",
    ];

    fn duplicate_leaves() -> P2mrBuilder {
        P2mrBuilder::new()
            .add_leaf(1, tapscript(DUPLICATE))
            .unwrap()
            .add_leaf(2, tapscript(DUPLICATE_SIBLING))
            .unwrap()
            .add_leaf(2, tapscript(DUPLICATE))
            .unwrap()
    }

    #[test]
    fn spend_info_gives_the_control_block_of_each_leaf() {
        let info = different_version_leaves().finalize().unwrap();
        let tapscript = info.control_block(&(leaf(TAPSCRIPT_LEAF), LeafVersion::TapScript));
        assert_eq!(tapscript.unwrap().serialize(), bytes(TAPSCRIPT_CONTROL));
        let future = info.control_block(&(leaf(FUTURE_LEAF), version(0xfa)));
        assert_eq!(future.unwrap().serialize(), bytes(FUTURE_CONTROL));

        let info = duplicate_leaves().finalize().unwrap();
        let sibling = info.control_block(&(leaf(DUPLICATE_SIBLING), LeafVersion::TapScript));
        assert_eq!(sibling.unwrap().serialize(), bytes(DUPLICATE_CONTROLS[1]));
    }

    #[test]
    fn no_control_block_for_a_script_not_in_the_tree() {
        let info = different_version_leaves().finalize().unwrap();
        // The 0xfa script as a tapscript leaf, the tapscript leaf as a 0xfa one, an unknown
        // script.
        assert_eq!(info.control_block(&(leaf(FUTURE_LEAF), LeafVersion::TapScript)), None);
        assert_eq!(info.control_block(&(leaf(TAPSCRIPT_LEAF), version(0xfa))), None);
        assert_eq!(info.control_block(&(leaf(DUPLICATE), LeafVersion::TapScript)), None);
        // A hidden leaf counts in the root but cannot be spent from this info.
        let hidden = P2mrBuilder::new()
            .add_leaf(1, tapscript(TAPSCRIPT_LEAF))
            .unwrap()
            .into_inner()
            .add_hidden_node(1, TapNodeHash::from_script(&leaf(FUTURE_LEAF), version(0xfa)))
            .unwrap();
        let info = P2mrSpendInfo::from_node_info(hidden.try_into_node_info().unwrap());
        assert_eq!(info.merkle_root(), node(ROOT));
        assert_eq!(info.script_map().len(), 1);
        assert_eq!(info.control_block(&(leaf(FUTURE_LEAF), version(0xfa))), None);
    }

    #[test]
    fn spend_info_of_a_node_is_the_spend_info_of_its_builder() {
        for builder in [different_version_leaves(), duplicate_leaves()] {
            let node = builder.clone().into_inner().try_into_node_info().unwrap();
            assert_eq!(P2mrSpendInfo::from_node_info(node), builder.finalize().unwrap());
        }
        assert_eq!(root_of(duplicate_leaves()), node(DUPLICATE_ROOT));
    }

    #[test]
    fn every_control_block_proves_its_leaf_against_the_root() {
        for builder in [different_version_leaves(), duplicate_leaves()] {
            let info = builder.finalize().unwrap();
            for (script_ver, branches) in info.script_map() {
                for branch in branches {
                    let control = P2mrControlBlock::with_leaf_version(script_ver.1, branch.clone());
                    let decoded = P2mrControlBlock::decode(&control.serialize()).unwrap();
                    assert!(decoded.verify_p2mr_commitment(info.merkle_root(), &script_ver.0));
                }
            }
        }
    }

    #[test]
    fn a_duplicate_leaf_is_spent_through_its_shortest_branch() {
        let info = duplicate_leaves().finalize().unwrap();
        let key = (leaf(DUPLICATE), LeafVersion::TapScript);
        let branches = &info.script_map()[&key];
        let mut lengths: Vec<usize> = branches.iter().map(|b| b.len()).collect();
        lengths.sort_unstable();
        assert_eq!(lengths, [1, 2]);
        assert_eq!(info.control_block(&key).unwrap().serialize(), bytes(DUPLICATE_CONTROLS[0]));
        let deeper = branches.iter().find(|b| b.len() == 2).unwrap().clone();
        assert_eq!(P2mrControlBlock::new(deeper).serialize(), bytes(DUPLICATE_CONTROLS[2]));
    }

    fn witness(elements: &[&[u8]]) -> Witness { Witness::from_slice(elements) }

    #[test]
    fn witnesses_of_p2mr_spends_parse() {
        // The 0xfa leaf spent with an empty initial stack (BIP-0360 spending vectors, group 0
        // input 4).
        let (script, control) = (leaf(FUTURE_LEAF), bytes(FUTURE_CONTROL));
        let w = witness(&[script.as_bytes(), &control]);
        let spend = P2mrSpend::from_witness(&w).unwrap();
        assert_eq!(spend.initial_stack().count(), 0);
        assert_eq!(spend.leaf_script(), script.as_script());
        assert_eq!(spend.leaf_version(), version(0xfa));
        assert_eq!(spend.merkle_branch().len(), 1);
        assert_eq!(spend.annex(), None);
        assert_eq!(spend.compute_merkle_root(), node(ROOT));

        // A signature, the tapscript leaf, its control block and an annex.
        let (script, control) = (leaf(TAPSCRIPT_LEAF), bytes(TAPSCRIPT_CONTROL));
        let (signature, annex) = ([0x11; 64], [0x50, 0x01, 0x02]);
        let w = witness(&[&signature, script.as_bytes(), &control, &annex]);
        let spend = P2mrSpend::from_witness(&w).unwrap();
        assert_eq!(spend.initial_stack().collect::<Vec<_>>(), [&signature[..]]);
        assert_eq!(spend.leaf_script(), script.as_script());
        assert_eq!(spend.leaf_version(), LeafVersion::TapScript);
        assert_eq!(spend.annex().map(|a| a.as_bytes().to_vec()), Some(annex.to_vec()));
        assert_eq!(spend.compute_merkle_root(), node(ROOT));
    }

    #[test]
    fn malformed_witnesses_are_refused() {
        let (script, control) = (leaf(TAPSCRIPT_LEAF), bytes(TAPSCRIPT_CONTROL));
        let annex: &[u8] = &[0x50, 0xaa];
        let cases: [(Witness, P2mrSpendError); 7] = [
            (Witness::new(), P2mrSpendError::EmptyWitness),
            (witness(&[&control]), P2mrSpendError::FewerThanTwoElements),
            (witness(&[annex]), P2mrSpendError::FewerThanTwoElements),
            (witness(&[script.as_bytes(), annex]), P2mrSpendError::AnnexWithoutScript),
            (
                witness(&[script.as_bytes(), &[]]),
                P2mrSpendError::ControlBlock(P2mrControlBlockError::InvalidSize(0)),
            ),
            (
                witness(&[script.as_bytes(), &[0xc0]]),
                P2mrSpendError::ControlBlock(P2mrControlBlockError::InvalidControlByte(0xc0)),
            ),
            (
                witness(&[script.as_bytes(), &control[..2], annex]),
                P2mrSpendError::ControlBlock(P2mrControlBlockError::InvalidSize(2)),
            ),
        ];
        for (w, error) in cases {
            assert_eq!(P2mrSpend::from_witness(&w), Err(error));
        }
    }

    #[test]
    fn only_the_last_element_can_be_an_annex() {
        // A stack element starting with 0x50 is not an annex, and parsing leaves the witness as
        // it was.
        let (script, control) = (leaf(TAPSCRIPT_LEAF), bytes(TAPSCRIPT_CONTROL));
        let element: &[u8] = &[0x50, 0x01];
        let w = witness(&[element, script.as_bytes(), &control]);
        let before = w.clone();
        let spend = P2mrSpend::from_witness(&w).unwrap();
        assert_eq!(spend.annex(), None);
        assert_eq!(spend.initial_stack().collect::<Vec<_>>(), [element]);
        assert_eq!(w, before);
    }

    #[test]
    fn a_parsed_witness_gives_back_its_control_block_and_can_commit_to_another_root() {
        // The tapscript leaf with the control block of the 0xfa leaf parses: the commitment is
        // what fails.
        let (script, control) = (leaf(TAPSCRIPT_LEAF), bytes(FUTURE_CONTROL));
        let w = witness(&[script.as_bytes(), &control]);
        let spend = P2mrSpend::from_witness(&w).unwrap();
        assert_eq!(spend.to_control_block().serialize(), control);
        assert_ne!(spend.compute_merkle_root(), node(ROOT));
        assert!(!spend.to_control_block().verify_p2mr_commitment(node(ROOT), spend.leaf_script()));
    }

    #[test]
    fn spend_errors_name_their_cause() {
        assert_eq!(P2mrSpendError::EmptyWitness.to_string(), "empty P2MR witness");
        assert_eq!(
            P2mrSpendError::AnnexWithoutScript.to_string(),
            "P2MR witness of two elements ending in an annex"
        );
        assert_eq!(
            P2mrSpendError::FewerThanTwoElements.to_string(),
            "P2MR witness with fewer than two elements besides the annex"
        );
        let control_block = P2mrSpendError::ControlBlock(P2mrControlBlockError::InvalidSize(2));
        #[cfg(feature = "std")]
        {
            use std::error::Error as _;

            assert_eq!(control_block.to_string(), "invalid P2MR control block");
            let source = control_block.source().unwrap().to_string();
            assert_eq!(source, "invalid P2MR control block size: 2");
            assert!(P2mrSpendError::EmptyWitness.source().is_none());
            assert!(P2mrSpendError::AnnexWithoutScript.source().is_none());
            assert!(P2mrSpendError::FewerThanTwoElements.source().is_none());
        }
        #[cfg(not(feature = "std"))]
        assert_eq!(
            control_block.to_string(),
            "invalid P2MR control block: invalid P2MR control block size: 2"
        );
    }

    #[test]
    #[cfg(feature = "arbitrary")]
    fn arbitrary_control_blocks_are_decoded_ones() {
        use arbitrary::{Arbitrary as _, Unstructured};

        // `arbitrary` takes the size of a byte slice from the last byte of the data.
        let mut data = bytes(TAPSCRIPT_CONTROL);
        data.push(33);
        let control = P2mrControlBlock::arbitrary(&mut Unstructured::new(&data)).unwrap();
        assert_eq!(control.serialize(), bytes(TAPSCRIPT_CONTROL));
        assert_eq!(
            P2mrControlBlock::arbitrary(&mut Unstructured::new(&[0xc0, 0x01])).err(),
            Some(arbitrary::Error::IncorrectFormat)
        );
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
