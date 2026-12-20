//! SLIP-0021: Hierarchical derivation of secret keys
//!
//! # Cargo features
//! - `zeroize`: zeroize on drop.
//!
//! # Example
//!
//! ```
//! let master = slip21_ng::MasterNode::new_from_seed("output of BIP-39 here");
//!
//! // we can generate various keys. Here we generate AES-256 and ed25519 keys for
//! // both alice and bob, two pseudonyms (subtrees) on the same key hierarchy.
//!
//! let bob = master.child(&["bob"]);
//! let bob_encryption_key = bob.child(["AES-256"]).key();
//! let bob_signing_key = bob.child(["ed25519"]).key();
//!
//! let alice_encryption_key = master.child(["alice", "AES-256"]);
//! let alice_signing_key = bob.child(["alice", "ed25519"]).key();
//! ```

#![no_std]
#![forbid(unsafe_code)]

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha512;

type HmacSha512 = Hmac<Sha512>;

const MASTER_CONTEXT: &'static [u8] = b"Symmetric key seed";

/// A [`Node`]'s 32-byte secret key.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(pub [u8; 32]);

impl SecretKey {
	pub const fn copied(&self) -> Self {
		Self(self.0)
	}
}

impl AsRef<[u8; 32]> for SecretKey {
	fn as_ref(&self) -> &[u8; 32] {
		&self.0
	}
}

impl AsRef<[u8]> for SecretKey {
	fn as_ref(&self) -> &[u8] {
		&self.0
	}
}

impl core::fmt::Debug for SecretKey {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		f.debug_tuple("SecretKey").finish_non_exhaustive()
	}
}

#[cfg(feature = "zeroize")]
impl Drop for SecretKey {
	fn drop(&mut self) {
		use zeroize::Zeroize;

		self.0.zeroize();
	}
}

#[cfg(feature = "zeroize")]
impl zeroize::ZeroizeOnDrop for SecretKey {}

/// The root ("master") node of a SLIP-21 hierarchy.
#[derive(Clone, Debug)]
pub struct MasterNode(Node);

impl MasterNode {
	/// Constructs a `MasterNode` from a seed. Typically comes from a BIP-39 seed.
	pub fn new_from_seed(seed: impl AsRef<[u8]>) -> Self {
		let mut mac = HmacSha512::new_from_slice(MASTER_CONTEXT)
			.expect("infallible: HMAC can take key of any size");
		mac.update(seed.as_ref());
		let array: [u8; 64] = mac.finalize().into_bytes().into();

		Self(Node(array))
	}

	/// The secret key associated with this node
	pub const fn key(&self) -> SecretKey {
		self.0.key()
	}

	/// A child node with the provided path.
	///
	/// - `path` is relative to `self`. An empty `path` returns `self`.
	/// - Each element in `path` is itself a byte-string, indicating a node's label.
	/// - The node returned is the one you get by popping from the head of the `path`
	///   slice one by one and selecting the child node by that label, until you have
	///   reached the end of `path`.
	///
	/// # Example
	///
	/// ```
	/// let root = slip21_ng::MasterNode::new_from_seed(b"foobar");
	/// let middle = root.child(&["middle"]);
	/// let leaf = middle.child(&["leaf"]);
	///
	/// assert_eq!(root.key(), root.child(core::iter::empty::<&[u8]>()).key());
	/// assert_eq!(leaf.key(), root.child(["middle", "leaf"]).key());
	/// ```
	pub fn child(&self, path: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Node {
		self.0.child(path)
	}

	pub const fn copied(&self) -> Self {
		Self(self.0.copied())
	}

	pub const fn as_node(&self) -> &Node {
		&self.0
	}

	pub const fn to_node(&self) -> Node {
		self.0.copied()
	}
}

impl AsRef<Node> for MasterNode {
	fn as_ref(&self) -> &Node {
		self.as_node()
	}
}

impl From<MasterNode> for Node {
	fn from(value: MasterNode) -> Self {
		value.0
	}
}

/// A node in a SLIP-21 hierarchy.
#[derive(Clone)]
pub struct Node([u8; 64]);

impl Node {
	/// Same as [`MasterNode::key()`].
	pub const fn key(&self) -> SecretKey {
		SecretKey(*self.split().key)
	}

	/// Same as [`MasterNode::child()`].
	pub fn child(&self, path: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Node {
		let mut current = self.copied();
		for label in path {
			let mut mac = HmacSha512::new_from_slice(current.split().child_entropy)
				.expect("infallible: HMAC can take key of any size");
			mac.update(b"\x00");
			mac.update(label.as_ref());
			current = Node(mac.finalize().into_bytes().into());
		}

		current
	}

	pub const fn copied(&self) -> Self {
		Self(self.0)
	}

	/// Deserializes a `Node` from bytes. Typically you don't need to use this function.
	pub const fn deserialize(bytes: [u8; 64]) -> Self {
		Self(bytes)
	}

	/// Serializes a `Node` to bytes. Typically you don't need to use this function.
	pub const fn serialize(&self) -> &[u8; 64] {
		&self.0
	}

	const fn split(&self) -> Split<'_> {
		let ([child_entropy, key], []) = self.0.as_chunks::<32>() else {
			unreachable!()
		};

		Split { child_entropy, key }
	}
}

#[cfg(feature = "zeroize")]
impl zeroize::ZeroizeOnDrop for Node {}

#[cfg(feature = "zeroize")]
impl Drop for Node {
	fn drop(&mut self) {
		use zeroize::Zeroize;

		self.0.zeroize();
	}
}

impl core::fmt::Debug for Node {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		f.debug_tuple("Node").finish_non_exhaustive()
	}
}

struct Split<'a> {
	child_entropy: &'a [u8; 32],
	key: &'a [u8; 32],
}

#[cfg(test)]
mod test {
	use crate::Node;

	#[test]
	fn node_roundtrips() {
		let inner = [0; 64];
		let node = Node::deserialize(inner);

		assert_eq!(node.serialize(), &inner);
		assert_eq!(node.0, Node::deserialize(*node.serialize()).0);
	}
}
