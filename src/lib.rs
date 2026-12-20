#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, doc(auto_cfg))]
#![no_std]
#![forbid(unsafe_code)]

//! A pure rust, `no_std` + `forbid(unsafe_code)` implementation of [SLIP-0021][SLIP-21]:
//! Hierarchical derivation of secret keys.
//!
//! # Cargo features
//! - `zeroize`: zeroize on drop.
//!
//! # Example
//! ```
//! let m = slip21_ng::MasterNode::new_from_seed("output of BIP-39 here");
//!
//! // We can generate nodes (and their corresponding keys) one by one:
//! let middle = m.child(&["middle"]); // full path is m / "middle"
//! let leaf1 = middle.child(["leaf"]); // full path is m / "middle" / "leaf"
//!
//! // Or we can generate them by giving the whole path:
//! let leaf2 = m.child(&["middle", "leaf"]);
//! assert_eq!(leaf1.key(), leaf2.key());
//!
//! // Once we have a node, we can retrieve its key, returning 32 bytes of secret
//! // entropy that can be fed as an input to a key algo, such as AES-256 or ML-DSA.
//! let leaf_key: &[u8; 32] = leaf1.key().as_ref();
//! ```
//!
//! [SLIP-21]: https://github.com/satoshilabs/slips/blob/master/slip-0021.md

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha512;

type HmacSha512 = Hmac<Sha512>;

const MASTER_CONTEXT: &[u8] = b"Symmetric key seed";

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
		value.0.copied()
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

impl core::fmt::Debug for Node {
	fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
		f.debug_tuple("Node").finish_non_exhaustive()
	}
}

#[cfg(feature = "zeroize")]
mod zeroize {
	use super::*;

	impl ::zeroize::ZeroizeOnDrop for Node {}
	impl Drop for Node {
		fn drop(&mut self) {
			use ::zeroize::Zeroize;
			self.0.zeroize();
		}
	}

	impl ::zeroize::ZeroizeOnDrop for SecretKey {}
	impl Drop for SecretKey {
		fn drop(&mut self) {
			use ::zeroize::Zeroize;
			self.0.zeroize();
		}
	}

	impl ::zeroize::ZeroizeOnDrop for MasterNode {}
}

struct Split<'a> {
	child_entropy: &'a [u8; 32],
	key: &'a [u8; 32],
}

#[cfg(test)]
mod test {
	use hex_literal::hex;

	use crate::{MasterNode, Node};

	#[test]
	fn node_roundtrips() {
		let inner = [0; 64];
		let node = Node::deserialize(inner);

		assert_eq!(node.serialize(), &inner);
		assert_eq!(node.0, Node::deserialize(*node.serialize()).0);
	}

	#[test]
	fn spec_example() {
		let s = hex!(
			"c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8"
		);
		let expected_m =
			hex!("dbf12b44133eaab506a740f6565cc117228cbf1dd70635cfa8ddfdc9af734756");
		let expected_slip21 =
			hex!("1d065e3ac1bbe5c7fad32cf2305f7d709dc070d672044a19e610c77cdf33de0d");
		let expected_encrypt =
			hex!("ea163130e35bbafdf5ddee97a17b39cef2be4b4f390180d65b54cf05c6a82fde");
		let expected_auth =
			hex!("47194e938ab24cc82bfa25f6486ed54bebe79c40ae2a5a32ea6db294d81861a6");

		let m = MasterNode::new_from_seed(s);
		assert_eq!(m.key().0, expected_m);

		let slip21 = m.child(["SLIP-0021"]);
		assert_eq!(slip21.key().0, expected_slip21);

		let encrypt = slip21.child(["Master encryption key"]);
		assert_eq!(encrypt.key().0, expected_encrypt);
		assert_eq!(
			m.child(["SLIP-0021", "Master encryption key"]).key().0,
			expected_encrypt
		);

		let auth = slip21.child(["Authentication key"]);
		assert_eq!(auth.key().0, expected_auth);
		assert_eq!(
			m.child(["SLIP-0021", "Authentication key"]).key().0,
			expected_auth
		);
	}
}
