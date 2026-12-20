# SLIP-21: Hierarchical derivation of secret keys

A pure rust, `no_std` + `forbid(unsafe_code)` implementation of [SLIP-0021][SLIP-21].

It allows deriving a hierarchy of secret keys from a single master secret,
typically produced by a [BIP-39][BIP-39] recovery phrase.

It is typically used in cryptographic accounts or crypto wallets, to allow easy key
backup/recovery.

> [!NOTE]
> This crate is written entirely by hand, without the assistance of AI.

## Example

```rust
let m = slip21_ng::MasterNode::new_from_seed("output of BIP-39 here");

// We can generate nodes (and their corresponding keys) one by one:
let middle = m.child(&["middle"]); // full path is m / "middle"
let leaf1 = middle.child(["leaf"]); // full path is m / "middle" / "leaf"

// Or we can generate them by giving the whole path:
let leaf2 = m.child(&["middle", "leaf"]);
assert_eq!(leaf1.key(), leaf2.key());

// Once we have a node, we can retrieve its key, returning 32 bytes of secret
// entropy that can be fed as an input to a key algo, such as AES-256 or ML-DSA.
let leaf_key: &[u8; 32] = leaf1.key().as_ref();
```

## License

Unless otherwise specified, all code in this repository is dual-licensed under
either:

- MIT-0 License ([LICENSE-MIT-0](LICENSE-MIT-0))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option. This means you can select the license you prefer!

Any contribution intentionally submitted for inclusion in the work by you, shall be
dual licensed as above, without any additional terms or conditions.

[SLIP-21]: https://github.com/satoshilabs/slips/blob/master/slip-0021.md
[BIP-39]: https://bitcoin.org/bip/39/
