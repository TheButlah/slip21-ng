# SLIP-21: Hierarchical derivation of secret keys

This is a pure-rust implementation of [SLIP-21][SLIP-21]. It allows deriving a
hierarchy of secret keys from a single master secret, typically produced by
[BIP-39][BIP-39].

It is typically used in cryptographic accounts or crypto wallets, to allow easy
key backup/recovery.

This crate targets no-std without alloc, and is entirely written by hand without
the assistance of AI.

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
