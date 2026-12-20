use bip39::WordCount;
use clap::Parser;

#[derive(Debug, Parser)]
struct Args {
	/// BIP-39 24-word phrase. If omitted, one is randomly generated.
	#[clap(long, default_value = "")]
	phrase: String,
	/// An optional BIP-39 password
	#[clap(long, default_value = "")]
	password: String,
	/// Path in the SLIP-27 hierarchy to print out. Should be in form `m/foo/bar`
	#[clap(long)]
	path: String,
}

fn main() {
	let args = Args::parse();
	let Some(path) = args.path.strip_prefix("m/") else {
		panic!("path must be in `m/foo/../bar` syntax")
	};
	let path = path.split("/");

	let mnemonic = if args.phrase.is_empty() {
		bip39::Mnemonic::generate(WordCount::Words24).unwrap()
	} else {
		bip39::Mnemonic::parse(args.phrase).expect("invalid BIP-39 phrase")
	};
	let master_seed = mnemonic.to_seed(args.password);

	let m = slip21_ng::MasterNode::new_from_seed(master_seed);
	let node = m.child(path);
	let key = node.key();
	println!("{}: {}", args.path, hex::encode(key));
}
