use age::secrecy::ExposeSecret;
use anyhow::{Result, anyhow, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use rages::keys::{Identity, Recipient};
use rages::{
	cryptography::{cipher::AES256GCM, hasher::SHA512},
	file::{RopsFile, builder::RopsFileBuilder, format::*, state::EncryptedFile},
	integration::AgeIntegration,
};
use std::{
	fs,
	io::{self, IsTerminal, Read, Write},
	path::PathBuf,
};

#[derive(Parser)]
#[clap(version, about, infer_subcommands = true)]
#[clap(help_template(
	"\
{name} {version} - {about}
{usage-heading} {usage}
{all-args}
"
))]
struct Cli {
	#[command(subcommand)]
	command: Command,
}
#[derive(Subcommand)]
enum Command {
	/// Create (identity) private key file and print (recipient) public key
	Keygen {
		/// Generate an X25519 key instead of a hybrid PQ key
		#[arg(short, long)]
		classic: bool,
		#[arg(value_name = "PRIV_KEY")]
		path: PathBuf,
	},
	/// Encrypt raw bytes or a structured document
	Encrypt {
		/// One or more age public keys (recipients) or paths to public keys
		#[arg(required = true, num_args = 1.., value_name = "PUB_KEY")]
		recipient: Vec<String>,
		#[arg(short, long, value_enum, default_value = "age")]
		format: Format,
	},
	/// Authenticate and decrypt before emitting plaintext
	Decrypt {
		/// Path to the age private key (identity)
		#[arg(value_name = "PRIV_KEY")]
		identity: PathBuf,
		#[arg(short, long, value_enum, default_value = "age")]
		format: Format,
	},
}
#[derive(Clone, Copy, ValueEnum)]
enum Format {
	Age,
	Yaml,
	Json,
	Toml,
}
enum Action {
	Encrypt(Vec<Recipient>),
	Decrypt(Vec<Identity>),
}

// SOPS checks the format version on import. Keep the producer identifiable.
#[derive(serde::Serialize)]
struct Document<'a, T, M> {
	#[serde(flatten)]
	data: &'a T,
	sops: Metadata<'a, M>,
}
#[derive(serde::Serialize)]
struct Metadata<'a, M> {
	#[serde(flatten)]
	fields: &'a M,
	version: &'static str,
}

fn encode<F: FileFormat>(file: RopsFile<EncryptedFile<AES256GCM, SHA512>, F>, format: Format) -> Result<String> {
	if matches!(format, Format::Toml) {
		return Ok(file.to_string());
	}
	let doc = Document { data: file.map(), sops: Metadata { fields: file.metadata(), version: "3.13.3+rages" } };
	let mut out = F::serialize_to_string(&doc)?;
	if matches!(format, Format::Yaml) {
		// Go YAML treats unquoted RFC3339 values as times. SOPS expects a string.
		let stamp = file.metadata().last_modified.to_string();
		let line = format!("\n  lastmodified: {stamp}\n");
		if let Some(pos) = out.rfind(&line) {
			out.replace_range(pos..pos + line.len(), &format!("\n  lastmodified: \"{stamp}\"\n"));
		}
	}
	Ok(out)
}

fn transform(format: Format, action: Action, input: &[u8]) -> Result<Vec<u8>> {
	macro_rules! structured {
		($fmt:ty) => {{
			let text = std::str::from_utf8(input)?;
			let output = match action {
				Action::Encrypt(keys) => encode(
					RopsFileBuilder::<$fmt>::new(text)
						.map_err(|_| anyhow!("invalid plaintext document"))?
						.add_integration_keys::<AgeIntegration>(keys)
						.encrypt::<AES256GCM, SHA512>()
						.map_err(|_| anyhow!("document encryption failed"))?,
					format,
				)?,
				Action::Decrypt(keys) => AgeIntegration::with_identities(keys, || -> Result<String> {
					Ok(text
						.parse::<RopsFile<EncryptedFile<AES256GCM, SHA512>, $fmt>>()
						.map_err(|_| anyhow!("invalid encrypted document"))?
						.decrypt::<$fmt>()
						.map_err(|_| anyhow!("document authentication or decryption failed"))?
						.map()
						.to_string())
				})?,
			};
			Ok(output.into_bytes())
		}};
	}
	match format {
		Format::Yaml => structured!(YamlFileFormat),
		Format::Json => structured!(JsonFileFormat),
		Format::Toml => structured!(TomlFileFormat),
		Format::Age => {
			let mut out = Vec::new();
			match action {
				Action::Encrypt(keys) => {
					let mut writer = age::Encryptor::with_recipients(keys.iter().map(Recipient::as_age))?.wrap_output(&mut out)?;
					writer.write_all(input)?;
					writer.finish()?;
				}
				Action::Decrypt(keys) => {
					let reader = age::armor::ArmoredReader::new(input);
					age::Decryptor::new(reader)?.decrypt(keys.iter().map(Identity::as_age))?.read_to_end(&mut out)?;
				}
			}
			Ok(out)
		}
	}
}
fn read_recipients(args: &[String]) -> Result<Vec<Recipient>> {
	let mut keys = Vec::new();
	for arg in args {
		if let Ok(key) = arg.parse::<Recipient>() {
			keys.push(key);
			continue;
		}
		ensure!(!arg.starts_with("AGE-SECRET-KEY-"), "expected a public key, received a private key");
		let text = fs::read_to_string(arg).map_err(|err| anyhow!("invalid recipient or unreadable public-key file {arg:?}: {err}"))?;
		let start = keys.len();
		for (index, line) in text.lines().enumerate() {
			let line = line.trim();
			if !line.is_empty() && !line.starts_with('#') {
				keys.push(line.parse::<Recipient>().map_err(|_| anyhow!("invalid public key in {arg:?} on line {}", index + 1))?);
			}
		}
		ensure!(keys.len() > start, "no public keys in {arg:?}");
	}
	Ok(keys)
}

fn main() -> Result<()> {
	let (format, action) = match Cli::parse().command {
		Command::Keygen { path, classic } => {
			let key = if classic { Identity::generate_classic() } else { Identity::generate() };
			let mut options = fs::OpenOptions::new();
			#[cfg(unix)]
			{
				use std::os::unix::fs::OpenOptionsExt;
				options.mode(0o600);
			}
			let mut file = options.write(true).create_new(true).open(path)?;
			writeln!(file, "{}", key.secret().expose_secret())?;
			println!("{}", key.to_public());
			return Ok(());
		}
		Command::Encrypt { recipient, format } => {
			ensure!(!io::stdout().is_terminal(), "redirect ciphertext to a file or pipe");
			let keys = read_recipients(&recipient)?;
			if let Some(first) = keys.first() {
				ensure!(keys.iter().all(|k| k.is_pq() == first.is_pq()), "cannot mix post-quantum and classic recipients in one file");
			}
			(format, Action::Encrypt(keys))
		}
		Command::Decrypt { identity, format } => {
			let contents = age::secrecy::SecretString::from(fs::read_to_string(identity)?);
			let lines: Vec<_> = contents.expose_secret().lines().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('#')).collect();
			ensure!(!lines.is_empty(), "empty identity file");
			let keys = lines
				.iter()
				.map(|s| s.parse::<Identity>().map_err(|_| anyhow!("expected native age PQ or X25519 identities")))
				.collect::<Result<Vec<_>>>()?;
			(format, Action::Decrypt(keys))
		}
	};
	let mut input = Vec::new();
	io::stdin().read_to_end(&mut input)?;
	let result = transform(format, action, &input);
	io::stdout().lock().write_all(&result?)?;
	Ok(())
}

#[cfg(test)]
mod cli_tests {
	#[test]
	fn accepts_command_prefixes() {
		assert!(matches!(Cli::try_parse_from(["rages", "e", "pub"]).unwrap().command, Command::Encrypt { .. }));
		assert!(matches!(Cli::try_parse_from(["rages", "dec", "key"]).unwrap().command, Command::Decrypt { .. }));
		assert!(Cli::try_parse_from(["rages", "unknown"]).is_err());
	}
	use super::*;

	#[test]
	fn positional_keys_are_required() {
		for cmd in ["encrypt", "decrypt"] {
			assert!(Cli::try_parse_from(["rages", cmd]).is_err());
		}
		assert!(Cli::try_parse_from(["rages", "decrypt", "one", "two"]).is_err());
	}

	#[test]
	fn accepts_multiple_recipients_before_format() {
		let cli = Cli::try_parse_from(["rages", "encrypt", "one", "two", "-f", "yaml"]).unwrap();
		assert!(matches!(cli.command, Command::Encrypt { recipient, format: Format::Yaml } if recipient == ["one", "two"]));
	}
}
