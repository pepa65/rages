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
#[clap(version, about)]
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
	/// Create a new private identity file and print its public recipient
	Keygen {
		/// Generate a classic X25519 key for older clients instead of a hybrid PQ key
		#[arg(long)]
		classic: bool,
		path: PathBuf,
	},
	/// Encrypt raw bytes or a structured document
	Encrypt {
		#[arg(short, long, required = true)]
		recipient: Vec<String>,
		#[arg(short, long, value_enum, default_value = "age")]
		format: Format,
	},
	/// Authenticate and decrypt before emitting plaintext
	Decrypt {
		#[arg(short, long)]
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
			let keys = recipient
				.iter()
				.map(|s| s.parse::<Recipient>().map_err(|_| anyhow!("invalid age recipient")))
				.collect::<Result<Vec<_>>>()?;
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
	ensure!(!io::stdout().is_terminal(), "redirect stdout to a file or pipe");
	let mut input = Vec::new();
	io::stdin().read_to_end(&mut input)?;
	let result = transform(format, action, &input);
	io::stdout().lock().write_all(&result?)?;
	Ok(())
}
