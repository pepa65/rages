use crate::*;

fn check(encrypted: &str, plaintext: &str) -> anyhow::Result<()> {
	AgeIntegration::use_test_identity();
	let (file, saved) = encrypted
		.parse::<RopsFile<EncryptedFile<AES256GCM, SHA512>, YamlFileFormat>>()?
		.decrypt_and_save_parameters::<YamlFileFormat>()?;
	pretty_assertions::assert_eq!(plaintext, file.map().to_string());
	pretty_assertions::assert_eq!(encrypted, file.encrypt_with_saved_parameters::<AES256GCM, YamlFileFormat>(saved)?.to_string());
	Ok(())
}

macro_rules! fixture {
	($name:ident) => {
		#[test]
		fn $name() -> anyhow::Result<()> {
			check(
				include_str!(concat!("../tests/sops_references/age_", stringify!($name), ".yaml")),
				include_str!(concat!("../tests/sops_references/age_", stringify!($name), "_plaintext.yaml")),
			)
		}
	};
}
fixture!(example);
fixture!(empty_value);
fixture!(encrypted_suffix);
fixture!(encrypted_regex);
fixture!(unencrypted_suffix);
fixture!(unencrypted_regex);
fixture!(mac_only_encrypted);
