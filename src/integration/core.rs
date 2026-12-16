use crate::*;
use std::fmt::Debug;

pub trait Integration: Sized {
	const NAME: &'static str;
	type KeyId: AppendIntegrationKey<Self>;
	type PrivateKey;
	type Config: IntegrationConfig<Self>;

	fn parse_key_id(key_id_str: &str) -> IntegrationResult<Self::KeyId>;

	fn parse_private_key(private_key_str: impl AsRef<str>) -> IntegrationResult<Self::PrivateKey>;

	fn encrypt_data_key(key_id: &Self::KeyId, data_key: &DataKey) -> IntegrationResult<String>;

	fn decrypt_data_key(key_id: &Self::KeyId, encrypted_data_key: &str) -> IntegrationResult<Option<DataKey>>;

	fn select_metadata_units(integration_metadata: &mut IntegrationMetadata) -> &mut IntegrationMetadataUnits<Self>;
}

pub trait IntegrationConfig<I: Integration>: Debug + PartialEq {
	const INCLUDE_DATA_KEY_CREATED_AT: bool;

	fn new(key_id: I::KeyId) -> Self;

	fn key_id(&self) -> &I::KeyId;
}
