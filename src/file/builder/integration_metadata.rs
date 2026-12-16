use std::{fmt::Debug, hash::Hash};

use crate::*;

pub trait AppendIntegrationKey<I: Integration>: Debug + PartialEq + Eq + Hash {
	fn append_to_metadata_builder(self, integration_metadata_builder: &mut IntegrationMetadataBuilder);
}

#[derive(Default)]
pub struct IntegrationMetadataBuilder {
	pub age_key_ids: Vec<<AgeIntegration as Integration>::KeyId>,
}

#[derive(Debug, thiserror::Error)]
pub enum IntegrationMetadataBuilderError {
	#[error(transparent)]
	Integration(#[from] IntegrationError),
	#[error("no integration keys were set, without them it's impossible to store the private data key")]
	MissingKeys,
}

impl IntegrationMetadataBuilder {
	pub fn into_integration_metadata(self, data_key: &DataKey) -> Result<IntegrationMetadata, IntegrationMetadataBuilderError> {
		if self.age_key_ids.is_empty() {
			return Err(IntegrationMetadataBuilderError::MissingKeys);
		}

		let mut integration_metadata = IntegrationMetadata::default();

		integration_metadata.add_keys::<AgeIntegration>(self.age_key_ids, data_key)?;

		Ok(integration_metadata)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn builder_disallows_missing_keys() {
		assert!(matches!(
			IntegrationMetadataBuilder::default().into_integration_metadata(&DataKey::mock()).unwrap_err(),
			IntegrationMetadataBuilderError::MissingKeys
		))
	}
}
