use serde::{Deserialize, Serialize};

use crate::*;

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IntegrationMetadata {
	#[serde(skip_serializing_if = "IntegrationMetadataUnits::is_empty", default)]
	pub age: IntegrationMetadataUnits<AgeIntegration>,
}

impl IntegrationMetadata {
	pub fn add_keys<I: Integration>(&mut self, key_ids: impl IntoIterator<Item = I::KeyId>, data_key: &DataKey) -> IntegrationResult<()>
	where
		I::KeyId: Clone,
	{
		key_ids
			.into_iter()
			.map(|key_id| I::Config::new(key_id))
			.map(|integration_config| IntegrationMetadataUnit::<I>::new(integration_config, data_key))
			.try_for_each(|integration_metadata_unit_result| {
				I::select_metadata_units(self).insert(integration_metadata_unit_result?);
				Ok(())
			})
	}

	pub fn decrypt_data_key(&self) -> IntegrationResult<Option<DataKey>> {
		if let Some(decrypt_result) = self
			.age
			.values()
			.find_map(|age_metadata| AgeIntegration::decrypt_data_key(&age_metadata.config.key_id, &age_metadata.encrypted_data_key).transpose())
		{
			return decrypt_result.map(Some);
		}

		Ok(None)
	}
}

#[cfg(test)]
mod mock {
	use super::*;

	impl MockTestUtil for IntegrationMetadata {
		fn mock() -> Self {
			Self { age: MockTestUtil::mock() }
		}
	}
}

// Using age keys rather than stub integration to avoid setting adding test fields in
// `IntegrationMetadata`.
#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn adds_keys() {
		let mut integration_metadata = IntegrationMetadata::default();
		assert!(integration_metadata.age.is_empty());

		integration_metadata
			.add_keys::<AgeIntegration>(Some(<AgeIntegration as Integration>::KeyId::mock()), &DataKey::mock())
			.unwrap();

		assert!(!integration_metadata.age.is_empty())
	}
}
