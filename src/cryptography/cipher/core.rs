use std::fmt::Debug;

use hybrid_array::ArraySize;

use crate::*;

pub trait Cipher: Sized + private::SealedCipher {
	const NAME: &'static str;

	type NonceSize: ArraySize + Debug + PartialEq;

	type AuthorizationTagSize: ArraySize + Debug + PartialEq;

	type Error: std::error::Error + Send + Sync + 'static;

	fn encrypt(
		nonce: &Nonce<Self::NonceSize>, data_key: &DataKey, in_place_buffer: &mut [u8], associated_data: &[u8],
	) -> Result<AuthorizationTag<Self>, Self::Error>;

	fn decrypt(
		nonce: &Nonce<Self::NonceSize>, data_key: &DataKey, in_place_buffer: &mut [u8], associated_data: &[u8], authorization_tag: &AuthorizationTag<Self>,
	) -> Result<(), Self::Error>;
}

mod private {
	pub trait SealedCipher {}

	impl SealedCipher for crate::AES256GCM {}

	#[cfg(test)]
	impl SealedCipher for crate::StubCipher {}
}
