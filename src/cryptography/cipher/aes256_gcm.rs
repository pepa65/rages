use aes_gcm::{AeadCore, AeadInOut, Aes256Gcm, AesGcm, KeyInit, aes::Aes256};
use hybrid_array::typenum::U32;

use crate::*;

#[derive(Debug, PartialEq)]
pub struct AES256GCM;

impl AES256GCM {
	pub fn cipher(data_key: &DataKey) -> AesGcm<Aes256, <Self as Cipher>::NonceSize, <Self as Cipher>::AuthorizationTagSize> {
		AesGcm::new(data_key.as_array())
	}
}

impl Cipher for AES256GCM {
	const NAME: &'static str = "AES256_GCM";

	type NonceSize = U32;

	type AuthorizationTagSize = <Aes256Gcm as AeadCore>::TagSize;

	type Error = aes_gcm::Error;

	fn encrypt(
		nonce: &Nonce<Self::NonceSize>, data_key: &DataKey, in_place_buffer: &mut [u8], associated_data: &[u8],
	) -> Result<AuthorizationTag<Self>, Self::Error> {
		Self::cipher(data_key).encrypt_inout_detached(nonce.as_array(), associated_data, in_place_buffer.into()).map(Into::into)
	}

	fn decrypt(
		nonce: &Nonce<Self::NonceSize>, data_key: &DataKey, in_place_buffer: &mut [u8], associated_data: &[u8], authorization_tag: &AuthorizationTag<Self>,
	) -> Result<(), Self::Error> {
		Self::cipher(data_key).decrypt_inout_detached(nonce.as_array(), associated_data, in_place_buffer.into(), authorization_tag.as_ref())
	}
}
