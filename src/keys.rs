// Classic keys remain available for existing SOPS and age consumers.
#![allow(deprecated, reason = "Explicit classic compatibility with age 0.13")]
use age::{pq, secrecy::SecretString, x25519};
use std::{
	fmt,
	hash::{Hash, Hasher},
	str::FromStr,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
	Pq(Box<pq::Recipient>),
	Classic(x25519::Recipient),
}

impl Recipient {
	pub fn is_pq(&self) -> bool {
		matches!(self, Self::Pq(_))
	}
	pub fn as_age(&self) -> &dyn age::Recipient {
		match self {
			Self::Pq(k) => k.as_ref(),
			Self::Classic(k) => k,
		}
	}
}

impl FromStr for Recipient {
	type Err = &'static str;
	fn from_str(s: &str) -> Result<Self, Self::Err> {
		s.parse::<pq::Recipient>().map(|k| Self::Pq(Box::new(k))).or_else(|_| s.parse().map(Self::Classic))
	}
}
impl fmt::Display for Recipient {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Pq(k) => k.fmt(f),
			Self::Classic(k) => k.fmt(f),
		}
	}
}
impl Hash for Recipient {
	fn hash<H: Hasher>(&self, state: &mut H) {
		self.to_string().hash(state);
	}
}

#[derive(Clone)]
pub enum Identity {
	Pq(Box<pq::Identity>),
	Classic(x25519::Identity),
}
impl FromStr for Identity {
	type Err = &'static str;
	fn from_str(s: &str) -> Result<Self, Self::Err> {
		s.parse::<pq::Identity>().map(|k| Self::Pq(Box::new(k))).or_else(|_| s.parse().map(Self::Classic))
	}
}
impl Identity {
	pub fn generate() -> Self {
		Self::Pq(Box::new(pq::Identity::generate()))
	}
	pub fn generate_classic() -> Self {
		Self::Classic(x25519::Identity::generate())
	}
	pub fn to_public(&self) -> Recipient {
		match self {
			Self::Pq(k) => Recipient::Pq(Box::new(k.to_public())),
			Self::Classic(k) => Recipient::Classic(k.to_public()),
		}
	}
	pub fn secret(&self) -> SecretString {
		match self {
			Self::Pq(k) => k.to_string(),
			Self::Classic(k) => k.to_string(),
		}
	}
	pub fn as_age(&self) -> &dyn age::Identity {
		match self {
			Self::Pq(k) => k.as_ref(),
			Self::Classic(k) => k,
		}
	}
}
