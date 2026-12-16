use std::fmt::Display;

use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(jiff::Timestamp);

impl Timestamp {
	pub fn now() -> Self {
		Self(jiff::Timestamp::from_second(jiff::Timestamp::now().as_second()).expect("valid Unix timestamp"))
	}
}

impl Display for Timestamp {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{:.0}", self.0)
	}
}

#[cfg(test)]
impl std::str::FromStr for Timestamp {
	type Err = jiff::Error;

	fn from_str(str: &str) -> Result<Self, Self::Err> {
		str.parse().map(Self)
	}
}

#[cfg(test)]
mod mock {
	use crate::*;

	impl MockTestUtil for Timestamp {
		fn mock() -> Self {
			Self::mock_display().parse().unwrap()
		}
	}

	impl MockDisplayTestUtil for Timestamp {
		fn mock_display() -> String {
			"2023-12-27T20:37:05Z".to_string()
		}
	}
}

#[cfg(test)]
mod tests {
	use crate::*;

	#[test]
	fn displays_date_time_correctly() {
		DisplayTestUtils::assert_display::<Timestamp>();
	}

	#[test]
	fn skips_nanosecond_display() {
		assert_eq!(Timestamp::mock_display().len(), Timestamp::now().to_string().len())
	}
}
