mod core;
pub use core::Integration;
pub(crate) use core::IntegrationConfig;

mod error;
pub(crate) use error::{IntegrationError, IntegrationResult};

mod age;
#[cfg(test)]
pub(crate) use age::AgeConfig;
pub use age::AgeIntegration;

#[cfg(test)]
mod test_utils;
#[cfg(test)]
pub use test_utils::IntegrationTestUtils;

#[cfg(test)]
mod test_suite;
#[cfg(test)]
pub(crate) use test_suite::generate_integration_test_suite;
