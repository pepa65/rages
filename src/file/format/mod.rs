mod core;
pub use core::FileFormat;

mod yaml;
pub use yaml::YamlFileFormat;

mod json;
pub use json::JsonFileFormat;

mod toml;
pub use toml::TomlFileFormat;

mod adapters;
pub(crate) use adapters::{FileFormatKeyAdapter, FileFormatMapAdapter, FileFormatValueAdapter};

mod map;
pub(crate) use map::FormatToInternalMapError;
pub use map::RopsFileFormatMap;

#[cfg(test)]
mod test_utils;
#[cfg(test)]
pub use test_utils::{FileFormatTestSuiteUtils, FileFormatTestUtils, MockFileFormatUtil};

#[cfg(test)]
mod test_suite;
#[cfg(test)]
pub(crate) use test_suite::{generate_file_format_test_suite, generate_integration_metadata_test_suite};
