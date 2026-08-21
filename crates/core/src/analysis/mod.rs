mod analyzer;
pub(crate) mod extensions;
mod font_info;
pub(crate) mod installers;
mod pe_info;
mod sibling_files;
mod r#trait;

pub use analyzer::Analyzer;
pub use font_info::FontInfo;
pub use installers::{
    font::FontAnalysis,
    zip::{MatchedInstaller, Zip},
};
pub use pe_info::PeInfo;
pub use sibling_files::SiblingFiles;
pub use r#trait::Installers;
