//! Bounded regexp2-compatible profile for ASCII DNS presentation names.
extern crate alloc;
#[path = "../vendor/fancy-regex-0.16.2/src/lib.rs"]
#[allow(dead_code, unused_imports, clippy::all)]
mod backend;

pub use backend::profile::{CompiledRegexSet, Error, QueryBudget, RegexSet};
