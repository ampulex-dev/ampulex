//! Filter lists. Domain rules compile into a compact sorted set that DNS and
//! the proxy share; URL and cosmetic rules live behind the `url` feature.

mod compile;
mod parse;
mod pattern;
mod regex;
mod set;
#[cfg(feature = "url")]
pub mod url;

pub use compile::{CompileError, Compiler, Inspection, ListCount, Plan, inspect_list, url_hash_of_nothing};
pub use parse::{PARSER_REVISION, Rule, Scope, is_applicable, is_domain_rule, is_redirect, parse_line};
pub use set::{DomainSet, FormatError, Hit};
