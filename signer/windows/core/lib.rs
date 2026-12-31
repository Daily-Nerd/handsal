//! The platform-neutral core of the handsal signer: the canonical subset, the emitter, the draft,
//! the renderer and the command line contract. Nothing here touches a key, a prompt or an
//! operating system API; the key backends live behind the commands that need them.
//!
//! `sign`, `keygen` and `pubkey` have no public function: a caller outside the core reaches them through
//! `cli::run` or `signer_port::SignerPort`.
//!
//! ```
//! use handsal_core::cli::run;
//! use handsal_core::ports::Command;
//! ```
//! ```compile_fail
//! use handsal_core::sign::sign;
//! ```
//!
//! The in-process adapter is private, so no answer of the signer is read without the port's checks (CF-22).
//!
//! ```compile_fail
//! use handsal_core::inprocess;
//! ```

#![forbid(unsafe_code)]

pub mod act_scope;
pub mod acts;
pub mod agree;
pub mod cli;
pub mod commands;
pub mod der;
pub mod devicekey;
pub mod display;
pub mod draft;
pub mod emit;
pub mod encoding;
pub mod forms;
pub mod genesis;
mod inprocess;
pub mod json;
pub mod keybackend;
pub mod limits;
pub mod methods;
pub mod person;
pub mod policy;
pub mod ports;
pub mod process;
pub mod profiles;
pub mod prompt_guard;
pub mod public_verify;
pub mod registry;
pub mod render;
pub mod render_attach;
pub mod render_genesis;
pub mod render_lines;
pub mod sha256;
mod sign;
pub mod signer_port;
pub mod subset;
pub mod text;
pub mod value;
