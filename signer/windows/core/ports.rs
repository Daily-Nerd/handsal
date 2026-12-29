//! The byte transport under the signer port (CF-20 to CF-22): the closed command list and what an adapter moves.
//!
//! An adapter moves bytes and nothing else. It cannot return a parsed object, so no adapter can skip a check of
//! `signer_port`. There is no command that signs raw bytes and none that takes a signing context (SG-04).

/// The commands every signer has (SG-01). `pin-read` is one host's command and has no member here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Version,
    Keygen,
    Pubkey,
    Emit,
    Render,
    Sign,
    Agree,
}

impl Command {
    pub const ALL: [Command; 7] =
        [Command::Version, Command::Keygen, Command::Pubkey, Command::Emit, Command::Render, Command::Sign, Command::Agree];

    /// The argument the signer binary takes.
    pub fn name(self) -> &'static str {
        match self {
            Command::Version => "version",
            Command::Keygen => "keygen",
            Command::Pubkey => "pubkey",
            Command::Emit => "emit",
            Command::Render => "render",
            Command::Sign => "sign",
            Command::Agree => "agree",
        }
    }
}

/// What a signer said, unjudged: its exit code and the bytes it wrote to stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    pub exit: i32,
    pub line: Vec<u8>,
}

/// A transport could not move the bytes: no signer, a failed check, a spawn error or a timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportFailure;

pub trait SignerTransport {
    fn call(&self, command: Command, stdin: &[u8]) -> Result<Raw, TransportFailure>;
}
