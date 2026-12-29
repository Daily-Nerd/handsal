//! The in-process adapter (CF-22): the signer called as a library, through the entry point the signer binary calls,
//! with the same command and input bytes. It returns the exit code and the bytes of the line the binary would have
//! written, unjudged. It is private to the core: the one way to it is `SignerPort::in_process`, which checks every
//! answer. A library has no file to own and no environment to empty.

use crate::cli::{self, Environment};
use crate::ports::{Command, Raw, SignerTransport, TransportFailure};

pub(crate) struct InProcess {
    environment: Environment,
}

impl InProcess {
    pub(crate) fn new(environment: Environment) -> InProcess {
        InProcess { environment }
    }
}

impl SignerTransport for InProcess {
    fn call(&self, command: Command, stdin: &[u8]) -> Result<Raw, TransportFailure> {
        let outcome = cli::run(&[command.name().to_string()], &mut || Ok(stdin.to_vec()), &self.environment);
        Ok(Raw { exit: outcome.exit, line: outcome.framed() })
    }
}
