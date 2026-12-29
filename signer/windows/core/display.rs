//! The signer's own channel to the person (SG-07): where the full render and the `Signing as` line are written
//! before the prompt. Never stdout. On a phone it is the app's render view.

use crate::value::Checked;

/// An open channel.
pub trait Display {
    /// Shows `text` as given, without re-wrapping or cutting it. `no_display` when the person cannot see it.
    fn show(&self, text: &str) -> Checked<()>;
}

pub trait DisplayChannel {
    /// Opens the channel, or `no_display`: without it the person cannot read what they are about to sign.
    fn open(&self) -> Checked<Box<dyn Display>>;
}
