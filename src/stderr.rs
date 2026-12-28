//! Diagnostics on standard error, one line each: the one writer every binary in the crate uses
//! (review R-20). A binary names its lines once, in a `const`, and logs through it. Callers pass
//! only text they built for the log, never a raw token, proof, key or credential.

use std::io::{self, Write};

/// Where a binary's diagnostics go: a locked standard error, one line per call, each starting
/// with the binary's name when it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stderr {
    name: Option<&'static str>,
}

impl Stderr {
    /// Lines exactly as given, for a binary whose readers match its lines as they are.
    pub const BARE: Self = Self { name: None };

    /// Lines that start with `name` and `": "`.
    #[must_use]
    pub const fn named(name: &'static str) -> Self {
        Self { name: Some(name) }
    }

    /// Writes `message` as one line to a locked standard error. A failed write is dropped: with
    /// standard error gone, there is nowhere left to report it.
    pub fn line(self, message: &str) {
        drop(self.write(&mut io::stderr().lock(), message));
    }

    fn write(self, out: &mut impl Write, message: &str) -> io::Result<()> {
        match self.name {
            Some(name) => writeln!(out, "{name}: {message}"),
            None => writeln!(out, "{message}"),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::Stderr;

    fn written(stderr: Stderr, message: &str) -> String {
        let mut out = Vec::new();
        stderr.write(&mut out, message).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// The bytes every binary wrote before it used this writer, so no reader of its lines sees a
    /// change.
    #[test]
    fn lines_are_the_bytes_the_binaries_wrote_before() {
        assert_eq!(written(Stderr::BARE, "pep: serving"), "pep: serving\n");
        assert_eq!(
            written(Stderr::named("stub-agent"), "bad reply"),
            "stub-agent: bad reply\n"
        );
    }
}
