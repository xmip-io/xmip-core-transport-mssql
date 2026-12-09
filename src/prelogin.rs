//! The pre-login, both ways: the first message on a connection, before
//! anyone is named. A table of options — each a token, a big-endian
//! offset and a length — then the options' bytes, in a shape the two
//! sides share. Five options are spoken here: VERSION, ENCRYPTION,
//! INSTOPT, THREADID and MARS. The client says it does not support
//! encryption and the server agrees or demands it, and a demand stops
//! this crate, because TLS is `xmip-core-library-tls`'s per ADR-0033.
//! MARS is off: one batch at a time is what a Location runs. Anything
//! else in the table is read past.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::error::{Result, TransportError, protocol_error};

/// The sender's version: four bytes of version, two of sub-build.
pub const VERSION: u8 = 0x00;
/// One byte: one of the `ENCRYPT_*` answers.
const ENCRYPTION: u8 = 0x01;
/// The instance name, NUL-terminated.
const INSTOPT: u8 = 0x02;
/// The client's thread, four bytes; the server answers with none.
const THREADID: u8 = 0x03;
/// One byte: multiple active result sets, on or off.
const MARS: u8 = 0x04;
/// The end of the option table.
pub const TERMINATOR: u8 = 0xFF;

/// Encrypt the login only.
pub const ENCRYPT_OFF: u8 = 0x00;
/// Encryption is not available on this side.
pub const ENCRYPT_NOT_SUP: u8 = 0x02;
/// Encryption is required by this side.
pub const ENCRYPT_REQ: u8 = 0x03;

/// What one side says before the login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prelogin {
    pub version: [u8; 6],
    pub encryption: u8,
    pub instance: String,
    pub thread_id: u32,
    pub mars: bool,
}

impl Default for Prelogin {
    /// What this crate says: version 0.0.1, no encryption, the default
    /// instance, no thread, MARS off.
    fn default() -> Self {
        Self {
            version: [0, 0, 0, 1, 0, 0],
            encryption: ENCRYPT_NOT_SUP,
            instance: String::new(),
            thread_id: 0,
            mars: false,
        }
    }
}

/// `prelogin` as the payload on the wire.
///
/// # Errors
/// An instance name past what an option's two-byte offset and length say.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the number did not fit, as the message does"
)]
pub fn encode_prelogin(prelogin: &Prelogin) -> Result<Vec<u8>> {
    let unframed = || {
        TransportError::permanent("a pre-login option past what its two-byte offset and length say")
    };
    let mut instance = Vec::with_capacity(prelogin.instance.len().saturating_add(1));
    instance.extend_from_slice(prelogin.instance.as_bytes());
    instance.push(0);
    let thread_id = prelogin.thread_id.to_le_bytes();
    let mars = [u8::from(prelogin.mars)];
    let options: [(u8, &[u8]); 5] = [
        (VERSION, prelogin.version.as_slice()),
        (ENCRYPTION, std::slice::from_ref(&prelogin.encryption)),
        (INSTOPT, instance.as_slice()),
        (THREADID, thread_id.as_slice()),
        (MARS, mars.as_slice()),
    ];
    // Each option's five bytes in the table, then the terminator, then
    // the options' data in the table's order.
    let base = options.len().saturating_mul(5).saturating_add(1);
    let whole = options
        .iter()
        .fold(base, |whole, (_, bytes)| whole.saturating_add(bytes.len()));
    let mut out = Vec::with_capacity(whole);
    let mut offset = base;
    for (token, bytes) in options {
        let at = u16::try_from(offset).map_err(|_| unframed())?;
        let length = u16::try_from(bytes.len()).map_err(|_| unframed())?;
        out.byte(token).u16_be(at).u16_be(length);
        offset = offset.saturating_add(bytes.len());
    }
    out.push(TERMINATOR);
    for (_, bytes) in options {
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// The pre-login a payload carries. An option missing from the table is
/// left at its default; one this crate does not know is read past.
///
/// # Errors
/// A table without its terminator, or an option that points past the
/// payload.
pub fn read_prelogin(body: &[u8]) -> Result<Prelogin> {
    let mut cursor = Cursor::new(body);
    let mut prelogin = Prelogin::default();
    loop {
        let token = cursor.byte()?;
        if token == TERMINATOR {
            return Ok(prelogin);
        }
        let offset = usize::from(cursor.u16_be()?);
        let length = usize::from(cursor.u16_be()?);
        let bytes = offset
            .checked_add(length)
            .and_then(|end| body.get(offset..end))
            .ok_or_else(|| protocol_error("a pre-login option that points past the message"))?;
        match token {
            VERSION => {
                for (slot, byte) in prelogin.version.iter_mut().zip(bytes) {
                    *slot = *byte;
                }
            }
            ENCRYPTION => {
                prelogin.encryption = *bytes
                    .first()
                    .ok_or_else(|| protocol_error("an empty encryption option"))?;
            }
            INSTOPT => {
                let name = bytes.split(|b| *b == 0).next().unwrap_or_default();
                prelogin.instance = String::from_utf8_lossy(name).into_owned();
            }
            THREADID if let Ok(four) = <[u8; 4]>::try_from(bytes) => {
                prelogin.thread_id = u32::from_le_bytes(four);
            }
            MARS => prelogin.mars = bytes.first().is_some_and(|b| *b != 0),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_prelogin_round_trips_and_its_table_is_where_the_spec_puts_it() {
        let prelogin = Prelogin {
            version: [16, 0, 4, 0, 0, 1],
            encryption: ENCRYPT_REQ,
            instance: "SQLEXPRESS".into(),
            thread_id: 0x1234,
            mars: true,
        };
        let bytes = encode_prelogin(&prelogin).expect("encoded");
        assert_eq!(
            &bytes[..5],
            &[VERSION, 0, 26, 0, 6],
            "the first option at 26"
        );
        assert_eq!(bytes[25], TERMINATOR);
        assert_eq!(read_prelogin(&bytes).expect("read"), prelogin);
        let long = Prelogin {
            instance: "i".repeat(70_000),
            ..Prelogin::default()
        };
        assert_matches!(encode_prelogin(&long), Err(_), "past a two-byte length");
        let plain = encode_prelogin(&Prelogin::default()).expect("encoded");
        let read = read_prelogin(&plain).expect("read");
        assert_eq!(read.encryption, ENCRYPT_NOT_SUP);
        assert_eq!(read.instance, "");
        assert!(!read.mars);
    }

    #[test]
    fn what_is_missing_is_defaulted_and_what_is_wrong_is_refused() {
        let server = [
            ENCRYPTION,
            0,
            11,
            0,
            1,
            THREADID,
            0,
            12,
            0,
            0,
            TERMINATOR,
            ENCRYPT_OFF,
        ];
        let read = read_prelogin(&server).expect("read");
        assert_eq!(read.encryption, ENCRYPT_OFF);
        assert_eq!(read.thread_id, 0, "an empty thread id");
        assert_matches!(
            read_prelogin(&[VERSION, 0, 6, 0, 6]),
            Err(_),
            "no terminator"
        );
        assert_matches!(
            read_prelogin(&[VERSION, 0, 6, 0, 60, TERMINATOR]),
            Err(_),
            "past the end"
        );
        assert_matches!(
            read_prelogin(&[ENCRYPTION, 0, 6, 0, 0, TERMINATOR]),
            Err(_),
            "empty"
        );
    }
}
