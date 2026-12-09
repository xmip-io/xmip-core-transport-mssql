//! A SQL batch: the one message a client sends after the login. Since
//! TDS 7.2 it opens with `ALL_HEADERS` — a total length, then one header
//! of type 2 carrying the transaction descriptor and the count of
//! outstanding requests, both trivial here because there is no
//! transaction and one request at a time — and the SQL follows in UCS-2.
//! Read here as well as written, because the far-end [`crate::Session`]
//! reads exactly this.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::error::{Result, protocol_error};

/// The transaction-descriptor header, the one every batch carries.
const TRANSACTION_HEADER: u16 = 0x0002;
/// `ALL_HEADERS` as this crate writes it: the total, then one header of
/// eighteen bytes.
const HEADERS_LENGTH: u32 = 22;

/// `sql` as the payload on the wire.
#[must_use]
pub fn encode_batch(sql: &str) -> Vec<u8> {
    let text = codec::utf16::encode(sql);
    let mut out = Vec::with_capacity(text.len().saturating_add(22));
    out.u32_le(HEADERS_LENGTH)
        .u32_le(HEADERS_LENGTH - 4)
        .u16_le(TRANSACTION_HEADER)
        .u64_le(0) // no transaction
        .u32_le(1) // one outstanding request
        .bytes(&text);
    out
}

/// The SQL a payload carries, its headers read past.
///
/// # Errors
/// A headers length under four or past the message, or SQL that is not
/// UTF-16.
pub fn read_batch(body: &[u8]) -> Result<String> {
    let mut cursor = Cursor::new(body);
    let total = cursor.u32_le()?;
    let rest = total
        .checked_sub(4)
        .ok_or_else(|| protocol_error("a headers length under four"))?;
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the number did not fit, as the message does"
    )]
    let rest = usize::try_from(rest)
        .map_err(|_| protocol_error("a headers length past what this machine addresses"))?;
    cursor
        .skip(rest)
        .map_err(|error| protocol_error(format!("headers that run past the batch: {error}")))?;
    Ok(codec::utf16::decode(cursor.remaining())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_batch_round_trips_behind_its_headers() {
        let bytes = encode_batch("SELECT 1");
        assert_eq!(&bytes[..4], &[22, 0, 0, 0]);
        assert_eq!(&bytes[8..10], &[2, 0], "the transaction header");
        assert_eq!(bytes.len(), 22 + 16);
        assert_eq!(read_batch(&bytes).expect("read"), "SELECT 1");
        assert_eq!(read_batch(&encode_batch("")).expect("read"), "");
    }

    #[test]
    fn headers_that_are_not_headers_are_refused() {
        assert_matches!(read_batch(&[2, 0, 0, 0]), Err(_), "under four");
        let past = read_batch(&[40, 0, 0, 0, 0, 0]).expect_err("past the batch");
        assert!(past.message.contains("run past the batch"), "{past}");
        assert_matches!(read_batch(&[0, 0]), Err(_), "no length at all");
        let mut unpaired = encode_batch("");
        unpaired.extend_from_slice(&[0x00, 0xd8]);
        assert_matches!(read_batch(&unpaired), Err(_), "SQL that is not UTF-16");
    }
}
