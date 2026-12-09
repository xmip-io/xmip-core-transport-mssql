//! The login, LOGIN7: one message from the client, the only one that
//! names anyone. A fixed part of versions, sizes and flags, then a table
//! of offsets and character counts into a tail of UCS-2 fields — host,
//! user, password, application, server, library, language, database.
//! The password is obscured, not encrypted: each byte's nibbles swapped
//! and the result exclusive-ORed with 0xA5, which keeps it out of a casual trace
//! and nothing more; the wire is TLS's to protect, per ADR-0033. SQL
//! Server authentication only — no SSPI, no federated token — because a
//! login on a service account is what an integration runs as. Read here
//! as well as written, because the far-end [`crate::Session`] reads it.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use transport::Login;
use transport::error::{Result, TransportError, protocol_error};

use crate::wire::DEFAULT_PACKET_SIZE;

/// TDS 7.4, as the login writes it.
pub const TDS_7_4: u32 = 0x7400_0004;
/// The fixed part and the offset table, before the first field.
const FIXED_LENGTH: usize = 94;
/// The fields in the order the offset table names them.
const FIELDS: usize = 9;

/// The whole login message: who logs in, the transport capability's
/// [`Login`], and what the message says beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login7 {
    pub login: Login,
    pub database: String,
    pub hostname: String,
    pub app_name: String,
    pub server_name: String,
    pub library: String,
    pub language: String,
    pub packet_size: u32,
}

impl Login7 {
    /// `login` on `database`, the rest saying it is Xmip.
    #[must_use]
    pub fn new(login: Login, database: impl Into<String>) -> Self {
        Self {
            login,
            database: database.into(),
            hostname: "xmip".to_string(),
            app_name: "xmip".to_string(),
            server_name: String::new(),
            library: "xmip-core-transport-mssql".to_string(),
            language: String::new(),
            packet_size: u32::from(DEFAULT_PACKET_SIZE),
        }
    }
}

/// `password` as the wire carries it: nibbles swapped, then XOR 0xA5.
#[must_use]
fn obscure(password: &[u8]) -> Vec<u8> {
    password.iter().map(|b| b.rotate_left(4) ^ 0xA5).collect()
}

/// The password an obscured one was.
#[must_use]
fn reveal(obscured: &[u8]) -> Vec<u8> {
    obscured.iter().map(|b| (b ^ 0xA5).rotate_left(4)).collect()
}

/// `login` as the payload on the wire.
///
/// # Errors
/// A field longer than its two-byte character count says, or fields that
/// run past what a two-byte offset reaches.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the number did not fit, as the message does"
)]
pub fn encode_login7(login: &Login7) -> Result<Vec<u8>> {
    let unframed =
        || TransportError::permanent("a login field past what its two-byte offset and count say");
    let password = obscure(&codec::utf16::encode(&login.login.password));
    let fields: [Vec<u8>; FIELDS] = [
        codec::utf16::encode(&login.hostname),
        codec::utf16::encode(&login.login.user),
        password,
        codec::utf16::encode(&login.app_name),
        codec::utf16::encode(&login.server_name),
        Vec::new(), // the extension, unused
        codec::utf16::encode(&login.library),
        codec::utf16::encode(&login.language),
        codec::utf16::encode(&login.database),
    ];
    let mut table = Vec::with_capacity(FIELDS.saturating_mul(4));
    let mut tail = Vec::with_capacity(
        fields
            .iter()
            .fold(0usize, |whole, field| whole.saturating_add(field.len())),
    );
    for field in &fields {
        let offset =
            u16::try_from(FIXED_LENGTH.saturating_add(tail.len())).map_err(|_| unframed())?;
        let chars = u16::try_from(field.len() / 2).map_err(|_| unframed())?;
        table.u16_le(offset).u16_le(chars);
        tail.extend_from_slice(field);
    }
    // The whole message is the fixed part and the tail: where `end` points.
    let end = u16::try_from(FIXED_LENGTH.saturating_add(tail.len())).map_err(|_| unframed())?;
    let mut out = Vec::with_capacity(usize::from(end));
    out.u32_le(u32::from(end))
        .u32_le(TDS_7_4)
        .u32_le(login.packet_size)
        .u32_le(0) // client program version
        .u32_le(std::process::id())
        .u32_le(0) // connection id
        // fUseDB, fDatabase and fSetLang; fODBC; no type flags; nothing more.
        .bytes(&[0xE0, 0x02, 0x00, 0x00])
        .i32_le(0) // time zone
        .u32_le(0) // LCID
        .bytes(&table)
        .bytes(&[0u8; 6]); // client id
    for _ in 0..3 {
        // SSPI, the attach-database file, the change of password: none.
        out.u16_le(end).u16_le(0);
    }
    out.u32_le(0); // long SSPI
    out.extend(tail);
    Ok(out)
}

/// The login a payload carries, the password revealed.
///
/// # Errors
/// A version that is not TDS 7.2 to 7.4, a message shorter than its fixed
/// part, or a field that points past the message.
pub fn read_login7(body: &[u8]) -> Result<Login7> {
    let mut cursor = Cursor::new(body);
    let _length = cursor.u32_le()?;
    let version = cursor.u32_le()?;
    if !(0x72..=0x74).contains(&(version >> 24)) {
        return Err(protocol_error(format!(
            "TDS {version:#010x} is not 7.2 to 7.4"
        )));
    }
    let packet_size = cursor.u32_le()?;
    cursor.skip(12)?; // program version, process id, connection id
    cursor.skip(4)?; // the four flag bytes
    cursor.skip(8)?; // time zone, LCID
    // The fields in the order the offset table names them.
    let hostname = text(&mut cursor, body)?;
    let user = text(&mut cursor, body)?;
    let password = codec::utf16::decode_lossy(&reveal(field(&mut cursor, body)?));
    let app_name = text(&mut cursor, body)?;
    let server_name = text(&mut cursor, body)?;
    let _extension = field(&mut cursor, body)?;
    let library = text(&mut cursor, body)?;
    let language = text(&mut cursor, body)?;
    let database = text(&mut cursor, body)?;
    Ok(Login7 {
        login: Login { user, password },
        database,
        hostname,
        app_name,
        server_name,
        library,
        language,
        packet_size,
    })
}

/// The field the offset table's next entry points at in `body`.
///
/// # Errors
/// An entry that breaks off, or a field that points past the message.
fn field<'a>(cursor: &mut Cursor<'_>, body: &'a [u8]) -> Result<&'a [u8]> {
    let offset = usize::from(cursor.u16_le()?);
    let chars = usize::from(cursor.u16_le()?);
    chars
        .checked_mul(2)
        .and_then(|length| offset.checked_add(length))
        .and_then(|end| body.get(offset..end))
        .ok_or_else(|| protocol_error("a login field that points past the message"))
}

/// The next field as text.
///
/// # Errors
/// As [`field`].
fn text(cursor: &mut Cursor<'_>, body: &[u8]) -> Result<String> {
    field(cursor, body).map(codec::utf16::decode_lossy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_password_is_obscured_the_way_the_spec_draws_it() {
        // The spec's own example: 'a' (0x61) becomes 0xB3 after the swap and XOR.
        assert_eq!(obscure(b"a"), [0xB3]);
        let secret: Vec<u8> = (0..=255).collect();
        assert_eq!(reveal(&obscure(&secret)), secret);
        assert_ne!(obscure(b"secret"), b"secret");
    }

    #[test]
    fn a_login_round_trips_with_its_table_where_the_spec_puts_it() {
        let login = Login7 {
            login: Login::new("xmip", "sec'ret"),
            database: "orders".into(),
            hostname: "node-1".into(),
            app_name: "system-test".into(),
            server_name: "db.example".into(),
            library: "xmip-core-transport-mssql".into(),
            language: "us_english".into(),
            packet_size: 8000,
        };
        let bytes = encode_login7(&login).expect("encoded");
        assert_eq!(&bytes[4..8], &[0x04, 0x00, 0x00, 0x74], "TDS 7.4");
        assert_eq!(&bytes[36..38], &[94, 0], "the first field at 94");
        assert_eq!(bytes.len(), 94 + 2 * (6 + 4 + 7 + 11 + 10 + 25 + 10 + 6));
        assert_eq!(
            &bytes[..4],
            &u32::try_from(bytes.len()).expect("short").to_le_bytes()
        );
        assert_eq!(read_login7(&bytes).expect("read"), login);
        let plain = encode_login7(&Login7::new(Login::new("xmip", ""), "orders")).expect("encoded");
        let read = read_login7(&plain).expect("read");
        assert_eq!(read.login.user, "xmip");
        assert_eq!(read.login.password, "");
        assert_eq!(read.hostname, "xmip");
        assert_eq!(read.packet_size, 4096);
    }

    #[test]
    fn what_is_not_a_login_is_refused() {
        let mut old = encode_login7(&Login7::new(Login::new("x", "y"), "z")).expect("encoded");
        old[7] = 0x71;
        assert_matches!(read_login7(&old), Err(_), "TDS 7.1");
        assert_matches!(read_login7(&[0; 40]), Err(_), "shorter than the fixed part");
        let mut wild = encode_login7(&Login7::new(Login::new("x", "y"), "z")).expect("encoded");
        wild[40] = 0xFF;
        assert_matches!(read_login7(&wild), Err(_), "a field past the end");
        let long = Login7::new(Login::new("x", "y"), "z".repeat(70_000));
        assert_matches!(encode_login7(&long), Err(_), "past a two-byte count");
    }
}
