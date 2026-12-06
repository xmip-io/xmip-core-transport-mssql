# xmip-core-transport-mssql

SQL Server transport: a table in a Microsoft SQL Server database, written by a producer and polled by an integrator. One row of a query is one Stream; a Receive Location runs its query and hands each row up, its last column carried and its first naming the row, and a Send Location inserts each Stream as one column of one row. The wire is TDS (Tabular Data Stream) 7.4 on port 1433: pre-login, LOGIN7 with SQL Server authentication, a SQL batch, the token stream back. Both halves are this crate's, since no other family speaks TDS (`accept_one` serves the far end). A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

The transport is every SQL (Structured Query Language) technology's,
`transport::sql::SqlTransport`, over this crate's `Mssql` wire: its name and
schemes, its settings, T-SQL (Transact-SQL), and TDS. The query, the `accept` statement, the
payload column (ADR-0038), where a send target puts its row and the
connections kept per server and database are the capability's, said once in
[xmip-core-transport](https://github.com/xmip-io/xmip-core-transport)'s
README; LOGIN7 carries the capability's `Login`.

The origin URI (Uniform Resource Identifier) is
`mssql://server/<database>?row=<name>`. A send target is
`mssql://host:1433/<database>/<table>/<column>` (or `sqlserver://`),
`host:1433/<database>/<table>/<column>` or `<table>/<column>`.

## Acknowledgement

The query only reads; on SQL Server the `accept` statement that consumes a
row after its cycle (`transport::sql::accept`) is T-SQL:

- **The parameter** is `@P1`, the first parameter of a parameterized T-SQL
  statement as drivers write it for `sp_executesql`:
  `DELETE FROM inbox WHERE id = @P1`, or an `UPDATE` of a status column.
  This client sends the statement as a SQL batch, the row's name in place of
  `@P1`.
- **The literal** is T-SQL's string literal, `N'…'`, as
  `xmip-core-library-sql` writes it (`sql::TSQL`). The same dialect writes the
  INSERT: bracketed identifiers, the table and column always quoted, the
  `0x…` binary literal for a binary column.
- **The commit** is the batch's own: it runs on the connection kept for the
  server and database, and commits itself (autocommit).

A query that consumes as it reads is a `DELETE … OUTPUT deleted.*`, and
acceptance is then at-most-once.

## Security

- **The wire.** Clear on receive and on send: a Receive Location polls as a
  client, as a Send Location does. The pre-login says `ENCRYPT_NOT_SUP`
  (`src/prelogin.rs`), and a server that requires encryption is refused in
  words (`src/client.rs`).
- **What it presents.** A user's password in LOGIN7 (`Configured::FRAMES`,
  a login, the SQL family's default): the Location's own `secret` for its
  `user`, or a Party's `password` identity for the user its value names
  (ADR-0019 clause 3), read through `transport::presenting::logged_in` as
  each login starts. The password is obscured, not encrypted
  (`src/login.rs`). A Party's identity goes out only in a build that links
  [xmip-core-authenticate-password](https://github.com/xmip-io/xmip-core-authenticate-password)'s
  presenter, which the root's `transport-mssql` feature does (ADR-0019,
  amendment 2026-12-05).
- **Not spoken yet.** TLS (Transport Layer Security) from the pre-login,
  which a server forcing encryption demands; Windows login and federated
  authentication (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the schemes `mssql` and `sqlserver`, which the `Mssql` wire hands `transport::sql`'s `Configured`; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). Each setting is what every SQL Location declares (`transport::sql`); SQL Server adds none, and has no `tls`.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `database` | both | required | the database logged in to; a target's where it names none |
| `user` | both | required | the user logged in as |
| `query` | receive | `SELECT id, payload FROM inbox ORDER BY id` | what a receive runs: first column the name, last the Stream |
| `accept` | receive | optional | the statement that consumes an accepted row |
| `column` | both | `binary` | whether the payload column holds bytes or text |
| `encoding` | both | `utf-8` | a text column's Unicode form |
| `timeout` | both | optional | the wait on a server stopping mid-answer; unbounded when unset |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
