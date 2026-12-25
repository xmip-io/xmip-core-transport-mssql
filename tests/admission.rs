//! Exercise normal library admission outside the unit-test build.
#![cfg(feature = "default")]

#[test]
fn unsafe_configuration_is_refused_before_network_io() {
    let login = transport::Login::new("user", "fixture");
    let refusal = xmip_core_transport_mssql::Client::connect("invalid", "orders", &login, None)
        .expect_err("password");
    assert!(refusal.message.contains("verified TLS"));
}
