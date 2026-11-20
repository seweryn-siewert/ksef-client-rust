//! Deterministic regression tests against local HTTP servers. No connection to KSeF; run in
//! normal CI (`cargo test --test offline`).

mod offline {
    pub mod fake;
    pub mod server;

    mod diagnostics;
    mod export;
    mod identifiers;
    mod permissions;
    mod reconciliation;
    mod transport;
}
