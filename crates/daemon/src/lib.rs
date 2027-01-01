#[cfg_attr(
    not(test),
    expect(dead_code, reason = "private until PR24 verifies inputs")
)]
mod admission;
#[cfg_attr(not(test), expect(dead_code, reason = "private until registry wiring"))]
mod attempt;
pub mod db;
pub mod peer;
pub mod store;
