mod admission;
#[cfg_attr(not(test), expect(dead_code, reason = "private until registry wiring"))]
mod attempt;
pub mod db;
pub mod peer;
pub mod store;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "internal until daemon dispatch")
)]
mod grants;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "internal until daemon dispatch")
)]
mod pending;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "internal until daemon dispatch")
)]
mod supervisor;

pub use attempt::control::serve_control;
