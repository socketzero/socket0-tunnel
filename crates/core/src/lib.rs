//! The tunnel agent's core: what must behave the same in the command line and
//! in the menu bar app.
//!
//! Catalog: `product/tunnel/component/core`. Decisions: solution `adr/0049`
//! (a connection may leave through a tenant-run tunnel), `adr/0050` (the agent
//! makes the HTTPS call) and `adr/0051` (the agent enrols with its own key).

pub mod agent;
pub mod control;
pub mod frames;
pub mod hosts;
pub mod identity;
