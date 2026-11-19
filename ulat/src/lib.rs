//! ulat: user-land AppleTalk. Linux dropped AppleTalk from the kernel; with a raw
//! socket (EtherTalk) or a UDP socket (LocalTalk over UDP), this library is the rest of
//! the stack, in layers you can use at any height:
//!
//! - frames and datagrams: `ether`, `ddp`
//! - nodes, which claim an address and find their network: `port` (EtherTalk and LToUDP,
//!   with no I/O of their own), joined to their sockets by `link`
//! - protocols, as state machines that move no packets themselves: `nbp`, `atp`, `asp`,
//!   `pap`
//! - services: `service`, a runtime that runs something offered under NBP names on
//!   sockets of its own, on any number of links
//! - tools: `daemon`, what every ulat daemon shares (command line, configuration, logs,
//!   signals, status page)
//!
//! Only the standard library: no dependencies.

pub mod log;

pub mod asp;
pub mod atp;
pub mod daemon;
pub mod ddp;
pub mod ether;
pub mod link;
pub mod macroman;
pub mod nbp;
pub mod pap;
pub mod port;
pub mod rand;
pub mod service;
pub mod sys;

pub use ddp::{Addr, Datagram};
pub use link::Link;
pub use service::{LinkId, Net, Runtime, Service};
