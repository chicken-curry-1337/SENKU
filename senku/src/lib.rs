//! senku — embeddable P2P sync engine. SQLite on the device is the source of
//! truth; peers exchange small oplog deltas over TCP and merge with LWW
//! (milestone M0). See docs/senku-spec.md for the full roadmap.

mod db;
mod merge;

pub mod engine;
pub mod error;
pub mod oplog;
mod proto;
mod sync;

pub use engine::{
    Change, ChangeCallback, ConflictInfo, Config, Engine, Origin, PeerInfo, Status, SyncStats,
};
pub use error::{Error, Result};
pub use oplog::{Op, OpKind};
