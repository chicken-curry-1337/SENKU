//! senku — embeddable P2P sync engine. SQLite on the device is the source of
//! truth; peers exchange signed oplog deltas over Noise-encrypted TCP and
//! merge with LWW (milestone M1). See docs/senku-spec.md for the roadmap.

pub mod bridge;
pub mod crdt;
mod db;
mod discovery;
pub mod folder;
mod identity;
mod merge;
mod snapshot;

pub mod engine;
pub mod error;
pub mod oplog;
mod proto;
mod sync;

pub use engine::{
    Change, ChangeCallback, ConflictInfo, Config, DiscoveredPeer, Engine, Origin, PeerInfo, Status,
    SyncStats,
};
pub use folder::FolderSync;
pub use error::{Error, Result};
pub use oplog::{Op, OpKind};
