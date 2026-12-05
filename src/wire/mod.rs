//! Noise handshake, CBOR control messages and yamux multiplexing.
//! Owner: agent A (core/wire).
//!
//! Layers (design-v3 §2):
//!
//! ```text
//! raw link (agent B's transport)
//!   └─ [`noise`]: XXpsk3 handshake, `length_delimited(u16)` framing, the
//!      encrypted Hello confirmation, and a futures-io NoiseStream
//!      └─ [`session`]: yamux multiplexing; stream tag 0 = control stream
//!         carrying CBOR control messages; data streams are tagged with the
//!         originating req id (design-v3 §4.3 correlation rules)
//!      └─ [`ctrl`]: the CBOR messages and envelope format itself
//! ```

pub mod ctrl;
pub mod driver;
pub mod execframe;
pub mod links;
pub mod noise;
pub mod pump;
pub mod session;

pub use ctrl::{Close, ControlMsg, Dest, Envelope, Hello, Open, OpenAck, StreamKind, CONTROL_TAG};
pub use driver::{NodeDriver, NodeOps, OpenCtx};
pub use execframe::{encode_data_frame, encode_status_frame, read_frame, ExecFrame, ExecStatus};
pub use links::{LinkClass, LinkSet};
pub use noise::{Framing, NoiseConfig, NoiseStream, Side, DEFAULT_CHAIN_ID, PATTERN};
pub use session::{Incoming, PeerInfo, PeerSession};
