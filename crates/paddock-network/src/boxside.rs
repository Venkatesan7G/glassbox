//! The configuration of a box's own interface (NET-2): what must be set inside
//! the box's network namespace. The module does not set it itself: entering a
//! namespace needs a privilege it does not have. The isolation driver, which
//! does, applies it (STATUS.md, API request N2).
//!
//! The type is the plugin API's, so that the module and the core, which checks
//! what the module returns (phase 2 design §2 step 3), agree on it.

pub use paddock_api::plugin::{BoxNetConfig, BOX_INTERFACE};
