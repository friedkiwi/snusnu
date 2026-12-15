//! Verified local route owners contributed to the concentrator announcement.

use router_core::route_registry::RouteRecord;

/// An EE attachment's complete verified reachability snapshot. The owner is
/// stable for that attachment and distinct from registry attachment IDs.
#[derive(Clone, Debug)]
pub(crate) struct EeOwnerExport {
    pub(crate) owner: String,
    pub(crate) records: Vec<RouteRecord>,
}
