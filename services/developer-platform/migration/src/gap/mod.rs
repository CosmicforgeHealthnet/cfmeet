//! The gap-closure migrations ([`crate::GapClosureMigrator`], table
//! `developer_platform_gap_closure_seaql_migrations`): additive changes kept out of the
//! main history so the previous image can still start against a database that has them.

pub mod m20261206_000001_retention_purge;
pub mod m20261207_000002_platform_build;
pub mod m20261208_000003_apps;
pub mod m20261209_000004_admin_operations;
pub mod m20261210_000005_admin_bridge_partners;
pub mod m20261211_000006_pricing;
pub mod m20261212_000007_owner_deliveries;
pub mod m20261213_000008_bridge_events;
pub mod m20261214_000009_partner_accounts;
pub mod m20261215_000010_partner_insights;
pub mod m20261216_000011_partner_support;
pub mod m20261217_000012_partner_go_live;
pub mod m20261218_000013_partner_security;
