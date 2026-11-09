//! `nv-stx-authn-reference`: the M1 reference `AuthenticationProvider` (SEAM-14 §3.6; WP-D3-07 task 4, slice 4a), a
//! confined provider process (`nv-stx-provider@authn-reference`) speaking the family `nv-stx.authn.v1` over SEAM-16
//! `nvpv/1` to the nv-stx-agent broker. Its one mechanism is `ref-keypair` (OD-AUZ-13 (a), M0 interim): an Ed25519
//! key-pair challenge-response ([`mechanism`]). It fails closed and has no local fallback; it never returns a role,
//! grant, namespace or session (the broker maps the result, §3.5). Slice 4b hosts it in the agent and serves
//! `/v1/auth/challenges`.
#![forbid(unsafe_code)]

pub mod mechanism;
pub mod provider;
