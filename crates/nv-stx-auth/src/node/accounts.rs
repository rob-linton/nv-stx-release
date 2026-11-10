//! Node-local accounts a node administrator creates (SEAM-14 §3.19 node roles; S0.7 WP-M0-07 task 7): the one
//! constructor of such an account's `0x8060` record, so the password rule and the grantable-role rule are checked in
//! one place, before the hash.
//!
//! Only [`GRANTABLE_ROLES`] can be granted here. `node.admin` comes only from the claim consume (the first
//! administrator) and `node.kms-officer` only on a KMS card from the unseal manifest (§3.19), so asking for either, or
//! for a name outside the node-role table, is refused and nothing is hashed.

use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, PrincipalId, RealmId};

use super::journal::AccountRecord;
use crate::local::{
    CredentialState, LocalCredentialRecord, LoginName, PasswordPolicy, SecretBytes,
    meets_new_password_rule,
};

/// The node roles a node administrator may grant to a new node-local account, in bytewise order.
pub const GRANTABLE_ROLES: [&str; 2] = ["node.operator", "node.read-only"];

/// Why [`new_account`] refused. No variant carries the password, its hash or the login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewAccountError {
    /// The password breaks the new-password rule (15-256 bytes of UTF-8, §3.4).
    Password,
    /// The role list is empty, repeats a role, or names a role outside [`GRANTABLE_ROLES`].
    Roles,
    /// The CSPRNG or the hash failed; nothing was made.
    Hash,
}

/// The grantable roles of `requested`, sorted ascending (the `0x8060` order).
///
/// # Errors
/// [`NewAccountError::Roles`] for an empty list, a repeated role, or any role outside [`GRANTABLE_ROLES`] (an unknown
/// name, `node.admin`, `node.kms-officer`): fail closed, never a subset of what was asked.
pub fn grantable_roles(requested: &[String]) -> Result<Vec<String>, NewAccountError> {
    if requested.is_empty() || requested.len() > GRANTABLE_ROLES.len() {
        return Err(NewAccountError::Roles);
    }
    let mut roles: Vec<String> = Vec::with_capacity(requested.len());
    for r in requested {
        if !GRANTABLE_ROLES.contains(&r.as_str()) || roles.contains(r) {
            return Err(NewAccountError::Roles);
        }
        roles.push(r.clone());
    }
    roles.sort();
    Ok(roles)
}

/// A new active node-local account `login` of `principal_id` in `realm`, holding `roles`, with credential
/// `credential_id` at its first generation and the verifier of `password` under `policy`. The rules are checked first
/// (password, then roles), so a refused request spends no hash. `must_change` is false: no password-change route
/// exists yet, and an account that must change its password could never log in.
///
/// # Errors
/// [`NewAccountError`]: the password rule, the role rule, or a failed hash.
#[allow(clippy::too_many_arguments)] // the administrator's three inputs, the caller's two IDs, the realm and the policy
pub fn new_account(
    login: LoginName,
    password: &SecretBytes,
    roles: &[String],
    principal_id: PrincipalId,
    credential_id: CredentialId,
    realm: RealmId,
    policy: &PasswordPolicy,
) -> Result<AccountRecord, NewAccountError> {
    if !meets_new_password_rule(password.expose()) {
        return Err(NewAccountError::Password);
    }
    let roles = grantable_roles(roles)?;
    let verifier = policy.hash(password).map_err(|_| NewAccountError::Hash)?;
    Ok(AccountRecord {
        login,
        record: LocalCredentialRecord {
            credential_id,
            principal_id,
            realm,
            verifier,
            generation: CredentialGeneration::FIRST,
            must_change: false,
            state: CredentialState::Active,
        },
        roles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(r: &[&str]) -> Vec<String> {
        r.iter().map(|s| (*s).to_owned()).collect()
    }

    /// ALLOW: each grantable role alone and both together (sorted). DENY: empty, repeated, unknown, `node.admin`,
    /// `node.kms-officer`, and a grantable role beside a refused one.
    #[test]
    fn only_the_grantable_roles_are_granted() {
        assert_eq!(
            grantable_roles(&roles(&["node.read-only"])),
            Ok(roles(&["node.read-only"]))
        );
        assert_eq!(
            grantable_roles(&roles(&["node.read-only", "node.operator"])),
            Ok(roles(&["node.operator", "node.read-only"]))
        );
        for bad in [
            &[][..],
            &["node.operator", "node.operator"],
            &["node.reader"],
            &["node.admin"],
            &["node.kms-officer"],
            &["node.operator", "node.admin"],
            &["Node.Operator"],
        ] {
            assert_eq!(
                grantable_roles(&roles(bad)),
                Err(NewAccountError::Roles),
                "{bad:?}"
            );
        }
    }

    /// The rules run before the hash: a short password and a refused role spend none; a good request makes an active
    /// first-generation account whose verifier checks the password.
    #[test]
    fn a_new_account_checks_its_rules_before_the_hash() {
        let ids = || {
            (
                PrincipalId::from_bytes([1; 16]).unwrap(),
                CredentialId::from_bytes([2; 16]).unwrap(),
                RealmId::from_bytes([3; 16]).unwrap(),
            )
        };
        let login = LoginName::new("ops1").unwrap();
        let policy = PasswordPolicy::DEFAULT;
        let (p, c, r) = ids();
        let before = crate::local::password::argon2_computations_on_this_thread();
        assert_eq!(
            new_account(
                login.clone(),
                &SecretBytes::submitted(b"short"),
                &roles(&["node.operator"]),
                p,
                c,
                r,
                &policy
            )
            .map(|_| ()),
            Err(NewAccountError::Password)
        );
        assert_eq!(
            new_account(
                login.clone(),
                &SecretBytes::submitted(b"a long enough password"),
                &roles(&["node.admin"]),
                p,
                c,
                r,
                &policy
            )
            .map(|_| ()),
            Err(NewAccountError::Roles)
        );
        assert_eq!(
            crate::local::password::argon2_computations_on_this_thread(),
            before
        );
        let pw = SecretBytes::submitted(b"a long enough password");
        let a = new_account(
            login.clone(),
            &pw,
            &roles(&["node.read-only"]),
            p,
            c,
            r,
            &policy,
        )
        .unwrap();
        assert_eq!(a.login, login);
        assert_eq!(a.roles, roles(&["node.read-only"]));
        assert_eq!(a.record.state, CredentialState::Active);
        assert_eq!(a.record.generation, CredentialGeneration::FIRST);
        assert!(!a.record.must_change);
        assert_eq!((a.record.principal_id, a.record.realm), (p, r));
        assert!(matches!(
            policy.verify(&a.record.verifier, &pw),
            crate::local::password::Verified::Match { .. }
        ));
    }
}
