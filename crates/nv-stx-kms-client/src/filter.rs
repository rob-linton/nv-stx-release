//! The client-side role and purpose filter (SEAM-15 §3.4, §3.20; WP-D3-15 task 3).
//!
//! "The KMS enforces the table authoritatively and the client filters by its compiled role as defence in depth"
//! (SEAM-15 §3.4). The table is `nv_stx_kms_proto::registry::permitted_ops` / [`role_may_request`], the one the KMS's
//! `decide_lease` row 4 reads; this module reuses it and holds no second table. A request the filter refuses never
//! reaches the wire, and the refusal carries the [`KeyStatus`] the KMS would have answered.
//!
//! The filter holds a role and a purpose list only: no key, lease or session, so its `Debug` output carries no key
//! material (INV-KEY-27).

use std::fmt;

use nv_stx_kms_proto::registry::{
    KeyOps, KeyPurpose, KeyStatus, KmsClientRole, permitted_ops, role_may_request,
};

use crate::KeyProviderHandle;

/// Why the filter refused a configuration or a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FilterError {
    /// The role table does not let `role` request `ops` for `purpose`: the KMS would answer `DENIED_ROLE`.
    DeniedRole {
        /// The client's compiled role.
        role: KmsClientRole,
        /// The requested purpose.
        purpose: KeyPurpose,
        /// The requested operations.
        ops: KeyOps,
    },
    /// No operation, or an operation the purpose does not support at all: the KMS refuses the proposal as malformed
    /// (`PROTOCOL_VIOLATION`) before it reads the role table.
    MalformedOps {
        /// The requested purpose.
        purpose: KeyPurpose,
        /// The requested operations.
        ops: KeyOps,
    },
    /// The lb ingress list names a purpose that is not an lb ingress purpose (§3.20): one the lb may never receive
    /// (`object-record`, `fingerprint`, `manifest-auth`, `backup-wrap`, `metadata-value`), or one the table grants
    /// regardless of configuration (`key-record-verify`, "any admitted role"), which is no reason to open a session.
    NotIngressPurpose {
        /// The refused purpose.
        purpose: KeyPurpose,
    },
    /// An ingress list was given for a role other than `Lb`; only the lb has configured ingress purposes.
    IngressForNonLb {
        /// The role the list was given for.
        role: KmsClientRole,
    },
    /// The ingress list names a purpose twice.
    DuplicateIngress {
        /// The repeated purpose.
        purpose: KeyPurpose,
    },
    /// The ingress list is longer than the purpose registry.
    TooManyIngress {
        /// The list's length.
        len: usize,
    },
    /// An lb with no configured ingress purpose asked for a KMS session: its key path is
    /// [`KeyProviderHandle::Absent`] and it opens none (§3.20, OD-KEY-04 (a)).
    LbWithoutIngress,
}

impl FilterError {
    /// The SEAM-15 wire status the KMS would answer for this request, so the caller reports the same code. `None`
    /// for a configuration refusal, which happens at construction and never corresponds to a request.
    #[must_use]
    pub fn status(&self) -> Option<KeyStatus> {
        match self {
            Self::DeniedRole { .. } => Some(KeyStatus::DeniedRole),
            Self::MalformedOps { .. } => Some(KeyStatus::ProtocolViolation),
            Self::NotIngressPurpose { .. }
            | Self::IngressForNonLb { .. }
            | Self::DuplicateIngress { .. }
            | Self::TooManyIngress { .. }
            | Self::LbWithoutIngress => None,
        }
    }
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeniedRole { role, purpose, ops } => write!(
                f,
                "DENIED_ROLE: role {role:?} may not request ops {:#06x} for purpose {}",
                ops.bits(),
                purpose.name()
            ),
            Self::MalformedOps { purpose, ops } => write!(
                f,
                "PROTOCOL_VIOLATION: ops {:#06x} are empty or not supported by purpose {}",
                ops.bits(),
                purpose.name()
            ),
            Self::NotIngressPurpose { purpose } => {
                write!(f, "{} is not an lb ingress purpose", purpose.name())
            }
            Self::IngressForNonLb { role } => {
                write!(f, "role {role:?} has no ingress purposes; only Lb does")
            }
            Self::DuplicateIngress { purpose } => {
                write!(f, "ingress purpose {} is listed twice", purpose.name())
            }
            Self::TooManyIngress { len } => write!(
                f,
                "ingress list of {len} entries exceeds the {} registered purposes",
                KeyPurpose::ALL.len()
            ),
            Self::LbWithoutIngress => write!(
                f,
                "an lb with no configured ingress purpose opens no KMS session (key provider absent)"
            ),
        }
    }
}

impl std::error::Error for FilterError {}

/// Whether `purpose` is an lb ingress purpose (§3.20), derived from the role table alone: configuring it is what
/// grants the lb operations for it. The table must grant `Lb` some operation when `purpose` is the configured set,
/// and none when another purpose is configured instead. The first half excludes the five purposes the lb never
/// receives (INV-KEY-09); the second excludes `key-record-verify`, which the table grants to any admitted role.
#[must_use]
pub fn is_lb_ingress_purpose(purpose: KeyPurpose) -> bool {
    !permitted_ops(KmsClientRole::Lb, purpose, &[purpose]).is_empty()
        && KeyPurpose::ALL
            .iter()
            .filter(|other| **other != purpose)
            .all(|other| permitted_ops(KmsClientRole::Lb, purpose, &[*other]).is_empty())
}

/// The client's compiled role and, for the lb, its configured ingress purposes (SEAM-15 §3.4, §3.20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRoleFilter {
    role: KmsClientRole,
    /// At most [`KeyPurpose::ALL`]`.len()` entries, no duplicate, every one an lb ingress purpose; empty for every
    /// role but `Lb`.
    lb_ingress: Vec<KeyPurpose>,
}

impl ClientRoleFilter {
    /// Builds the filter for `role`. `lb_ingress` is the lb's configured ingress set (OD-KEY-04 (a): default none)
    /// and must be empty for every other role.
    ///
    /// # Errors
    /// [`FilterError::TooManyIngress`] for a list longer than the purpose registry,
    /// [`FilterError::IngressForNonLb`] for a non-empty list and a role other than `Lb`,
    /// [`FilterError::NotIngressPurpose`] for a purpose that is not an lb ingress purpose, and
    /// [`FilterError::DuplicateIngress`] for a purpose listed twice.
    pub fn new(role: KmsClientRole, lb_ingress: &[KeyPurpose]) -> Result<Self, FilterError> {
        if lb_ingress.len() > KeyPurpose::ALL.len() {
            return Err(FilterError::TooManyIngress {
                len: lb_ingress.len(),
            });
        }
        if role != KmsClientRole::Lb && !lb_ingress.is_empty() {
            return Err(FilterError::IngressForNonLb { role });
        }
        let mut list = Vec::with_capacity(lb_ingress.len());
        for &purpose in lb_ingress {
            // SEAM-15 INV-KEY-09: an lb configuration naming object-record, fingerprint, manifest-auth, backup-wrap
            // or metadata-value is refused before any session exists, whatever the KMS would later answer.
            if !is_lb_ingress_purpose(purpose) {
                return Err(FilterError::NotIngressPurpose { purpose });
            }
            if list.contains(&purpose) {
                return Err(FilterError::DuplicateIngress { purpose });
            }
            list.push(purpose);
        }
        Ok(Self {
            role,
            lb_ingress: list,
        })
    }

    /// The compiled role.
    #[must_use]
    pub fn role(&self) -> KmsClientRole {
        self.role
    }

    /// The lb's configured ingress purposes (empty for every other role).
    #[must_use]
    pub fn lb_ingress(&self) -> &[KeyPurpose] {
        &self.lb_ingress
    }

    /// Checks one request before it goes on the wire, in the KMS's order (SEAM-22 `decide_lease`): a malformed
    /// operation set first, then the role table.
    ///
    /// # Errors
    /// [`FilterError::MalformedOps`] for empty operations or operations the purpose does not support
    /// (`PROTOCOL_VIOLATION`); [`FilterError::DeniedRole`] when [`role_may_request`] refuses (`DENIED_ROLE`).
    pub fn check(&self, purpose: KeyPurpose, ops: KeyOps) -> Result<(), FilterError> {
        if ops.is_empty() || !purpose.ops().contains(ops) {
            return Err(FilterError::MalformedOps { purpose, ops });
        }
        // SEAM-15 INV-KEY-09: the client filters by its compiled role with the KMS's own table (defence in depth).
        if role_may_request(self.role, purpose, ops, &self.lb_ingress) {
            Ok(())
        } else {
            Err(FilterError::DeniedRole {
                role: self.role,
                purpose,
                ops,
            })
        }
    }
}

/// The lb's key path (SEAM-15 §3.20). [`KeyProviderHandle`] has no live variant yet, so a configured lb gets its
/// filter here and the live provider arrives with the nv-stx-kms client.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LbKeyPath {
    /// No configured ingress purpose: no KMS session, zero key calls, data-KMS `not_used` (INV-KEY-01, -02).
    Absent(KeyProviderHandle),
    /// At least one configured ingress purpose: every request passes the filter first.
    Configured(ClientRoleFilter),
}

impl LbKeyPath {
    /// The lb's key path for its configured ingress set (OD-KEY-04 (a): default none).
    ///
    /// # Errors
    /// As [`ClientRoleFilter::new`] with role `Lb`.
    pub fn for_lb(lb_ingress: &[KeyPurpose]) -> Result<Self, FilterError> {
        // SEAM-15 INV-KEY-09: an empty ingress set is `KeyProviderHandle::Absent`, no KMS session from the lb (§3.20).
        if lb_ingress.is_empty() {
            return Ok(Self::Absent(KeyProviderHandle::Absent));
        }
        ClientRoleFilter::new(KmsClientRole::Lb, lb_ingress).map(Self::Configured)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every client role, from the wire code space (no second role list).
    fn roles() -> Vec<KmsClientRole> {
        (0u8..=u8::MAX)
            .filter_map(KmsClientRole::from_code)
            .collect()
    }

    /// Every operation set the wire can carry, empty included.
    fn all_ops() -> impl Iterator<Item = KeyOps> {
        (0u16..=KeyOps::ALL.bits()).filter_map(KeyOps::from_bits)
    }

    const NEVER_LB: [KeyPurpose; 5] = [
        KeyPurpose::ObjectRecord,
        KeyPurpose::Fingerprint,
        KeyPurpose::ManifestAuth,
        KeyPurpose::BackupWrap,
        KeyPurpose::MetadataValue,
    ];

    // ---- DENY ----------------------------------------------------------------------------------------------

    #[test]
    fn deny_lb_without_ingress_is_refused_every_purpose_and_op() {
        let f = ClientRoleFilter::new(KmsClientRole::Lb, &[]).unwrap();
        for p in KeyPurpose::ALL {
            for ops in all_ops() {
                let e = f.check(p, ops).unwrap_err();
                let malformed = ops.is_empty() || !p.ops().contains(ops);
                let want = if malformed {
                    KeyStatus::ProtocolViolation
                } else {
                    KeyStatus::DeniedRole
                };
                assert_eq!(e.status(), Some(want), "{p:?} {ops:?}");
            }
            assert_eq!(
                f.check(p, p.ops()).unwrap_err(),
                FilterError::DeniedRole {
                    role: KmsClientRole::Lb,
                    purpose: p,
                    ops: p.ops()
                }
            );
        }
    }

    #[test]
    fn deny_configured_lb_asking_a_storage_purpose() {
        let f = ClientRoleFilter::new(KmsClientRole::Lb, &[KeyPurpose::AuditSeal]).unwrap();
        for p in NEVER_LB {
            let e = f.check(p, p.ops()).unwrap_err();
            assert!(matches!(e, FilterError::DeniedRole { .. }), "{p:?}");
            assert_eq!(e.status(), Some(KeyStatus::DeniedRole));
        }
        // the configured purpose is SEAL only: OPEN is the audit reader's
        assert_eq!(
            f.check(KeyPurpose::AuditSeal, KeyOps::OPEN)
                .unwrap_err()
                .status(),
            Some(KeyStatus::DeniedRole)
        );
    }

    #[test]
    fn deny_lb_ingress_naming_a_never_purpose_at_construction() {
        for p in NEVER_LB {
            assert_eq!(
                ClientRoleFilter::new(KmsClientRole::Lb, &[p]),
                Err(FilterError::NotIngressPurpose { purpose: p })
            );
            assert_eq!(
                ClientRoleFilter::new(KmsClientRole::Lb, &[KeyPurpose::AuditSeal, p]),
                Err(FilterError::NotIngressPurpose { purpose: p })
            );
            assert_eq!(
                LbKeyPath::for_lb(&[p]),
                Err(FilterError::NotIngressPurpose { purpose: p })
            );
        }
        // key-record-verify is granted to any admitted role, never a reason for an lb session
        assert_eq!(
            ClientRoleFilter::new(KmsClientRole::Lb, &[KeyPurpose::KeyRecordVerify]),
            Err(FilterError::NotIngressPurpose {
                purpose: KeyPurpose::KeyRecordVerify
            })
        );
    }

    #[test]
    fn deny_storage_outside_its_row() {
        let f = ClientRoleFilter::new(KmsClientRole::Storage, &[]).unwrap();
        // backup-wrap is BackupWorker's; audit-seal OPEN is AuditReader's
        for (p, ops) in [
            (KeyPurpose::BackupWrap, KeyOps::WRAP),
            (KeyPurpose::BackupWrap, KeyOps::UNWRAP),
            (KeyPurpose::AuditSeal, KeyOps::OPEN),
        ] {
            assert_eq!(
                f.check(p, ops),
                Err(FilterError::DeniedRole {
                    role: KmsClientRole::Storage,
                    purpose: p,
                    ops
                })
            );
        }
    }

    #[test]
    fn deny_ingress_list_for_a_non_lb_role() {
        for role in roles().into_iter().filter(|r| *r != KmsClientRole::Lb) {
            assert_eq!(
                ClientRoleFilter::new(role, &[KeyPurpose::AuditSeal]),
                Err(FilterError::IngressForNonLb { role })
            );
        }
    }

    #[test]
    fn deny_duplicate_and_oversized_ingress_lists() {
        assert_eq!(
            ClientRoleFilter::new(
                KmsClientRole::Lb,
                &[KeyPurpose::AuditSeal, KeyPurpose::AuditSeal]
            ),
            Err(FilterError::DuplicateIngress {
                purpose: KeyPurpose::AuditSeal
            })
        );
        let long = [KeyPurpose::AuditSeal; KeyPurpose::ALL.len() + 1];
        assert_eq!(
            ClientRoleFilter::new(KmsClientRole::Lb, &long),
            Err(FilterError::TooManyIngress { len: long.len() })
        );
    }

    #[test]
    fn deny_empty_ops_for_every_role_and_purpose() {
        for role in roles() {
            let f = ClientRoleFilter::new(role, &[]).unwrap();
            for p in KeyPurpose::ALL {
                let e = f.check(p, KeyOps::EMPTY).unwrap_err();
                assert_eq!(
                    e,
                    FilterError::MalformedOps {
                        purpose: p,
                        ops: KeyOps::EMPTY
                    }
                );
                assert_eq!(e.status(), Some(KeyStatus::ProtocolViolation));
            }
        }
    }

    /// The filter is never looser than the table: for every role, every accepted lb configuration, every purpose
    /// and every wire operation set, `check` passes exactly when `role_may_request` does.
    #[test]
    fn filter_agrees_with_the_table_exhaustively() {
        let mut checked = 0u32;
        for role in roles() {
            let configs: Vec<Vec<KeyPurpose>> = if role == KmsClientRole::Lb {
                vec![vec![], vec![KeyPurpose::AuditSeal]]
            } else {
                vec![vec![]]
            };
            for cfg in configs {
                let f = ClientRoleFilter::new(role, &cfg).unwrap();
                for p in KeyPurpose::ALL {
                    for ops in all_ops() {
                        let table = role_may_request(role, p, ops, &cfg);
                        let got = f.check(p, ops);
                        assert_eq!(got.is_ok(), table, "{role:?} {cfg:?} {p:?} {ops:?}");
                        // a refusal carries the KMS's status: malformed proposal first, then the role row
                        if let Err(e) = got {
                            let malformed = ops.is_empty() || !p.ops().contains(ops);
                            let want = if malformed {
                                KeyStatus::ProtocolViolation
                            } else {
                                KeyStatus::DeniedRole
                            };
                            assert_eq!(e.status(), Some(want), "{role:?} {cfg:?} {p:?} {ops:?}");
                        }
                        checked += 1;
                    }
                }
            }
        }
        // 4 roles, Lb twice: 5 configurations x 7 purposes x 256 operation sets
        assert_eq!(checked, 5 * 7 * 256);
    }

    /// Independent oracle: SEAM-15 §3.20 names `audit-seal` as the only configurable lb purpose; the table-derived
    /// predicate must agree with that document row.
    #[test]
    fn the_derived_ingress_set_is_the_seam_15_3_20_row() {
        let derived: Vec<KeyPurpose> = KeyPurpose::ALL
            .into_iter()
            .filter(|p| is_lb_ingress_purpose(*p))
            .collect();
        assert_eq!(derived, vec![KeyPurpose::AuditSeal]);
    }

    // ---- ALLOW ---------------------------------------------------------------------------------------------

    #[test]
    fn allow_storage_object_record_with_its_ops() {
        let f = ClientRoleFilter::new(KmsClientRole::Storage, &[]).unwrap();
        for ops in [
            KeyOps::WRAP,
            KeyOps::UNWRAP,
            KeyOps::WRAP.union(KeyOps::UNWRAP),
        ] {
            assert_eq!(f.check(KeyPurpose::ObjectRecord, ops), Ok(()));
        }
        assert_eq!(f.check(KeyPurpose::AuditSeal, KeyOps::SEAL), Ok(()));
    }

    #[test]
    fn allow_configured_lb_its_ingress_purpose() {
        let f = ClientRoleFilter::new(KmsClientRole::Lb, &[KeyPurpose::AuditSeal]).unwrap();
        assert_eq!(f.check(KeyPurpose::AuditSeal, KeyOps::SEAL), Ok(()));
        assert_eq!(f.lb_ingress(), &[KeyPurpose::AuditSeal]);
        let path = LbKeyPath::for_lb(&[KeyPurpose::AuditSeal]).unwrap();
        assert_eq!(path, LbKeyPath::Configured(f));
    }

    #[test]
    fn allow_lb_with_empty_ingress_is_absent_and_not_used() {
        let path = LbKeyPath::for_lb(&[]).unwrap();
        let LbKeyPath::Absent(h) = path else {
            unreachable!("an empty ingress set must be Absent")
        };
        assert_eq!(h, KeyProviderHandle::Absent);
        assert_eq!(h.status().as_str(), "not_used");
        assert_eq!(h.admit(false), Ok(()));
    }

    /// DENY: an lb whose key path is `Absent` gets no session; the refusal is a configuration one, so it carries no
    /// wire status (no request exists). PRESERVE: a configured lb's path is `Configured`.
    #[test]
    fn deny_lb_without_ingress_is_a_configuration_refusal() {
        assert!(matches!(LbKeyPath::for_lb(&[]), Ok(LbKeyPath::Absent(_))));
        let e = FilterError::LbWithoutIngress;
        assert_eq!(e.status(), None);
        assert!(e.to_string().contains("no KMS session"), "{e}");
        assert!(matches!(
            LbKeyPath::for_lb(&[KeyPurpose::AuditSeal]),
            Ok(LbKeyPath::Configured(_))
        ));
    }

    #[test]
    fn debug_shows_role_and_purposes_only() {
        let f = ClientRoleFilter::new(KmsClientRole::Lb, &[KeyPurpose::AuditSeal]).unwrap();
        assert_eq!(
            format!("{f:?}"),
            "ClientRoleFilter { role: Lb, lb_ingress: [AuditSeal] }"
        );
    }
}
